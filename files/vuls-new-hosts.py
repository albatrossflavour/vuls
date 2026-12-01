#!/usr/bin/env python3
"""Scan nodes that have just joined Vuls's scan list, without waiting for the schedule.

Managed by Puppet (vuls) - do not edit by hand.

    vuls-new-hosts check    exit 1 when detect has work: the configured hosts changed, or
                            hosts are queued and vuls-scan-new.service isn't running or waiting
    vuls-new-hosts detect   record the configured hosts, queue any not recorded before, and
                            start vuls-scan-new.service while anything is queued
    vuls-new-hosts scan     what vuls-scan-new.service runs: scan the queued hosts
    vuls-new-hosts wait     what vuls-scan.service runs first: return once no new-host scan is running

Puppet runs `detect` whenever `check` exits 1. A host is known by its certname,
so one whose address changes is not new, and one that leaves the list and comes
back is. The first `detect` only records the hosts, so turning this on doesn't
scan the whole estate. Linux and Windows are recorded separately, and an empty
list of either is taken as PuppetDB failing to answer, so it leaves what was
recorded alone rather than making every host of that kind new on the next run.

A host stays queued until a scan of it works. When the unit is skipped, by
`scan_condition` or anything else, the queue is still there and the next agent
run starts it again. A batch that fails is tried on each later run, and dropped
after MAX_ATTEMPTS, leaving the host to the scheduled scan. A host taken off the scan list
is dropped from the queue, since nothing can scan it.

A scan of only the new hosts can't be marked complete on its own: readers take
the last complete run as the whole estate, and every other host would read as
unreachable. So `scan` writes the new hosts into a run of their own, fills the
rest of that run with hard links to the results of the hosts the last complete
run covered, and only then records it complete. A new host's old result is
never linked in, so one that fails reads as unreachable rather than as its
previous self. The configuration kept with the run lists only the hosts it
covers, so a configured host that has never been scanned isn't reported as
unreachable either. Each host keeps its own scan time inside its result, so
nothing older reads as newer. With no complete run to fill from, nothing is
scanned, because the first scheduled scan covers every configured host anyway.

The two units never run at once. vuls-scan-new.service is ordered after
vuls-scan.service, so a new-host scan queues behind a scheduled scan already
running, and vuls-scan.service starts with `wait`, so a scheduled scan queues
behind a new-host scan.
"""

import argparse
import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime

UNIT = "vuls-scan-new.service"
MAX_ATTEMPTS = 3
SERVER_RE = re.compile(r'^\[servers\.(?:"([^"]+)"|([^\]\s]+))\]\s*$', re.MULTILINE)


def log(message):
    print(f"vuls-new-hosts: {message}", file=sys.stderr)


def linux_hosts(config):
    with open(config, encoding="utf-8") as handle:
        return {quoted or bare for quoted, bare in SERVER_RE.findall(handle.read())}


def windows_entries(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return []


def configured(args):
    return {"linux": linux_hosts(args.config),
            "windows": {h["certname"] for h in windows_entries(args.windows_config)}}


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default


def write_json(path, value):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


@contextlib.contextmanager
def locked(directory):
    """Hold the state directory's lock, so detect (root) and scan (vuls) never interleave."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def systemctl(args, *words):
    return subprocess.run([args.systemctl, *words], capture_output=True, text=True, check=False).stdout.strip()


def unit_busy(args):
    """Running, or waiting to run, which a start job held by After= is."""
    state = systemctl(args, "show", "-p", "ActiveState", "--value", UNIT)
    return state in ("activating", "deactivating") or bool(systemctl(args, "list-jobs", "--no-legend", UNIT))


def recorded(current, known):
    """What known becomes: each kind with hosts replaced, an empty one left as it was."""
    updated = dict(known or {})
    for kind, hosts in current.items():
        if hosts:
            updated[kind] = sorted(hosts)
    return updated


def pending(queue, current):
    """The queue without the hosts the scan list no longer has. A node taken off it (decommissioned, or out of
    PuppetDB) can never be scanned, so it would otherwise hold the queue, and Puppet's detect, open for good."""
    hosts = set().union(*current.values()) if current else set()
    return {host: tries for host, tries in (queue or {}).items() if host in hosts}


def check(args):
    current = configured(args)
    known = read_json(args.known)
    if recorded(current, known) != (known or {}):
        return 1
    stored = read_json(args.queue, {})
    if pending(stored, current) != stored:
        return 1
    return 1 if stored and not unit_busy(args) else 0


def detect(args):
    with locked(args.state_dir):
        current = configured(args)
        known = read_json(args.known)
        updated = recorded(current, known)
        if updated != (known or {}):
            write_json(args.known, updated)
        new = set()
        if known is not None:
            # A kind first seen now is recorded like a first run, not queued whole.
            new = {h for kind in known for h in current[kind] if h not in known[kind]}
        elif updated:
            log(f"recorded {sum(len(v) for v in updated.values())} host(s); nothing is queued on the first run")
        stored = read_json(args.queue, {})
        queue = pending(stored, current)
        gone = sorted(set(stored) - set(queue))
        if gone:
            log(f"dropped {', '.join(gone)} from the queue: no longer on the scan list")
        for host in new:
            queue.setdefault(host, 0)
        if new:
            log(f"queued {', '.join(sorted(new))}")
        if queue != stored:
            write_json(args.queue, queue)
    if queue and not unit_busy(args):
        log(f"starting {UNIT} for {len(queue)} queued host(s)")
        subprocess.run([args.systemctl, "start", "--no-block", UNIT], check=True)
    return 0


def run_dirs(results):
    return {os.path.join(results, d) for d in os.listdir(results)
            if os.path.isdir(os.path.join(results, d)) and not os.path.islink(os.path.join(results, d))}


def complete_run(path):
    try:
        with open(path, encoding="utf-8") as handle:
            run = handle.read().strip()
    except FileNotFoundError:
        return None
    return run if run and os.path.isdir(run) else None


def covered_by(run):
    """The hosts a run was asked to scan: its kept configuration, or failing that its results."""
    scanned = os.path.join(run, ".scanned")
    if os.path.isfile(os.path.join(scanned, "config.toml")):
        return linux_hosts(os.path.join(scanned, "config.toml")) | {
            h["certname"] for h in windows_entries(os.path.join(scanned, "windows.json"))}
    return {name[:-5] for name in os.listdir(run) if name.endswith(".json")}


def fill(run, previous, wanted):
    """Hard-link each wanted host's result from the previous complete run into this one."""
    linked = 0
    for name in sorted(os.listdir(previous)):
        if not name.endswith(".json") or name[:-5] not in wanted or os.path.exists(os.path.join(run, name)):
            continue
        source, dest = os.path.join(previous, name), os.path.join(run, name)
        try:
            os.link(source, dest)
        except OSError:
            shutil.copy2(source, dest)
        linked += 1
    return linked


def server_of(block):
    match = SERVER_RE.match(block)
    return (match.group(1) or match.group(2)) if match else None


def write_scope(args, directory, hosts):
    """Copies of config.toml and windows.json naming only hosts, for the run's .scanned."""
    with open(args.config, encoding="utf-8") as handle:
        head, *blocks = re.split(r"(?m)^(?=\[servers\.)", handle.read())
    kept = [b for b in blocks if server_of(b) in hosts]
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "config.toml"), "w", encoding="utf-8") as handle:
        handle.write(head + "".join(kept))
    with open(os.path.join(directory, "windows.json"), "w", encoding="utf-8") as handle:
        json.dump([h for h in windows_entries(args.windows_config) if h.get("certname") in hosts], handle)


def scan_batch(args, batch):
    """Scan batch into a run of its own. 0 when done or nothing can be done, 1 when worth retrying."""
    current = configured(args)
    linux = sorted(batch & current["linux"])
    windows = [h for h in windows_entries(args.windows_config) if h.get("certname") in batch]
    attempted = set(linux) | {h["certname"] for h in windows}
    if not attempted:
        log(f"none of {', '.join(sorted(batch))} is still configured; nothing to scan")
        return 0
    previous = complete_run(args.complete_file)
    if previous is None:
        log(f"no complete run to fill the rest of a run from; {', '.join(sorted(attempted))} left to the scheduled scan")
        return 0
    carried = covered_by(previous) & (current["linux"] | current["windows"])

    common = [f"-config={args.config}", f"-results-dir={args.results}", f"-log-dir={args.log_dir}"]
    before = run_dirs(args.results)
    if linux:
        # Exits 1 when any host can't be scanned, as in the scheduled scan; the
        # report fails when nothing was.
        subprocess.run([args.vuls, "scan", *common, *linux], check=False)
        created = run_dirs(args.results) - before
        if len(created) != 1:
            log("vuls scan made no run of its own; nothing recorded")
            return 1
        run = created.pop()
        report = [args.vuls, "report", *common, "-format-json", "-to-localfile", "-ignore-unfixed", "-no-progress"]
        if subprocess.run(report, check=False).returncode != 0:
            log(f"vuls report failed; {run} not recorded")
            return 1
    else:
        run = os.path.join(args.results, datetime.now().astimezone().isoformat(timespec="seconds"))
        os.mkdir(run)

    if windows:
        subset = os.path.join(args.state_dir, "new-hosts-windows.json")
        with open(subset, "w", encoding="utf-8") as handle:
            json.dump(windows, handle)
        try:
            collected = subprocess.run([args.collect, f"--config={subset}", f"--vuls-config={args.config}",
                                        f"--results-dir={args.results}"], check=False).returncode
        finally:
            os.remove(subset)
        if collected != 0:
            log(f"Windows collection failed; {run} not recorded")
            return 1

    linked = fill(run, previous, carried - attempted)
    log(f"scanned {len(attempted)} new host(s) into {run}, and linked {linked} from {previous}")
    scope = os.path.join(args.state_dir, "new-hosts-scope")
    write_scope(args, scope, carried | attempted)
    try:
        return subprocess.run([args.mark_complete, args.results, args.complete_file,
                               os.path.join(scope, "config.toml"), os.path.join(scope, "windows.json")],
                              check=False).returncode
    finally:
        shutil.rmtree(scope, ignore_errors=True)


def scan(args):
    """Scan each queued host once. Success clears it; failure counts an attempt for the next run."""
    rc = 0
    tried = set()
    while True:
        with locked(args.state_dir):
            batch = set(read_json(args.queue, {})) - tried
        if not batch:
            return rc
        tried |= batch
        ok = scan_batch(args, batch) == 0
        rc = rc if ok else 1
        with locked(args.state_dir):
            queue = read_json(args.queue, {})
            for host in batch & set(queue):
                queue[host] += 0 if ok else 1
                if ok or queue[host] >= MAX_ATTEMPTS:
                    if not ok:
                        log(f"{host}: dropped after {MAX_ATTEMPTS} failed attempts; left to the scheduled scan")
                    del queue[host]
            if queue:
                write_json(args.queue, queue)
            elif os.path.exists(args.queue):
                os.remove(args.queue)


def wait(args):
    while systemctl(args, "show", "-p", "ActiveState", "--value", UNIT) in ("activating", "deactivating"):
        time.sleep(args.interval)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan nodes new to Vuls's scan list.")
    parser.add_argument("mode", choices=["check", "detect", "scan", "wait"])
    parser.add_argument("--config", default="/etc/vuls/config.toml")
    parser.add_argument("--windows-config", default="/etc/vuls/windows.json")
    parser.add_argument("--state-dir", default="/var/lib/vuls")
    parser.add_argument("--vuls", default="/usr/local/bin/vuls")
    parser.add_argument("--collect", default="/usr/local/sbin/vuls-windows-collect")
    parser.add_argument("--mark-complete", default="/usr/local/sbin/vuls-mark-complete")
    parser.add_argument("--systemctl", default="/usr/bin/systemctl")
    parser.add_argument("--interval", type=float, default=10)
    args = parser.parse_args(argv)
    args.known = os.path.join(args.state_dir, "new-hosts-known.json")
    args.queue = os.path.join(args.state_dir, "new-hosts-queue.json")
    args.results = os.path.join(args.state_dir, "results")
    args.log_dir = os.path.join(args.state_dir, "log")
    args.complete_file = os.path.join(args.state_dir, "last-complete-run")
    return {"check": check, "detect": detect, "scan": scan, "wait": wait}[args.mode](args)


if __name__ == "__main__":
    sys.exit(main())
