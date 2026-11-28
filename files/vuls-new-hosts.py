#!/usr/bin/env python3
"""Scan nodes that have just joined Vuls's scan list, without waiting for the schedule.

Managed by Puppet (vuls) - do not edit by hand.

    vuls-new-hosts check    exit 0 when the hosts recorded match the configuration, 1 when not
    vuls-new-hosts detect   record the configured hosts, queue any not recorded before, and
                            start vuls-scan-new.service
    vuls-new-hosts scan     what vuls-scan-new.service runs: scan the queued hosts
    vuls-new-hosts wait     what vuls-scan.service runs first: return once no new-host scan is running

Puppet runs `detect` whenever `check` says the configured hosts have changed. A
host is known by its certname, so one whose address changes is not new, and one
that leaves the list and comes back is. The first `detect` only records the
hosts, so turning this on doesn't scan the whole estate.

A scan of only the new hosts can't be marked complete on its own: readers take
the last complete run as the whole estate, and every other host would read as
unreachable. So `scan` writes the new hosts into a run of their own, fills the
rest of that run with hard links to each other configured host's result from the
last complete run, and only then records it complete. Each host keeps its own
scan time inside its result, so nothing older reads as newer. With no complete
run to fill from, nothing is scanned, and the scheduled scan picks the hosts up.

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
SERVER_RE = re.compile(r'^\[servers\.(?:"([^"]+)"|([^\]\s]+))\]\s*$', re.M)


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
    return linux_hosts(args.config) | {h["certname"] for h in windows_entries(args.windows_config)}


def read_set(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return set(json.load(handle))
    except FileNotFoundError:
        return None


def write_set(path, items):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(sorted(items), handle)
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


def check(args):
    return 0 if read_set(args.known) == configured(args) else 1


def detect(args):
    with locked(args.state_dir):
        current = configured(args)
        known = read_set(args.known)
        write_set(args.known, current)
        if known is None:
            log(f"recorded {len(current)} host(s); nothing is queued on the first run")
            return 0
        new = current - known
        if not new:
            return 0
        write_set(args.queue, (read_set(args.queue) or set()) | new)
    log(f"queued {', '.join(sorted(new))}")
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


def scan_batch(args, batch):
    linux = sorted(batch & linux_hosts(args.config))
    windows = [h for h in windows_entries(args.windows_config) if h.get("certname") in batch]
    if not linux and not windows:
        log(f"none of {', '.join(sorted(batch))} is still configured; nothing to scan")
        return 0
    previous = complete_run(args.complete_file)
    if previous is None:
        log(f"no complete run to fill the rest of a run from; {', '.join(sorted(batch))} left to the scheduled scan")
        return 0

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

    linked = fill(run, previous, configured(args))
    log(f"scanned {len(linux) + len(windows)} new host(s) into {run}, and linked {linked} from {previous}")
    return subprocess.run([args.mark_complete, args.results, args.complete_file,
                           args.config, args.windows_config], check=False).returncode


def scan(args):
    """Scan the queue until it's empty. A batch that fails is dropped, and the scheduled scan picks it up."""
    rc = 0
    while True:
        with locked(args.state_dir):
            batch = read_set(args.queue) or set()
        if not batch:
            return rc
        if scan_batch(args, batch) != 0:
            rc = 1
        with locked(args.state_dir):
            rest = (read_set(args.queue) or set()) - batch
            if rest:
                write_set(args.queue, rest)
            elif os.path.exists(args.queue):
                os.remove(args.queue)


def wait(args):
    while subprocess.run([args.systemctl, "show", "-p", "ActiveState", "--value", UNIT],
                         capture_output=True, text=True, check=False).stdout.strip() in ("activating", "deactivating"):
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
