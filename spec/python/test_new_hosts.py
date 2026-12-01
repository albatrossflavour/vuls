"""vuls-new-hosts scans nodes new to the scan list, and only marks a run complete once it covers every host."""

import importlib.util
import json
import os
from pathlib import Path

FILES = Path(__file__).resolve().parents[2] / "files"
spec = importlib.util.spec_from_file_location("vuls_new_hosts", FILES / "vuls-new-hosts.py")
new_hosts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(new_hosts)


def write_config(etc, linux, windows=()):
    (etc / "config.toml").write_text(
        "[default]\nport = \"22\"\n\n" + "".join(f'[servers."{h}"]\nhost = "192.0.2.1"\n' for h in linux))
    (etc / "windows.json").write_text(json.dumps([{"certname": h, "ipaddress": "192.0.2.9"} for h in windows]))


def setup(tmp_path, linux, windows=()):
    etc, var = tmp_path / "etc", tmp_path / "var"
    etc.mkdir()
    (var / "results").mkdir(parents=True)
    (var / "log").mkdir()
    write_config(etc, linux, windows)
    calls = tmp_path / "calls"

    def fake(name, body):
        path = tmp_path / name
        path.write_text(f"#!/bin/sh\necho \"{name} $*\" >> {calls}\n{body}\n")
        path.chmod(0o755)
        return str(path)

    vuls = fake("vuls", 'if [ "$1" = scan ]; then\n'
                f'  run={var}/results/$(date +%s%N); mkdir "$run"; shift 4\n'
                '  for h in "$@"; do echo "{\\"scannedAt\\": \\"new\\"}" > "$run/$h.json"; done\nfi')
    collect = fake("collect", 'cfg=${1#--config=}\nrun=$(ls -td ' f'{var}/results/*/ | head -n 1)\n'
                   'python3 -c "import json,sys; [open(sys.argv[2]+h[\'certname\']+\'.json\',\'w\').write(\'{}\') '
                   'for h in json.load(open(sys.argv[1]))]" "$cfg" "$run"')
    # The unit's state and pending jobs come from files a test can change.
    (tmp_path / "unit-state").write_text("inactive\n")
    (tmp_path / "unit-jobs").write_text("")
    systemctl = fake("systemctl", f'case "$1" in show) cat {tmp_path}/unit-state ;; list-jobs) cat {tmp_path}/unit-jobs ;; esac')
    argv = [f"--config={etc / 'config.toml'}", f"--windows-config={etc / 'windows.json'}", f"--state-dir={var}",
            f"--vuls={vuls}", f"--collect={collect}", f"--mark-complete={FILES / 'vuls-mark-complete'}",
            f"--systemctl={systemctl}", "--interval=0"]
    return etc, var, calls, argv


def calls_of(calls):
    return calls.read_text().splitlines() if calls.exists() else []


def starts(calls):
    return [c for c in calls_of(calls) if c.startswith("systemctl start")]


def queued(var):
    path = var / "new-hosts-queue.json"
    return json.loads(path.read_text()) if path.exists() else {}


def queue(var, hosts):
    (var / "new-hosts-queue.json").write_text(json.dumps({h: 0 for h in hosts}))


def complete(var, hosts):
    """A scheduled run that covered hosts, recorded complete."""
    run = var / "results" / "2026-11-22T22:00:00+11:00"
    run.mkdir()
    for h in hosts:
        (run / f"{h}.json").write_text('{"scannedAt": "old"}')
    os.utime(run, (1_000, 1_000))
    (var / "last-complete-run").write_text(f"{run}\n")
    return run


def test_the_first_detect_only_records(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "b.example.com"])
    assert new_hosts.main(["check", *argv]) == 1
    assert new_hosts.main(["detect", *argv]) == 0
    # No Windows hosts yet, so none recorded: the first ones are recorded like a first run.
    assert json.loads((var / "new-hosts-known.json").read_text()) == {"linux": ["a.example.com", "b.example.com"]}
    assert not (var / "new-hosts-queue.json").exists()
    assert starts(calls) == []
    assert new_hosts.main(["check", *argv]) == 0


def test_a_new_certname_is_queued_and_the_scan_started(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"], ["w.example.com"])
    new_hosts.main(["detect", *argv])
    write_config(etc, ["a.example.com", "c.example.com"], ["w.example.com", "x.example.com"])

    assert new_hosts.main(["check", *argv]) == 1
    assert new_hosts.main(["detect", *argv]) == 0
    assert queued(var) == {"c.example.com": 0, "x.example.com": 0}
    assert starts(calls) == ["systemctl start --no-block vuls-scan-new.service"]
    (tmp_path / "unit-state").write_text("activating\n")
    assert new_hosts.main(["check", *argv]) == 0


def test_a_queued_host_taken_off_the_scan_list_is_dropped_so_it_cannot_hold_the_queue(tmp_path):
    # 2026-12-01 on the lab: two decommissioned development nodes sat queued while the scan unit was skipped, so check
    # exited 1 and Puppet ran detect, a corrective change, on every agent run.
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"])
    new_hosts.main(["detect", *argv])
    queue(var, ["gone.example.com"])

    assert new_hosts.main(["check", *argv]) == 1
    assert new_hosts.main(["detect", *argv]) == 0
    assert queued(var) == {}
    assert starts(calls) == []
    assert new_hosts.main(["check", *argv]) == 0


def test_a_live_queued_host_stays_when_a_gone_one_is_dropped(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "b.example.com"])
    new_hosts.main(["detect", *argv])
    (var / "new-hosts-queue.json").write_text(json.dumps({"b.example.com": 2, "gone.example.com": 0}))

    assert new_hosts.main(["detect", *argv]) == 0
    assert queued(var) == {"b.example.com": 2}
    assert starts(calls) == ["systemctl start --no-block vuls-scan-new.service"]


def test_an_address_change_is_not_new(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"])
    new_hosts.main(["detect", *argv])
    (etc / "config.toml").write_text('[servers."a.example.com"]\nhost = "192.0.2.77"\n')

    assert new_hosts.main(["check", *argv]) == 0
    assert new_hosts.main(["detect", *argv]) == 0
    assert starts(calls) == []


def test_a_host_that_leaves_and_comes_back_is_new_again(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "b.example.com"])
    new_hosts.main(["detect", *argv])
    write_config(etc, ["a.example.com"])
    new_hosts.main(["detect", *argv])
    assert starts(calls) == []
    write_config(etc, ["a.example.com", "b.example.com"])
    new_hosts.main(["detect", *argv])

    assert queued(var) == {"b.example.com": 0}
    assert len(starts(calls)) == 1


def test_scan_covers_only_the_new_hosts_and_fills_the_rest_from_the_last_complete_run(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"], ["w.example.com", "x.example.com"])
    previous = complete(var, ["a.example.com", "gone.example.com", "w.example.com"])
    queue(var, ["c.example.com", "x.example.com"])

    assert new_hosts.main(["scan", *argv]) == 0

    log = calls_of(calls)
    scan = next(c for c in log if c.startswith("vuls scan"))
    assert scan.endswith(" c.example.com")
    assert any(c.startswith("vuls report") and "-ignore-unfixed" in c for c in log)
    run = Path((var / "last-complete-run").read_text().strip())
    assert run != previous
    assert sorted(p.name for p in run.glob("*.json")) == ["a.example.com.json", "c.example.com.json",
                                                          "w.example.com.json", "x.example.com.json"]
    assert json.loads((run / "c.example.com.json").read_text()) == {"scannedAt": "new"}
    assert os.path.samefile(run / "a.example.com.json", previous / "a.example.com.json")
    assert (run / ".scanned" / "config.toml").exists()
    assert not (var / "new-hosts-queue.json").exists()


def test_windows_only_gets_a_run_without_running_vuls_scan(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"], ["x.example.com"])
    complete(var, ["a.example.com"])
    queue(var, ["x.example.com"])

    assert new_hosts.main(["scan", *argv]) == 0
    assert not [c for c in calls_of(calls) if c.startswith("vuls")]
    run = Path((var / "last-complete-run").read_text().strip())
    assert sorted(p.name for p in run.glob("*.json")) == ["a.example.com.json", "x.example.com.json"]


def test_without_a_complete_run_nothing_is_scanned_or_recorded(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    queue(var, ["c.example.com"])

    assert new_hosts.main(["scan", *argv]) == 0
    assert not [c for c in calls_of(calls) if c.startswith("vuls")]
    assert not (var / "last-complete-run").exists()
    assert not (var / "new-hosts-queue.json").exists()


def test_a_failed_report_leaves_the_last_complete_run_alone(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    previous = complete(var, ["a.example.com"])
    (tmp_path / "vuls").write_text(f'#!/bin/sh\necho "vuls $*" >> {calls}\n'
                                   f'[ "$1" = scan ] && mkdir {var}/results/new\n[ "$1" = scan ]\n')
    queue(var, ["c.example.com"])

    assert new_hosts.main(["scan", *argv]) == 1
    assert (var / "last-complete-run").read_text() == f"{previous}\n"


def test_a_scan_that_makes_no_run_does_not_report_the_old_one_again(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    previous = complete(var, ["a.example.com"])
    (tmp_path / "vuls").write_text(f'#!/bin/sh\necho "vuls $*" >> {calls}\nexit 1\n')
    queue(var, ["c.example.com"])

    assert new_hosts.main(["scan", *argv]) == 1
    assert not [c for c in calls_of(calls) if c.startswith("vuls report")]
    assert (var / "last-complete-run").read_text() == f"{previous}\n"


def test_wait_returns_once_no_new_host_scan_is_running(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"])
    states = tmp_path / "states"
    states.write_text("activating\nactivating\ninactive\n")
    (tmp_path / "systemctl").write_text(f'#!/bin/sh\necho "systemctl $*" >> {calls}\n'
                                        f'head -n 1 {states}; sed -i 1d {states}\n')

    assert new_hosts.main(["wait", *argv]) == 0
    assert len(calls_of(calls)) == 3


def test_a_skipped_unit_is_started_again_on_the_next_run(tmp_path):
    """scan_condition skips the unit (greenbone busy): the host stays queued and the next run retries."""
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"])
    new_hosts.main(["detect", *argv])
    write_config(etc, ["a.example.com", "c.example.com"])
    new_hosts.main(["detect", *argv])
    assert len(starts(calls)) == 1

    assert new_hosts.main(["check", *argv]) == 1
    new_hosts.main(["detect", *argv])
    assert len(starts(calls)) == 2
    assert queued(var) == {"c.example.com": 0}


def test_a_start_job_waiting_behind_the_scheduled_scan_is_left_alone(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    new_hosts.main(["detect", *argv])
    queue(var, ["c.example.com"])
    (tmp_path / "unit-jobs").write_text("42 vuls-scan-new.service start waiting\n")

    assert new_hosts.main(["check", *argv]) == 0
    new_hosts.main(["detect", *argv])
    assert starts(calls) == []


def test_a_failed_batch_is_kept_for_the_next_run_then_dropped(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    complete(var, ["a.example.com"])
    (tmp_path / "vuls").write_text(f'#!/bin/sh\necho "vuls $*" >> {calls}\nexit 1\n')
    queue(var, ["c.example.com"])

    assert new_hosts.main(["scan", *argv]) == 1
    assert queued(var) == {"c.example.com": 1}
    assert len([c for c in calls_of(calls) if c.startswith("vuls scan")]) == 1
    new_hosts.main(["scan", *argv])
    assert queued(var) == {"c.example.com": 2}
    new_hosts.main(["scan", *argv])
    assert queued(var) == {}


def test_the_run_lists_only_the_hosts_it_covers(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com", "d.example.com"], ["w.example.com"])
    previous = complete(var, ["a.example.com"])
    (previous / ".scanned").mkdir()
    (previous / ".scanned" / "config.toml").write_text('[servers."a.example.com"]\nhost = "192.0.2.1"\n'
                                                      '[servers."u.example.com"]\nhost = "192.0.2.5"\n')
    write_config(etc, ["a.example.com", "c.example.com", "d.example.com", "u.example.com"], ["w.example.com"])
    queue(var, ["c.example.com"])

    assert new_hosts.main(["scan", *argv]) == 0
    run = Path((var / "last-complete-run").read_text().strip())
    kept = (run / ".scanned" / "config.toml").read_text()
    # u was in the last complete run but unreachable, so it stays listed; d and w were never scanned.
    assert sorted(new_hosts.SERVER_RE.findall(kept)) == [("a.example.com", ""), ("c.example.com", ""), ("u.example.com", "")]
    assert "[default]" in kept
    assert json.loads((run / ".scanned" / "windows.json").read_text()) == []
    assert not (var / "new-hosts-scope").exists()


def test_a_new_host_that_fails_is_not_filled_from_its_old_result(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "b.example.com", "c.example.com"])
    complete(var, ["a.example.com", "b.example.com"])
    # b left and came back; its scan writes nothing, c's works.
    (tmp_path / "vuls").write_text(f'#!/bin/sh\necho "vuls $*" >> {calls}\n'
                                   f'[ "$1" = scan ] && mkdir {var}/results/new && echo {{}} > {var}/results/new/c.example.com.json\n'
                                   'exit 0\n')
    queue(var, ["b.example.com", "c.example.com"])

    assert new_hosts.main(["scan", *argv]) == 0
    run = Path((var / "last-complete-run").read_text().strip())
    assert sorted(p.name for p in run.glob("*.json")) == ["a.example.com.json", "c.example.com.json"]


def test_an_empty_puppetdb_answer_leaves_the_known_list_alone(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "b.example.com"], ["w.example.com"])
    new_hosts.main(["detect", *argv])
    before = (var / "new-hosts-known.json").read_text()
    write_config(etc, [], [])

    assert new_hosts.main(["check", *argv]) == 0
    new_hosts.main(["detect", *argv])
    assert (var / "new-hosts-known.json").read_text() == before
    write_config(etc, ["a.example.com", "b.example.com"], ["w.example.com"])
    new_hosts.main(["detect", *argv])
    assert queued(var) == {}
    assert starts(calls) == []
