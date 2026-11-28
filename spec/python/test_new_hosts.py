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
    systemctl = fake("systemctl", "echo inactive")
    argv = [f"--config={etc / 'config.toml'}", f"--windows-config={etc / 'windows.json'}", f"--state-dir={var}",
            f"--vuls={vuls}", f"--collect={collect}", f"--mark-complete={FILES / 'vuls-mark-complete'}",
            f"--systemctl={systemctl}", "--interval=0"]
    return etc, var, calls, argv


def calls_of(calls):
    return calls.read_text().splitlines() if calls.exists() else []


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
    assert json.loads((var / "new-hosts-known.json").read_text()) == ["a.example.com", "b.example.com"]
    assert not (var / "new-hosts-queue.json").exists()
    assert calls_of(calls) == []
    assert new_hosts.main(["check", *argv]) == 0


def test_a_new_certname_is_queued_and_the_scan_started(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"], ["w.example.com"])
    new_hosts.main(["detect", *argv])
    write_config(etc, ["a.example.com", "c.example.com"], ["w.example.com", "x.example.com"])

    assert new_hosts.main(["check", *argv]) == 1
    assert new_hosts.main(["detect", *argv]) == 0
    assert json.loads((var / "new-hosts-queue.json").read_text()) == ["c.example.com", "x.example.com"]
    assert calls_of(calls) == ["systemctl start --no-block vuls-scan-new.service"]
    assert new_hosts.main(["check", *argv]) == 0


def test_an_address_change_is_not_new(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com"])
    new_hosts.main(["detect", *argv])
    (etc / "config.toml").write_text('[servers."a.example.com"]\nhost = "192.0.2.77"\n')

    assert new_hosts.main(["check", *argv]) == 0
    assert new_hosts.main(["detect", *argv]) == 0
    assert calls_of(calls) == []


def test_a_host_that_leaves_and_comes_back_is_new_again(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "b.example.com"])
    new_hosts.main(["detect", *argv])
    write_config(etc, ["a.example.com"])
    new_hosts.main(["detect", *argv])
    assert calls_of(calls) == []
    write_config(etc, ["a.example.com", "b.example.com"])
    new_hosts.main(["detect", *argv])

    assert json.loads((var / "new-hosts-queue.json").read_text()) == ["b.example.com"]
    assert len(calls_of(calls)) == 1


def test_scan_covers_only_the_new_hosts_and_fills_the_rest_from_the_last_complete_run(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"], ["w.example.com", "x.example.com"])
    previous = complete(var, ["a.example.com", "gone.example.com", "w.example.com"])
    (var / "new-hosts-queue.json").write_text('["c.example.com", "x.example.com"]')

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
    (var / "new-hosts-queue.json").write_text('["x.example.com"]')

    assert new_hosts.main(["scan", *argv]) == 0
    assert not [c for c in calls_of(calls) if c.startswith("vuls")]
    run = Path((var / "last-complete-run").read_text().strip())
    assert sorted(p.name for p in run.glob("*.json")) == ["a.example.com.json", "x.example.com.json"]


def test_without_a_complete_run_nothing_is_scanned_or_recorded(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    (var / "new-hosts-queue.json").write_text('["c.example.com"]')

    assert new_hosts.main(["scan", *argv]) == 0
    assert calls_of(calls) == []
    assert not (var / "last-complete-run").exists()
    assert not (var / "new-hosts-queue.json").exists()


def test_a_failed_report_leaves_the_last_complete_run_alone(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    previous = complete(var, ["a.example.com"])
    (tmp_path / "vuls").write_text(f'#!/bin/sh\necho "vuls $*" >> {calls}\n'
                                   f'[ "$1" = scan ] && mkdir {var}/results/new\n[ "$1" = scan ]\n')
    (var / "new-hosts-queue.json").write_text('["c.example.com"]')

    assert new_hosts.main(["scan", *argv]) == 1
    assert (var / "last-complete-run").read_text() == f"{previous}\n"


def test_a_scan_that_makes_no_run_does_not_report_the_old_one_again(tmp_path):
    etc, var, calls, argv = setup(tmp_path, ["a.example.com", "c.example.com"])
    previous = complete(var, ["a.example.com"])
    (tmp_path / "vuls").write_text(f'#!/bin/sh\necho "vuls $*" >> {calls}\nexit 1\n')
    (var / "new-hosts-queue.json").write_text('["c.example.com"]')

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
