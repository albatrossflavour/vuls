# Configuring vuls

## Scans are off by default

Nothing is scanned until you decide it should be, because a scan logs in to every node and Vuls downloads its database, about 10 GB, on a run when its copy is more than an hour old.

Run it by hand:

```sh
sudo systemctl start vuls-scan.service
```

Or on a schedule:

```yaml
vuls::scan_schedule_enabled: true
vuls::scan_time: "Sun *-*-* 22:00:00"
```

`scan_time` is a systemd `OnCalendar` value, daily at 02:15 by default.

### New nodes are scanned straight away

With the schedule on, a node that joins the scan list is scanned on the scanner's next agent run rather than at the next `scan_time`. Each run compares the configured certnames with the list it recorded last time, in `/var/lib/vuls/new-hosts-known.json`, and starts `vuls-scan-new.service` for any it hasn't seen. A node is known by its certname, so one whose address changes isn't new, and one that leaves the list and comes back is. The first run after turning this on only records the list.

An empty list from PuppetDB, of Linux or of Windows nodes, is taken as PuppetDB failing to answer, and leaves the recorded list as it was. Otherwise the next good answer would make every node new.

The new-host scan covers only the new nodes, then fills the rest of its run with the results of the nodes the last complete run covered, hard linked, before recording it in `last-complete-run`. Each result keeps its own scan time, so nothing reads as more recent than it is. A new node's own older result is never linked in, so one whose scan fails reads as unreachable, not as it was before it left. The configuration kept with the run lists only the nodes it covers, so a node that has never been scanned isn't reported as unreachable. With no complete run yet, it scans nothing, since the first scheduled scan covers every node.

A node stays queued until its scan works. A run that fails is tried again on later agent runs, and after three failures the node is left to the scheduled scan.

It never runs alongside a scheduled scan. Started while one is running, it queues and runs once that finishes. A scheduled scan that starts while it is running waits for it. `scan_condition` applies to it as well. When the condition skips it, as `greenbone-reconcile idle` does while openvas scans the same new node, the node stays queued and the first agent run after the condition clears starts it.

To keep to the schedule alone:

```yaml
vuls::scan_new_hosts: false
```

## Credentials

Vuls logs in to Linux nodes over SSH as `vuls::scan_login`, `vulsscan` by default. That isn't `vuls`, the scanner's own service account, so the scanner can be scanned too. Make a key without a passphrase, since the module has no passphrase setting:

```sh
ssh-keygen -t rsa -b 4096 -N '' -C vuls-scan -f vuls_scan
eyaml encrypt -l vuls::scan_ssh_private_key -f vuls_scan
```

Then, at a level both the scanner and the scanned nodes read:

```yaml
vuls::scan_ssh_private_key: ENC[PKCS7,...]                       # the scanner logs in with this
vuls::target::ssh_public_key: "ssh-rsa AAAAB3Nza... vuls-scan"   # the nodes accept this
```

and on the scanned nodes:

```puppet
include vuls::target
```

The account needs no sudo. RedHat-family nodes are scanned in Vuls's offline mode for that reason: fast mode asks the node for its updatable packages with `sudo repoquery`, and offline skips that question. CVE detection compares installed versions against the advisories either way.

### Choosing the account

`vuls::target` creates an account named `vuls::scan_login`, so setting that once changes both. To use an account that already exists, or that something else manages, set `vuls::target::manage_user: false`, and the class only adds the key.

### Sharing the account with another scanner

The key is added as `<login>-vuls` by default, and `vuls::target::ssh_key_name` changes that. When another scanner logs in as the same account with the same key, give both the same key name: the key is declared once and appears once in `authorized_keys`. The same name with a different key fails the catalogue, naming the clash.

## Windows

Windows nodes are assessed without logging in. Vuls has no WinRM, and Windows nodes usually have no SSH, so the scan posts what PuppetDB knows about each one to a short-lived `vuls server` on the scanner. Two things PuppetDB doesn't carry, the update build revision and the installed hotfix list, come from the `vuls_windows` fact this module ships. Pluginsync puts it on every node, so Windows needs no class.

A Windows node without that fact yet is left out, rather than sent with a partial version, because Vuls answers a wrong version with a confident zero.

## Reading results from another tool

Each run writes a directory under `/var/lib/vuls/results`. A scan that runs long can still be writing its directory when something else looks, so read the run named in `/var/lib/vuls/last-complete-run` instead of the newest directory. That file is only written once a run has finished every step, and it holds the run directory's full path. The run's `.scanned` directory holds the `config.toml` and `windows.json` it scanned with, so a reader can tell a host the run never attempted from one it couldn't reach, even after today's configuration has moved on.

Results older than `keep_days`, 3 by default, are removed after each run.

## Keeping out of another scanner's way

`vuls::scan_condition` is a command run as root before each scan, and the scan is skipped when it exits non-zero:

```yaml
vuls::scan_condition: "/usr/local/sbin/some-scanner-check idle"
```

## Leaving nodes out

```yaml
vuls::exclude:
  - db1.example.com
vuls::exclude_patterns:
  - '\.cloud\.example\.com$'
```

`exclude_patterns` are regular expressions matched against the certname, for whole networks the scanner can't reach. A node the scanner can't reach is otherwise still listed and comes back with nothing.
