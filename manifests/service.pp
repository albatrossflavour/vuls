# @summary The scan, as a systemd service with an optional timer.
# @api private
class vuls::service {
  assert_private()

  $etc     = '/etc/vuls'
  $var     = '/var/lib/vuls'
  $config  = "${etc}/config.toml"
  $enabled = $vuls::scan_schedule_enabled
  $new     = $enabled and $vuls::scan_new_hosts

  $condition = $vuls::scan_condition ? {
    undef   => '',
    default => "ExecCondition=+${vuls::scan_condition}\n",
  }

  $wait = $new ? {
    true    => "ExecStartPre=/usr/local/sbin/vuls-new-hosts wait\n",
    default => '',
  }

  # The scan step may fail (the leading -): Vuls exits 1 when any one host
  # can't be scanned, and that would throw away every other host's results.
  # Nothing is hidden by carrying on. A configured host with no result is
  # visible to anything reading the run, and a run where nothing scanned leaves
  # the report nothing to read, which still fails the unit.
  #
  # -ignore-unfixed drops what no patch can close, which on Ubuntu is nearly
  # every CVE Vuls reports.
  #
  # The last step records the run as complete, so it only names a run that got
  # through every step before it, and keeps a copy of the configuration that run
  # used in its .scanned directory.
  #
  # With new-host scans on, a scheduled scan first waits out a new-host scan
  # that is running, so the two never write results at once. The wait counts
  # against TimeoutStartSec, and the condition is evaluated before it, which is
  # fine for a new-host scan of minutes.
  #
  # The timer is declared either way, so the service exists to run by hand.
  systemd::timer { 'vuls-scan.timer':
    ensure          => present,
    service_unit    => 'vuls-scan.service',
    active          => $enabled,
    enable          => $enabled,
    timer_content   => @("EOT"),
      [Timer]
      OnCalendar=${vuls::scan_time}
      Unit=vuls-scan.service

      [Install]
      WantedBy=timers.target
      | EOT
    service_content => @("EOT"),
      [Unit]
      Description=Vuls scan and report
      After=network-online.target
      Wants=network-online.target

      [Service]
      Type=oneshot
      User=vuls
      Group=vuls
      WorkingDirectory=${var}
      Environment=HOME=${var}
      MemoryMax=${vuls::memory_max}
      TimeoutStartSec=4h
      ${condition}${wait}ExecStart=-/usr/local/bin/vuls scan -config=${config} -results-dir=${var}/results -log-dir=${var}/log
      ExecStart=/usr/local/bin/vuls report -config=${config} -results-dir=${var}/results -log-dir=${var}/log -format-json -to-localfile -ignore-unfixed -no-progress
      ExecStart=/usr/local/sbin/vuls-windows-collect --config=${etc}/windows.json --vuls-config=${config} --results-dir=${var}/results
      ExecStart=/usr/local/sbin/vuls-mark-complete ${var}/results ${var}/last-complete-run ${config} ${etc}/windows.json
      ExecStartPost=/usr/bin/find ${var}/results -mindepth 1 -maxdepth 1 -type d -mtime +${vuls::keep_days} -exec rm -rf {} +
      | EOT
  }

  # A node new to the scan list is scanned on its own, without waiting for the
  # schedule. See vuls-new-hosts for how the run it makes is completed from the
  # last complete run. Ordered after vuls-scan.service, so it queues behind a
  # scheduled scan that is running. With it off, the recorded list goes too, so
  # turning it back on starts from a fresh list rather than scanning every node
  # added meanwhile.
  systemd::unit_file { 'vuls-scan-new.service':
    ensure  => if $new { 'present' } else { 'absent' },
    content => @("EOT"),
      [Unit]
      Description=Vuls scan of nodes new to the scan list
      After=network-online.target vuls-scan.service
      Wants=network-online.target

      [Service]
      Type=oneshot
      User=vuls
      Group=vuls
      WorkingDirectory=${var}
      Environment=HOME=${var}
      MemoryMax=${vuls::memory_max}
      TimeoutStartSec=4h
      ${condition}ExecStart=/usr/local/sbin/vuls-new-hosts scan
      | EOT
  }

  if $new {
    exec { 'vuls-new-hosts':
      command   => '/usr/local/sbin/vuls-new-hosts detect',
      unless    => '/usr/local/sbin/vuls-new-hosts check',
      logoutput => true,
      require   => Systemd::Unit_file['vuls-scan-new.service'],
    }
  } else {
    file { ["${var}/new-hosts-known.json", "${var}/new-hosts-queue.json"]:
      ensure => absent,
    }
  }
}
