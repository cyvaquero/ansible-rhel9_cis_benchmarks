# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions use `<benchmark>_<major>.<minor>.<iterative>`: the CIS benchmark version the role
implements, then the role's own version.

## [Unreleased]

## [3.0.0_0.0.46]

### Fixed

- The 5.1.12 guard now finds the role's own login line in the journal on RHEL 9.8 and later,
  where OpenSSH logs it as `sshd-session` instead of `sshd` (#79). Before, it saw the line only
  in `/var/log/secure`, so with `cis_logger: journald` a connection authenticated with GSSAPI
  was not detected and GSSAPIAuthentication was turned off.

## [3.0.0_0.0.45]

### Fixed

- 5.1.12 no longer turns GSSAPIAuthentication off while the role's own SSH connection was
  authenticated with GSSAPI, and 5.1.11 no longer turns forwarding off while the role's SSH session
  has a forwarded agent (#53). A message names the reason and the control stays a finding; the site
  can connect another way and run the role again, or list the control in `cis_exclusions`. The
  authentication method is read from sshd's log (read-only) for this connection's address and port;
  when it cannot be read the change is made as before. Other connections and audit mode are unchanged.

## [3.0.0_0.0.44]

### Fixed

- A package or group that the site wants installed and dnf cannot install is now reported by 2.1.20
  (the Server with GUI environment group with `cis_gui_installed: true`), 2.1.21 (`cis_x_server_installed`)
  and 2.1.22 (`cis_xwayland_installed`), as the other service, client and 4.1.9 controls already do
  (#76). A message names it and the end-of-run summary lists it under "Packages the site wants
  installed that could not be installed". It is not a finding and `cis_fail_on_findings` ignores it.
  The group state is read from dnf's cache, with no network access. Nothing changes when the install
  succeeds.

## [3.0.0_0.0.43]

### Fixed

- A package a site sets to installed (`cis_<name>_installed` or `cis_<name>_client_installed` set to
  `true`) that dnf cannot install, for example because no enabled repository carries it (`ufw` on
  RHEL 9), is no longer left absent in silence (#63). 2.1.x, 2.2.x, 3.1.3 and 4.1.9 print a message
  naming the package, and the end-of-run summary lists it under "Packages the site wants installed
  that could not be installed". It is not a finding (an absent package meets the benchmark) and
  `cis_fail_on_findings` ignores it.

## [3.0.0_0.0.42]

### Fixed

- With `cis_logger: journald` the run summary no longer lists 6.1.2.8, 6.1.2.9 and 6.1.2.14 (the
  rsyslog manual controls) under "Audit-only and manual controls to review", and
  `cis_fail_on_findings` no longer counts them (#70). Preflight now takes 6.1.1.3 and 6.1.2.1 to
  6.1.2.14 out of the selected controls when the logger is journald. With rsyslog nothing changes.

## [3.0.0_0.0.41]

### Fixed

- 6.1.1.1 no longer ends the run when a journald socket is masked (#69). With the site wanting
  journald active, the role now unmasks `systemd-journald.socket`, `systemd-journald-dev-log.socket`
  and `systemd-journald-audit.socket` (those the host has) before starting the service, so the
  controls after it still run. A journald unit that cannot be started is reported with the reason
  and the control is a finding, instead of a failed run.

## [3.0.0_0.0.40]

### Fixed

- The sshd setting controls (5.1.9 to 5.1.23) now read the `Match` blocks of `sshd_config` and of the
  files it includes, not only the settings for the account the role is connected as (#54). A `Match`
  block for another user, group or address that sets a keyword the controls cover to a value the
  benchmark refuses (for example `PermitRootLogin yes` for an internal network) is a finding, with
  its file and line in the run output. The role still edits no `Match` block.

## [3.0.0_0.0.39]

### Fixed

- 5.1.1 and 5.1.2 now follow the `Include` lines of `sshd_config` and of the files it includes, so a
  world-writable file or a loose folder named by an `Include` of another location is no longer
  passed over (#52). Every included file is judged and fixed like the `sshd_config.d` drop-ins, and
  a folder named by an `Include` pattern with a wildcard in its last part is judged and fixed like
  `sshd_config.d`; a missing pattern is ignored, as sshd does. If the host's Python cannot list the
  includes, the control reports a finding instead of passing.

## [3.0.0_0.0.38]

### Added

- Section 6.1 (logging), controls 6.1.1.1 to 6.1.3.1, part 1 of 4 of #10. Level 1: 6.1.1.1 (journald is active), 6.1.1.2 (the
  `systemd-journal-remote` units are stopped and masked when present), 6.1.1.3 (journald forwards to
  rsyslog), 6.1.2.1 and 6.1.2.2 (rsyslog installed, enabled and active), 6.1.2.3 (the rsyslog log
  file creation mode), 6.1.2.4 to 6.1.2.6 (owner, group and mode of the rsyslog configuration
  files, the `/etc/rsyslog.d` folder and the work directory), 6.1.2.7 (no remote-input listeners) and
  6.1.3.1 (access to the files under `/var/log`). Level 2: 6.1.2.10 (a TLS stream driver package) and
  6.1.2.11 (TLS forwarding to a remote log host). 6.1.1.4, 6.1.1.5, 6.1.2.8, 6.1.2.9, 6.1.2.12,
  6.1.2.13 and 6.1.2.14 are manual: they list what they find (see `docs/review-controls.md`).
- `cis_logger` (`rsyslog` by default, or `journald`) chooses the logger. With `journald`, 6.1.1.3 and
  the rsyslog controls 6.1.2.x are skipped as not applicable (the run says so, no finding) and rsyslog
  is left as it is; 6.1.1.1, 6.1.1.2, 6.1.1.4, 6.1.1.5 and 6.1.3.1 apply with either logger.
- Every value of section 6.1 is an overridable variable with the benchmark value as its default
  (`cis_journald_active`, `cis_journal_remote_enabled` and `_active`, `cis_journald_forward_to_syslog`,
  `cis_rsyslog_installed`, `_enabled`, `_active`, `_file_create_mode`, `_config_owner`, `_config_group`,
  `_config_mode`, `_config_dir_mode`, `_work_dir_owner`, `_group` and `_mode`, `_log_server`,
  `_tls_driver_installed`, `_tls_driver`, `_remote_host`, `_remote_port`, `_tls_driver_mode`,
  `_tls_auth_mode`, `_tls_permitted_peers`, `_tls_ca_file`, `_tls_cert_file`, `_tls_key_file`,
  `_forward_resume_retry_count`, `_forward_queue_size`, `_forward_queue_type`, `_forward_selector`,
  the role's own drop-ins (`cis_journald_dropin` and its owner, group, mode and folder mode,
  `cis_rsyslog_createmode_dropin`, `cis_rsyslog_forward_dropin`), `cis_logfile_<class>_mode`, `_group`
  and `_patterns`, and `cis_logfile_skip_dirs`).
  The checks judge the benchmark values kept as `cis_expect_*` constants, and the fix enforces the
  configured value exactly, as in sections 1 to 5, with one exception: the log files of 6.1.3.1
  (below). Preflight checks only types and formats, and refuses a client certificate without its
  key.
- Remote logging: `cis_rsyslog_remote_host` is empty by default, which means nothing is forwarded and
  6.1.2.11 does not apply (no finding, and a drop-in the role wrote earlier is removed). A host name
  makes the Level 2 control write one drop-in with a TLS-only `omfwd` action over TCP to port 6514.
  A forwarding action the role did not write is never edited; a plain one keeps 6.1.2.11 a finding.
- Listeners: 6.1.2.7 comments out the remote-input modules and listeners in `/etc/rsyslog.conf` and
  the `.conf` files of `/etc/rsyslog.d`, line by line; one in a file the role does not edit is
  reported as a finding. A site that is a log server sets `cis_rsyslog_log_server: true` and the
  listeners stay.
- Restarts: every rsyslog change is written and checked with `rsyslogd -N1` before it stays, and put
  back as it was when the check fails; rsyslog (only when running) and journald are restarted by
  handlers at the end of the play. Neither can cut the role's connection.
- 6.1.3.1 removes only the permission bits a log file has beyond its class mode and changes a group
  only where the benchmark names the fix. It never loosens a file, never changes an owner and never
  touches a service account's file beyond its mode bits, and it skips `/var/log/audit` (6.2) and
  links. On a clean RHEL 9 guest the world-readable files of the general class go from 0644 to 0640.
- `files/rsyslog_tool.py` and `files/logfile_scan.py` with their tests `tests/check_rsyslog_tool.py`
  and `tests/check_logfile_scan.py`, which CI runs. The scripts hold no benchmark value of their
  own: the owners, groups, patterns, listener modules and forwarding limits come from the role's
  variables and `cis_expect_*` constants, and a missing one stops the scan.

## [3.0.0_0.0.37]

### Fixed

- 4.1.2 now reports a `FirewallBackend` value that firewalld does not recognize (another case such
  as `NFTABLES`, a misspelling such as `nftable`, or an empty value), not only `iptables`, in both
  modes. firewalld reads the value case-sensitively and fails to start with an unknown one, which
  the old check passed. A missing line or file still passes. Remediation is unchanged (#65).

## [3.0.0_0.0.36]

### Changed

- Section 5: every value a control writes or expects now comes from an overridable role variable
  whose default is the benchmark value (`defaults/main.yml`, grouped by control ID), the same way
  as in sections 1 to 4. This completes #58 for sections 1 to 5. New variables cover the owner,
  group and mode of the SSH config files, keys and folder (`cis_sshd_config_*`,
  `cis_sshd_private_key_*`, `cis_sshd_public_key_*`, 5.1.1 to 5.1.4), the `Banner` file
  (`cis_sshd_banner`, 5.1.9), the yes/no sshd settings (`cis_sshd_disable_forwarding`,
  `_gssapi_authentication`, `_hostbased_authentication`, `_ignore_rhosts`,
  `_permit_empty_passwords`, `_permit_user_environment`, `_use_pam`, 5.1.11 to 5.1.23) and
  `PermitRootLogin` (`cis_sshd_permit_root_login`, 5.1.21), whether `sudo`, `pam`, `authselect` and
  `libpwquality` are installed (`cis_sudo_installed`, `cis_pam_installed`,
  `cis_authselect_installed`, `cis_libpwquality_installed`, 5.2.1 and 5.3.1.1 to 5.3.1.3), the
  sudoers owner, group and modes (`cis_sudoers_*`, 5.2.2, 5.2.3 and the role's own file), the
  sudo `Defaults` (`cis_sudo_use_pty`, `_pwfeedback`, `_visiblepw`, `_timestamp_type`, 5.2.4,
  5.2.8, 5.2.9, 5.2.11), `cis_pwquality_dictcheck`, `cis_faillock_even_deny_root`,
  `cis_pwquality_enforce_for_root` and `cis_pwhistory_enforce_for_root` (5.3.3.1.3, 5.3.3.2.6,
  5.3.3.2.7, 5.3.3.3.2) and the password hashing algorithm (`cis_password_hash`, with
  `cis_encrypt_method`, 5.3.3.4.3 and 5.4.1.4). The existing section 5 variables keep their names
  and meaning. Overriding a value changes what the role writes; the checks still judge the
  benchmark value, kept as `cis_expect_*` constants in `vars/main.yml` (the weak ciphers, MACs and
  key exchanges of 5.1.5 to 5.1.7 included), so a weaker value is written and reported as a
  finding on every run. The fix now enforces the configured value exactly: it changes the host
  whenever the host differs from the variable, also when the host is stricter than the benchmark.
  A package variable set to `true` only installs (or upgrades to the benchmark minimum) and `false`
  removes the package when no other installed package needs it (`sudo` is also kept while the role
  becomes root with it and is not connected as root). The lockout guards are unchanged and no
  variable bypasses them: `sshd -t` before any reload, the sshd access list guard (5.1.8), the
  `PermitRootLogin` guard (5.1.21), the authselect and PAM guards (5.3), the su and sudo guards
  (5.2) and the accounts the role never locks or gives a nologin shell (5.4). Behavior changes
  with the default values (a host that already holds the benchmark values everywhere changes
  nothing else):
  - 5.1.1 to 5.1.4 set the exact mode: `sshd_config` and its `.conf` files 0600 (0400 becomes
    0600), the folder 0700, public host keys 0644 and private host keys `root:root` 0600, so the
    RHEL 9 stock `root:ssh_keys` 0640 private keys become `root:root` 0600.
  - 5.1.5 to 5.1.7 hold the crypto policy modules of 1.6.2 to 1.6.4 whether or not sshd offers a
    weak algorithm (the same as 1.6).
  - 5.1.9 sets `Banner` to `/etc/issue.net` also when another compliant file is set.
  - 5.1.10 sets `ClientAliveInterval 15` over the RHEL 9 default of 180, and the other sshd
    values (`LoginGraceTime` 60, `LogLevel INFO`, `MaxAuthTries` 4, `MaxStartups` 10:30:60,
    `MaxSessions` 10) are written over any other compliant value, a stricter one included
    (`MaxAuthTries` 2 becomes 4); `DisableForwarding`, `GSSAPIAuthentication`,
    `HostbasedAuthentication`, `IgnoreRhosts`, `PermitEmptyPasswords`, `PermitUserEnvironment` and
    `UsePAM` are written when they differ from the variable.
  - 5.2.2 and 5.2.3 set sudoers files to 0440 and `/etc/sudoers.d` to 0750 (0400 and 0700 are
    replaced); the role's own sudoers file takes the same mode.
  - 5.2.5 replaces a sudo log file path the site set with `/var/log/sudo.log`; 5.2.10 writes
    `timestamp_timeout=5` over another value (a host with no line is left alone), and
    5.2.11 replaces `ppid` and `kernel` with `tty`.
  - 5.2.12 rewrites a `pam_wheel` line that names another group to `sugroup` and creates it.
  - 5.3.3.1.1 and 5.3.3.1.2 write `deny = 5` and `unlock_time = 900` over other compliant values
    (a `deny` of 3, an `unlock_time` of 0 or 1800); 5.3.3.1.3 rewrites a `root_unlock_time` that
    is set to 60; 5.3.3.2.x write `difok = 2`, `minlen = 14`, `maxrepeat = 3` and `maxsequence = 3`;
    5.3.3.3.1 writes `remember = 24`; a PAM argument that differs from these is removed from the
    templates of the role's own authselect profile.
  - 5.3.3.4.3 makes `yescrypt` (the RHEL 9 default) the only hashing algorithm on the `pam_unix`
    password line of the role's own authselect profile (a `sha512` line becomes `yescrypt`) and
    5.4.1.4 sets `ENCRYPT_METHOD` to `YESCRYPT`; FIPS sites set `cis_password_hash: sha512`. A stock
    RHEL 9 host is unchanged.
  - 5.4.1.1, 5.4.1.3 and 5.4.1.5 set `PASS_MAX_DAYS` 365, `PASS_WARN_AGE` 7 and the inactive
    period 45 in `login.defs`, in the useradd default and on every account with a password hash
    whose value differs, a stricter value included (a maximum of 90 becomes 365, an inactive period
    of 30 becomes 45); an account whose password would expire is still skipped and reported.
  - 5.4.2.6 and 5.4.3.3 write `027` over a stricter umask (`077`), and 5.4.3.2 and 5.4.3.4
    rewrite their block in the role's own profile file when its value is not the variable.
  Preflight now validates only the type and format of the section 5 variables, never the
  benchmark's bounds: a `LoginGraceTime` of 0 or above 60, `MaxAuthTries` above 4, `MaxSessions`
  above 10, any `MaxStartups` of the form `start:rate:full`, any `LogLevel` sshd knows, a
  `cis_sudo_timestamp_timeout` of any whole number, a sudo `timestamp_type` of `global`, PAM values
  outside the benchmark's ranges, `PASS_MAX_DAYS`, `PASS_WARN_AGE`, `INACTIVE` and `TMOUT`
  outside the benchmark's limits and an umask looser than 027 used to stop the run and are now
  accepted (written and reported as findings). It still stops the run on a value sshd or the tools
  would not take or that would lock the role out (`MaxSessions` or a ClientAlive value of 0), and on
  a `cis_encrypt_method` that does not agree with `cis_password_hash`, which the role would
  otherwise rewrite against the `pam_unix` line on every run. The README has tables for
  section 5. The shared `tasks/lib/` helpers `sshd_option.yml`, `sshd_files.yml`,
  `sshd_crypto.yml`, `sudo_default.yml`, `package_min_version.yml` and `pam_setting.yml`, and the
  scanners `files/sudoers_scan.py`, `files/pam_scan.py` and `files/accounts_scan.py`, take the
  configured value through new optional parameters; without them they behave as before. #58 is
  complete for sections 1 to 5.

## [3.0.0_0.0.35]

### Changed

- Section 4: every value a control writes or expects now comes from an overridable role variable
  whose default is the benchmark value (`defaults/main.yml`, grouped by control ID), the same way
  as in sections 1 to 3. New variables cover whether `firewalld` is installed
  (`cis_firewalld_installed`, 4.1.1), the firewalld backend (`cis_firewalld_backend`, 4.1.2),
  whether `firewalld.service` is enabled and active (`cis_firewalld_enabled` and
  `cis_firewalld_active`, 4.1.3), whether `nftables.service` is enabled and active
  (`cis_nftables_service_enabled` and `cis_nftables_service_active`) and whether
  `iptables-services` and `ufw` are installed (`cis_iptables_services_installed` and
  `cis_ufw_installed`, 4.1.9), and whether the ICMP `timestamp-request` and `timestamp-reply`
  types are blocked (`cis_firewalld_icmp_timestamp_request_blocked` and `_reply_blocked`,
  4.1.11). `cis_firewalld_zone_target` (4.1.4) and `cis_firewalld_log_denied` (4.1.10) keep their
  names. Overriding a value changes what the role writes; the checks still judge the benchmark
  value, kept as `cis_expect_*` constants in `vars/main.yml`, so a weaker value is written and
  reported as a finding on every run. The fix now enforces the configured value exactly: it
  changes the host whenever the host differs from the variable, also when the host is stricter
  than the benchmark. A package variable set to `true` only installs the package (a missing
  package that dnf cannot find is left); `false` removes it with the existing safety logic (a
  package that another package needs stays, and its unit is stopped and masked for `firewalld`).
  No variable bypasses the SSH guard: starting `firewalld`, replacing an `ACCEPT` zone target and
  starting `nftables.service` still happen only when SSH is already allowed. The guard now also
  decides whether `nftables.service` may be started (4.1.9), because the ruleset that service
  loads is the site's own and cannot be checked. Behavior changes with the default values:
  4.1.2 rewrites a `FirewallBackend` line that holds another spelling or value (for example
  `NFTABLES`) to `nftables`; 4.1.4 sets the target of every active zone (other than `lo` and
  `virbr*`) to `default`, so a `REJECT` or `DROP` target becomes `default` (an `ACCEPT` target
  is still replaced only when the guard allows it, and a zone with an empty target is set
  without it); 4.1.10 sets a `LogDenied` of `all`, `broadcast` or `multicast` to `unicast`. A
  host that is compliant and has the benchmark value everywhere changes nothing. Preflight now
  validates only the type and format of the section 4 variables: `cis_firewalld_zone_target`
  also accepts `ACCEPT` and `cis_firewalld_log_denied` also accepts `"off"` (both weaker than the
  benchmark, reported as findings; they used to stop the run). The README has a table for
  section 4. The shared `tasks/lib/` helper `firewalld_ssh_guard.yml` is unchanged apart from
  comments. Part of #58 (section 5 follows).

### Fixed

- 4.1.2 restarts a running `firewalld` right after it rewrites the `FirewallBackend` line,
  instead of at the end of the run. Before, a later control that reloaded `firewalld` in the
  same run (4.1.4, 4.1.9, 4.1.10, 4.1.11) worked against a `firewalld` that had not applied the
  corrected line: on a host where an earlier reload with a value firewalld does not know had
  left the rules half applied, that reload hung and the role lost its SSH connection. A stopped `firewalld` is still not started by 4.1.2. The
  `Restart firewalld when running` handler is removed. Fixes #64.

## [3.0.0_0.0.34]

### Changed

- Section 3: every value a control writes or expects now comes from an overridable role variable
  whose default is the benchmark value (`defaults/main.yml`, grouped by control ID), the same way
  as in sections 1 and 2. New variables cover the network protocol kernel modules
  (`cis_module_<name>_blocked` for `dccp`, `tipc`, `rds`, `sctp`, `atm` and `can`, 3.2.1 to
  3.2.6), whether the role blocks the wireless driver modules it finds (`cis_module_wireless_blocked`,
  3.1.2), whether `bluez` is installed (`cis_bluez_installed`, 3.1.3) and the value of each of the
  28 IPv4 and IPv6 kernel parameters (`cis_sysctl_net_ipv4_*` and `cis_sysctl_net_ipv6_*`, 3.3.1.1
  to 3.3.2.8). A module variable set to `false` removes the role's own `/etc/modprobe.d` drop-in
  and unloads nothing, and the control reports the module as not blocked; `cis_bluez_installed`
  set to `true` only installs the package (the role leaves its unit and configuration alone).
  Overriding a value changes what the role writes; the checks still judge the benchmark value,
  kept in `cis_expect_sysctl` in `vars/main.yml`, so a weaker value is written and reported as a
  finding on every run. The sysctl controls now enforce the configured value exactly: they change
  the host whenever the configured or the running value differs from the variable, also when the
  host is stricter than the benchmark. There are no behavior changes with the default values: every
  section 3 control accepts exactly one benchmark value, which is also the default, so a host
  value that differs from it was already replaced. Preflight validates only the type and format
  of the new variables. `cis_sysctl_net_ipv4_conf_all_forwarding` defaults to
  `cis_sysctl_net_ipv4_ip_forward`, because the kernel treats `net.ipv4.ip_forward` and
  `net.ipv4.conf.all.forwarding` as one setting, and preflight refuses the two at different values
  (otherwise 3.3.1.1 and 3.3.1.2 would undo each other on every run). The README has a table for section 3. The shared
  `tasks/lib/` helpers are unchanged apart from comments. Part of #58 (sections 4 and 5 follow).

## [3.0.0_0.0.33]

### Changed

- Section 2: every value a control writes or expects now comes from an overridable role variable
  whose default is the benchmark value (`defaults/main.yml`, grouped by control ID), the same way
  as in section 1. New variables cover whether each service package (2.1.1 to 2.1.18, 2.1.21,
  2.1.22), client package (2.2.1 to 2.2.4) and `chrony` (2.3.1) is installed
  (`cis_<package>_installed`: `true` installs it, `false` removes it with the existing safety
  logic, where a package that another package needs is kept and its units are stopped and masked
  instead), whether the graphical interface is installed and the default target (2.1.20), the
  postfix `inet_interfaces` value (2.1.19), the owner and group of `chrony.conf` (2.3.2), whether
  chronyd runs as root (2.3.3), whether crond is enabled and active (2.4.1.1), and the owner,
  group and mode of `/etc/crontab`, the cron directories and the cron and at allow and deny
  files (2.4.1.2 to 2.4.1.9, 2.4.2.1). `cis_services_keep`, `cis_time_sources`,
  `cis_cron_allow_users` and `cis_at_allow_users` keep their names and meaning;
  `cis_services_keep` wins over the package variables. Overriding a value changes what the role
  writes; the checks still judge the benchmark value, kept as `cis_expect_*` constants in
  `vars/main.yml`, so a weaker value is written and reported as a finding on every run. The fix
  now enforces the configured value exactly: it changes the host whenever the host differs from
  the variable, also when the host is stricter than the benchmark. Behavior changes with the
  default values: a host value that was stricter than the benchmark or spelled differently is
  set to the default. This covers 2.1.19 (a postfix `inet_interfaces` that was already loopback
  only, such as `localhost` or `127.0.0.1`, is rewritten to `loopback-only`), 2.1.20 (a default
  target other than `multi-user.target`, such as `rescue.target`, is linked to
  `multi-user.target`, not only `graphical.target`), 2.4.1.2 to 2.4.1.8 (a mode stricter than
  0600 on `/etc/crontab` or than 0700 on a cron directory is set to 0600 or 0700), and 2.4.1.9
  and 2.4.2.1 (an allow or deny file stricter than 0640 is set to 0640, and when the `crontab` or
  `daemon` group exists on the host a file with group root gets that group). `cis_time_sources`
  now enforces its list exactly when it is not empty: the `server` and `pool` lines in
  `/etc/chrony.conf` and in the files it includes (not the DHCP directory) become exactly the
  list; an empty list, the default, leaves the host's sources alone as before. New
  `cis_cronie_installed` and `cis_at_installed` (both default `null`, leave the package alone)
  install or remove the packages. A package variable set to `true` only installs the package: the
  role never touches its units or configuration beyond what the control says (2.3.1 does not
  enable or start `chronyd`). Behavior change with the defaults: 2.1.20 no longer removes `gdm` and `gnome-shell`
  beyond the group removal. Preflight validates
  only the type and format of the new variables. The README has a table per group of controls.
  The shared `tasks/lib/` helpers take the new inputs as optional parameters, so section 3 and
  the other users of `service_not_in_use.yml` behave as before. Part of #58 (sections 3 to 5
  follow).

## [3.0.0_0.0.32]

### Changed

- Section 1: every value a control writes or expects now comes from an overridable role variable
  whose default is the benchmark value (`defaults/main.yml`, grouped by control ID). New variables
  cover the kernel modules (`cis_module_<name>_blocked`), `/tmp` mounting and the mount options of
  each mount point, `gpgcheck` and weak dependencies, whether `libselinux`, `mcstrans` and
  `setroubleshoot` are installed, the SELinux policy, mode and boot arguments, the boot loader file
  owner, group and mode and the `/boot/efi` options, the rescue and emergency commands,
  `ConfirmSpawn`, the sysctl values of 1.5.1 to 1.5.7, the core file limit, the coredump settings,
  the crypto policy base, modules and removed algorithms, the banner paths, owner, group and mode,
  and the GDM values. Overriding a value changes what the role writes; the checks still judge the
  benchmark value, now kept as `cis_expect_*` constants in `vars/main.yml`, so a weaker value is
  written and reported as a finding. The fix now enforces the configured value exactly: it
  changes the host whenever the host differs from the variable, also when the host is stricter
  than the benchmark. Behavior changes with the default values:
  a host value that was stricter than the benchmark is set to the benchmark value. This covers
  1.5.1 to 1.5.7 (`kernel.kptr_restrict` 2 and `kernel.yama.ptrace_scope` 2 or 3 become 1, in the
  role's sysctl file and live), 1.8.3 (an idle delay below 900 becomes 900, a lock delay of 0
  becomes 5), 1.4.1 and 1.4.2 (a boot loader file with a mode stricter than 0600, or a
  `/boot/efi` entry using `fmask` and `dmask`, is rewritten to 0600 and `uid`, `gid` and `umask`),
  1.7.4 to 1.7.6 (a banner file stricter than 0644 becomes 0644), 1.5.8, 1.5.9 and 1.5.10 (an
  effective limit, `ProcessSizeMax` or `Storage` other than the configured one is replaced in
  the role's drop-in), 1.6.1 (a base policy other than `DEFAULT`, FIPS excepted, becomes
  `DEFAULT`), 1.6.2 to 1.6.4 and 1.6.7 (the role's module is appended to the policy string even
  when the policy already passes, and a changed module text is applied), 1.2.1.2 and 1.2.1.5
  (a `gpgcheck` or `install_weak_deps` value that differs from the variable is rewritten),
  1.4.3 and 1.4.4 (a rescue or emergency `ExecStart` other than the configured one gets the
  role's drop-in), 1.4.5 (a `ConfirmSpawn` setting other than the configured one is rewritten),
  1.8.1, 1.8.2 and 1.8.4 to 1.8.7 (a different value is replaced; a `WaylandEnable` line of any
  value is removed), and 1.3.1.2 and 1.3.1.3 (the arguments and the policy type of the
  variables are enforced), and 1.7.1 to 1.7.3 and 1.8.1 (the three banner files and the GDM banner
  text are replaced with `cis_banner_text` whenever they differ, also when the current text is
  compliant: a site's own banner is overwritten on the first run, so sites set their text in
  `cis_banner_text`). `cis_tmp_mount_enabled: false` only stops the role enabling `tmp.mount`; it
  never disables one the host enabled. Also new: `cis_module_<name>_blocked: false` removes the role's own
  modprobe.d drop-in, and a mount option left out of its list is removed from the fstab entry and
  the live mount. Preflight validates only the type and format of the new variables. The README has an "Overriding values" section and a
  table per group of controls. The shared `tasks/lib/` helpers take the new inputs as optional
  parameters, so sections 2 to 5 behave as before. Part of #58 (sections 2 to 5 follow).

## [3.0.0_0.0.31]

### Added

- Section 5.4, user accounts and environment, 5.4.1.1 to 5.4.3.4; this completes section 5.
  Password aging (5.4.1.1, 5.4.1.3, 5.4.1.5) sets the maximum age (365 days), the warning
  (7 days) and the inactive period (45 days) in `login.defs` and `useradd -D -f`, and with
  `chage` on every existing account that has a password hash; accounts without a hash are left
  alone. An account whose password would be expired or inactive with the new value (a last change
  date of 0 or none, or a password older than the maximum) is skipped, named in a message and
  recorded as a finding, never changed; a stricter value is never loosened. 5.4.1.4 sets
  `ENCRYPT_METHOD` in `login.defs` (SHA512, or YESCRYPT when PAM already uses it). 5.4.2.6 sets
  root's umask in `/root/.bash_profile` and `/root/.bashrc`. 5.4.2.7 gives system accounts a
  nologin shell and 5.4.2.8 locks them, behind a lockout guard: never root, the benchmark's
  exceptions, the account the role is connected as or becomes, an account with a running process
  or one in `cis_account_exceptions`; skipped accounts are reported and are findings. 5.4.3.2
  (`TMOUT`, readonly, exported, interactive shells only) and 5.4.3.4 (`umask 027`) go in one
  role-owned file, `/etc/profile.d/zz-cis-rhel9.sh`, judging every file the shells read; a weaker
  setting in a file the role does not own is a finding with its file and line. 5.4.3.3 sets
  `UMASK` in `login.defs`. 5.4.3.1 (Level 2) removes `nologin` lines from `/etc/shells`. 5.4.1.2
  (manual, Level 2), 5.4.1.6 and 5.4.2.1 to 5.4.2.5 (audit-only) report what they found and
  change nothing; they are listed in `docs/review-controls.md`. New variables `cis_pass_max_days`
  (365), `cis_pass_warn_age` (7), `cis_inactive_days` (45), `cis_umask` (`"027"`), `cis_tmout`
  (900) and `cis_account_exceptions` (`[]`), validated at preflight. New
  `tests/check_accounts_scan.py`, run in CI. Part of #9.

## [3.0.0_0.0.30]

### Added

- Section 5.3, PAM and authselect, 5.3.1.1 to 5.3.3.4.4. The role changes PAM only through
  authselect, never by editing `/etc/pam.d`. 5.3.1.1 to 5.3.1.3 check `pam`, `authselect` and
  `libpwquality` against the minimum version the benchmark names (1.5.1-14, 1.2.6-1, 1.4.4-8)
  and upgrade a package only when it is missing or below that. 5.3.2.1 moves a host authselect
  does not manage to a custom profile of its own, `cis-rhel9` (variable `cis_authselect_profile`,
  a copy of `sssd`), selected with `--force` and a backup (`authselect backup-restore` undoes it),
  with `with-faillock`, `with-pwhistory` and `without-nullok` enabled for the selected controls;
  a host already on an authselect profile keeps it and only gets the features enabled.
  A lockout guard renders what authselect would write before anything is selected and refuses,
  with a finding, when it names a PAM module or name service library that is not installed,
  would drop a module or name service the host uses now, or cannot be rendered; after a change
  the role checks `authselect check`, opens a new connection and runs a become task. 5.3.2.2 to
  5.3.2.5 check the modules in `system-auth` and `password-auth` (5.3.2.2 and 5.3.2.4 enable the
  feature). 5.3.3.x write the settings to the module configuration files: `deny` and
  `unlock_time` (and for Level 2 5.3.3.1.3 `even_deny_root`) to `/etc/security/faillock.conf`;
  `difok`, `minlen`, `maxrepeat`, `maxsequence`, `dictcheck` and `enforce_for_root` to the role's
  own `/etc/security/pwquality.conf.d/zz-cis-rhel9.conf`; `remember` and `enforce_for_root` to
  `/etc/security/pwhistory.conf`. Compliance is judged on the value in effect (libpwquality's
  last-file-wins order), a stricter value is never loosened, and a value in a file the role does
  not own that still wins is a finding with its file and line. Arguments on PAM lines that
  override the files are judged from the active stacks and fixed through the templates of the
  role's own profile (`authselect apply-changes`); on another profile only the features
  (`without-nullok`) can fix them and the rest is a finding. 5.3.3.2.3 (manual) reports the
  complexity settings in effect. New variables `cis_authselect_profile`, `cis_faillock_deny` (5),
  `cis_faillock_unlock_time` (900), `cis_faillock_root_unlock_time` (60), `cis_pwquality_difok`
  (2), `cis_pwquality_minlen` (14), `cis_pwquality_maxrepeat` (3), `cis_pwquality_maxsequence`
  (3) and `cis_pwhistory_remember` (24), validated at preflight. New `tests/check_pam_scan.py`,
  run in CI. Part of #9.

## [3.0.0_0.0.29]

### Added

- Section 5.2, sudo and su, 5.2.1 to 5.2.12. The role writes its sudo `Defaults` lines
  (5.2.4 `use_pty`, 5.2.5 `logfile`, 5.2.8 `!pwfeedback`, 5.2.9 `!visiblepw`, 5.2.10
  `timestamp_timeout`, 5.2.11 `timestamp_type`) to one file, `/etc/sudoers.d/zz-cis-rhel9`
  (mode 0440), named to sort last because sudo applies the last `Defaults` line it reads. Each
  control judges all the sudoers files sudo reads, not one, writes a line only when the
  effective value is not compliant (a stricter value is never loosened), validates every
  write with `visudo -cf` and checks the whole configuration with `visudo -c`. A
  non-compliant line elsewhere that would still win (a later file, a line after the
  `#includedir` line, or a user, host, command or runas scoped line) is a finding with its
  file and line; the role edits none of them. 5.2.1 installs sudo; 5.2.2 and 5.2.3 set owner
  and mode on the sudoers files and `/etc/sudoers.d`. 5.2.6 (Level 2, still in
  `cis_default_exclusions`) and 5.2.7 remove the `NOPASSWD:` tag and `!authenticate` from
  sudoers files the role does not own, with `visudo -cf` validation, except lines that give
  the account the role is connected as its sudo when no become password is set for the run:
  those are left alone with a message and are a finding. 5.2.12 adds
  `auth required pam_wheel.so use_uid group=sugroup` to `/etc/pam.d/su` after `pam_rootok`
  and creates the group empty; members found in it are a finding and are never removed. New
  variables `cis_sudo_logfile` (`/var/log/sudo.log`), `cis_sudo_timestamp_timeout` (15) and
  `cis_su_group` (`sugroup`), validated at preflight. New `tests/check_sudoers_scan.py`,
  run in CI. Part of #9.

## [3.0.0_0.0.28]

### Added

- Section 5.1, SSH server, 5.1.1 to 5.1.23. The role writes its sshd settings to one
  drop-in, `/etc/ssh/sshd_config.d/00-cis-rhel9.conf`, which sorts before `50-redhat.conf`
  because sshd uses the first value it reads for most keywords (`MaxStartups` takes the last,
  so a later file can override 5.1.18, which is then a finding). Each control judges the effective
  configuration with `sshd -T` (and `sshd -T -C` for the role's own account, so Match
  blocks are seen), writes a line only when the value is not compliant, validates it with
  `sshd -t -f`, and a handler checks the whole configuration with `sshd -t` and reloads
  sshd (never a restart) only when it is running. A value an earlier file sets is a finding;
  the role edits no file it does not own. 5.1.1 to 5.1.4 set owner and mode on `sshd_config`,
  its `.conf` drop-ins, the drop-in folder (0700) and the host keys, which are found from
  `sshd -T` and a glob (a private key keeps the `ssh_keys` group). 5.1.5 to 5.1.7 remove weak
  ciphers, key exchanges and MACs through the system crypto policy, the same modules as
  1.6.2 to 1.6.4, and reload sshd. 5.1.9 sets `Banner /etc/issue.net`. 5.1.10 to 5.1.23 set
  the remaining options. 5.1.8 writes new variables `cis_sshd_allow_users`,
  `cis_sshd_allow_groups`, `cis_sshd_deny_users` and `cis_sshd_deny_groups` (default `[]`)
  only when the account the role is connected as stays allowed; with all four empty it is a
  finding and changes nothing. 5.1.21 does not run while the role is connected as root over
  SSH. New variables `cis_sshd_client_alive_interval` (15), `cis_sshd_client_alive_count_max`
  (3), `cis_sshd_login_grace_time` (60), `cis_sshd_log_level` (`INFO`), `cis_sshd_max_auth_tries`
  (4), `cis_sshd_max_startups` (`10:30:60`) and `cis_sshd_max_sessions` (10), validated at
  preflight. 5.1.11 and 5.1.12 are Level 1 on a workstation and Level 2 on a server.
  Part of #9.

### Changed

- The crypto policy controls 1.6.1 to 1.6.4 and 1.6.7 now also reload sshd (through the
  same handler, only when it is running) after they change the policy, so a running sshd
  reads the new algorithm lists.

## [3.0.0_0.0.27]

### Added

- Section 4.1, Level 2 and manual firewalld controls, which completes section 4: 4.1.10
  sets `LogDenied` to `cis_firewalld_log_denied` only when it is `off`, with
  `firewall-cmd --set-log-denied` when `firewalld` runs and in `firewalld.conf` otherwise;
  4.1.11 blocks the ICMP `timestamp-request` and `timestamp-reply` types permanently in each
  active zone bound to an interface other than `lo` or `virbr*` whose target is `default`
  (removing them from the list when icmp-block-inversion is on) and reloads `firewalld`
  once, and a runtime-only difference is fixed by the reload alone. Neither restricts SSH.
  4.1.5, 4.1.6, 4.1.7 and 4.1.8 are manual: the role prints the loopback interface rules,
  the loopback address rules, the active zones' services and ports and the default zone,
  and changes nothing; 4.1.8 is a lockout risk. New variable `cis_firewalld_log_denied`
  (default `unicast`, or `all`, `broadcast` or `multicast`), validated at preflight.
  Part of #8.

## [3.0.0_0.0.26]

### Added

- Section 4.1 firewalld basics: 4.1.1 installs `firewalld`; 4.1.2 sets `FirewallBackend`
  to `nftables` only when it is explicitly `iptables` and restarts `firewalld` only when it
  runs; 4.1.3 unmasks, enables and starts `firewalld.service`; 4.1.4 sets the permanent
  target of active zones that are `ACCEPT` or empty and reloads `firewalld`, and reloads
  alone on a runtime and permanent mismatch; 4.1.9 stops, disables and masks
  `nftables.service` when it is enabled or active and removes `iptables-services` and `ufw`
  when nothing else needs them. Starting `firewalld` (4.1.3) and replacing an `ACCEPT`
  target (4.1.4) happen only when SSH is already allowed in the zone that applies to the
  role's own connection; otherwise the host is left unchanged and the control is a finding
  to fix by hand. New variable `cis_firewalld_zone_target` (default `default`, or `REJECT`
  or `DROP`), validated at preflight. Part of #8.

## [3.0.0_0.0.25]

### Added

- Section 3.3.2 controls, the IPv6 kernel parameters 3.3.2.1 to 3.3.2.8, using the same
  sysctl logic as 3.3.1: each sets one parameter to 0. They are skipped with no finding
  when IPv6 is disabled (the `ipv6` module parameter `disable` is missing or not 0, or the
  `all` and `default` `disable_ipv6` sysctls are both 1), which preflight records in the
  new fact `cis_ipv6_disabled`. IPv6 forwarding (3.3.2.1, 3.3.2.2) is set to 0, so hosts
  that route IPv6 or run containers or libvirt with IPv6 networking must list those IDs in
  `cis_exclusions`; hosts that rely on the kernel's router-advertisement handling must list
  3.3.2.7 and 3.3.2.8. Part of #7.

## [3.0.0_0.0.24]

### Added

- Section 3.3.1 controls, the IPv4 kernel parameters 3.3.1.1 to 3.3.1.20, using the same
  sysctl logic as 1.5.1 to 1.5.7: the role writes a late-sorting file under
  `/etc/sysctl.d/` and sets the running value, and a conflicting value in
  `/etc/sysctl.conf` is a finding. IPv4 forwarding (3.3.1.1 to 3.3.1.3) is set to 0, so hosts
  that route or run rootful containers or libvirt NAT must list those IDs in
  `cis_exclusions`. 3.3.1.1 is Level 1 on a workstation and Level 2 on a server. Part of #7.

## [3.0.0_0.0.23]

### Added

- Section 3.1 and 3.2 controls. 3.1.1 prints whether IPv6 is disabled for review. 3.1.2
  (Level 1 Server) finds the driver module of every wireless interface and blocks,
  blacklists and unloads it; a host with no wireless interface passes, and a driver that
  cannot be unloaded or found is a finding. 3.1.3 removes `bluez` when nothing else needs
  it, otherwise stops and masks `bluetooth.service` (Level 1 Server, Level 2 Workstation;
  `cis_services_keep` skips it). 3.2.1 to 3.2.6 block, blacklist and unload the `dccp`,
  `tipc`, `rds`, `sctp`, `atm` and `can` kernel modules. Part of #7.

## [3.0.0_0.0.22]

### Fixed

- Preflight now stops the run when `cis_cron_allow_users` or `cis_at_allow_users` is not a
  list, or has an item that is not a plain login name (a typo with a space, a leading digit,
  a trailing newline, an empty string, a number), and names the rejected items. Before, such items were dropped
  without any message. #44

## [3.0.0_0.0.21]

### Added

- Section 2.3 and 2.4 controls. 2.3.1 installs chrony. 2.3.2 appends the new `cis_time_sources`
  lines to `/etc/chrony.conf` when chrony has no `server` or `pool` source (included files
  are followed; DHCP sources under `/run/chrony-dhcp` are ignored) and reports a finding when
  none is configured and the list is empty. 2.3.3 removes only `-u root` from the
  `OPTIONS` in `/etc/sysconfig/chronyd`. Both restart chronyd only when it is running.
  2.4.1.1 unmasks, enables and starts crond. 2.4.1.2 to 2.4.1.8 set root:root and remove
  group and other access on `/etc/crontab` and the `/etc/cron.*` directories, skipping
  missing paths and reporting symlinks. 2.4.1.9 and 2.4.2.1 create the cron and at allow
  files when missing, fix owner, group and mode of the allow and deny files, and add the
  users in the new `cis_cron_allow_users` and `cis_at_allow_users` (never removing any).
  With the empty defaults, a host that had no allow file ends up with an empty one, so only
  root can use `crontab` or `at`. The cron and at controls pass when `cronie` or `at` is not
  installed. Part of #6.

## [3.0.0_0.0.20]

### Fixed

- `LICENSE` no longer says parts of the role are adapted from the RHEL 7 and RHEL 8
  projects or misstates their licenses; it is the plain MIT license. The README credits
  those projects for the structure and approach, says no code is copied from them and
  lists each one's actual license. Fixes #39.

## [3.0.0_0.0.19]

### Added

- Section 2.1.19 to 2.1.23 and 2.2 controls. 2.1.19 passes a host with no mail transfer
  agent or one that listens only on loopback for the mail ports; it sets postfix to
  `loopback-only` (restarting it only when running) and reports any other agent that
  listens more widely. 2.1.20 (Level 2 Server, skipped by default) fails on the "Server with GUI"
  group, gdm or gnome-shell, or a graphical default target; it marks the minimal and
  Server environments as installed first (without installing them, so packages other
  controls removed stay removed) so sshd stays, removes the group and the leftover packages,
  sets the default target to `multi-user.target` and flags a pending reboot while the
  graphical target is still running. 2.1.21 and 2.1.22 remove the X server and Xwayland
  together with everything that depends on them. 2.1.23 prints the listening sockets
  for review. 2.2.1 to 2.2.4 remove the ftp, openldap-clients, telnet and tftp clients
  unless another installed package needs them, which is a finding. Part of #6.
- `cis_services_keep` also skips 2.1.19 to 2.1.22. Part of #6.

## [3.0.0_0.0.18]

### Added

- `docs/review-controls.md`: for each implemented audit-only and manual control, what the
  role reports and what is left for you to decide; the controls skipped by default and why;
  and the controls that behave differently between RHEL 9 minor releases. The README and
  `docs/controls.md` link to it. Fixes #12.
- `tests/check_controls.py` also fails when that page does not list exactly the
  implemented audit-only and manual controls, with their dispositions, and exactly
  `cis_default_exclusions`. Fixes #12.

## [3.0.0_0.0.17]

### Fixed

- The README status now lists the implemented control ranges as bullets instead of one
  run-on sentence with missing commas. Fixes #35.

## [3.0.0_0.0.16]

### Added

- Controls 2.1.1 to 2.1.18, the services that should not be in use: autofs, avahi, cockpit,
  dhcp server, dns server, dnsmasq, samba, ftp server, message access servers (dovecot,
  cyrus-imapd), nfs server, print server (cups), rpcbind, rsync daemon, snmp, telnet
  server, tftp server, web proxy (squid) and web servers (httpd, nginx). On each host the
  role removes an installed service package with dnf when no other installed package needs
  it. When another package needs it, the package stays and the service's units (services,
  sockets, paths) are stopped and masked; the same applies to a unit that exists with none
  of its packages installed. Dependent packages are never removed. A masked, inactive unit
  is compliant. Audit mode only reports. New variable `cis_services_keep` (default `[]`)
  lists the CIS IDs of services the site needs; those controls are skipped with no finding.
  Shared logic is in `tasks/lib/service_not_in_use.yml`. Part of #6.

### Changed

- `docs/controls.md` marks the 18 controls implemented. Part of #6.

## [3.0.0_0.0.15]

### Added

- Controls 1.7.1 to 1.7.6 (command-line warning banners) and 1.8.1 to 1.8.7 (GNOME Display
  Manager), 13 controls. 1.7.1 to 1.7.3 write `cis_banner_text` to `/etc/motd`, `/etc/issue`
  and `/etc/issue.net` when the file holds a login escape or the OS name (an empty
  `/etc/motd` is compliant); a compliant file is left alone. 1.7.4 to 1.7.6 set root:root
  and 0644 or stricter; a symlink is a finding. The 1.8 controls run only when GDM is
  installed: 1.8.1 to 1.8.5 write system-wide dconf keys with locks (login banner, user
  list, idle and lock delay, automount, autorun) and run `dconf update`, checking the
  compiled value; 1.8.6 disables XDMCP and 1.8.7 removes `WaylandEnable=false` in
  `/etc/gdm/custom.conf`, flagging `cis_reboot_required` while GDM has not restarted since
  the file changed. New variables `cis_banner_text`, `cis_gdm_idle_delay` (900) and
  `cis_gdm_lock_delay` (5). Shared logic is in `tasks/lib/banner.yml`,
  `banner_access.yml`, `dconf.yml` and `gdm_custom.yml` (#5).

### Changed

- `docs/controls.md` marks the 13 controls implemented (#5).

## [3.0.0_0.0.14]

### Added

- Controls 1.6.1 to 1.6.7 (system-wide crypto policy), 7 controls. The checks read the
  effective policy and, for the MAC and SSH controls, the generated OpenSSH back-ends.
  Fixes change the policy string with `update-crypto-policies --set`, keeping the base
  policy and every module in it: 1.6.1 replaces a LEGACY base with DEFAULT, 1.6.2 appends
  `NO-SHA1`, 1.6.3 and 1.6.4 write and append the role's own `CIS-NO-WEAKMAC` and
  `CIS-NO-SSHCBC` modules only on a host that needs them, and 1.6.7 (Level 2) appends `PQ`
  when the release ships it, otherwise it is a finding. 1.6.5 and 1.6.6 only report.
  The role restarts no service: `cis_reboot_required` is set, in both modes, while the
  policy state is newer than the boot. Shared logic is `tasks/lib/crypto_policy.yml` (#5).

### Changed

- `docs/controls.md` marks the 7 controls implemented (#5).

## [3.0.0_0.0.13]

### Added

- Controls 1.4.1 to 1.4.5 (boot loader) and 1.5.1 to 1.5.10 (kernel and process
  hardening), 15 controls. 1.4.1 writes the boot loader password hash from the new
  `cis_grub_password_hash` variable (default empty) to `/boot/grub2/user.cfg`; with the
  variable empty it only reports. 1.4.2 sets 0600 root:root on the grub2 files and
  `uid=0,gid=0,umask=0077` on the `/boot/efi` fstab entry. 1.4.3 and 1.4.4 (Level 2) keep
  the root password prompt in rescue and emergency mode. 1.4.5 removes
  `systemd.confirm_spawn` from the boot entries and `ConfirmSpawn=yes` from the systemd
  configuration. 1.5.1 to 1.5.7 (1.5.2 is Level 2) set the sysctl values in a role-owned
  file that overrides vendor files, and set the running value. 1.5.8 sets a hard core
  limit of 0, and 1.5.9 and 1.5.10 set `ProcessSizeMax=0` and `Storage=none` for
  systemd-coredump. A setting that another file overrides is a finding. 1.4.2 and 1.4.5
  set `cis_reboot_required` when the live state still differs. Shared logic is
  `tasks/lib/sysctl.yml`, `sulogin_unit.yml` and `coredump.yml` (#5).

### Changed

- `docs/controls.md` marks the 15 controls implemented (#5).

## [3.0.0_0.0.12]

### Added

- Controls 1.2.1.1 to 1.2.2.1 (package manager) and 1.3.1.1 to 1.3.1.8 (SELinux), 14
  controls. 1.2.1.2 sets `gpgcheck=1` in `/etc/dnf/dnf.conf` and in every repository file
  section that turns it off, except `redhat.repo`, which subscription-manager owns: a
  repository there with `gpgcheck=0` is a finding and is never edited. 1.2.1.5 (Level 2)
  sets `install_weak_deps=False`. 1.2.1.3 (repo_gpgcheck, Level 2), 1.2.1.1, 1.2.1.4,
  1.2.2.1 (pending updates; an unreadable `dnf check-update` reports unknown and never
  fails the run) and 1.3.1.6 (processes in `unconfined_service_t`) only report. 1.3.1.1,
  1.3.1.7 and 1.3.1.8 install `libselinux` and remove `mcstrans` and `setroubleshoot`
  (1.3.1.8 is Server only). 1.3.1.2 removes `selinux=0` and `enforcing=0` from every boot
  entry with `grubby`. 1.3.1.3 sets `SELINUXTYPE=targeted`. 1.3.1.4 moves a disabled
  configuration to the mode SELinux is running in (permissive when it is not running), so
  it never lowers an enforcing host. 1.3.1.5 (Level 2) sets enforcing in the configuration
  and at runtime. The SELinux controls read the state once and share it, so the Level 1
  and Level 2 controls do not undo each other (#5).
- Leaving the disabled SELinux state creates `/.autorelabel` and sets
  `cis_reboot_required`, as do a boot entry fix while the running kernel still has
  `selinux=0` or `enforcing=0`, and a policy type change while another policy is loaded.
  A host that is not running SELinux is switched to enforcing by 1.3.1.5 only on a run
  after that reboot (#5).
- Package facts are gathered once in preflight for the controls that read installed
  packages (#5).

## [3.0.0_0.0.11]

### Added

- Controls 1.1.2.1.1 to 1.1.2.7.4 (26 mount controls). 1.1.2.1.1 enables systemd's
  `tmp.mount` when `/tmp` is not already a mount, without starting it, because mounting
  tmpfs over a live `/tmp` would hide files running services hold there; the mount
  appears at the next boot, and until then the control reports that a reboot is pending.
  The `nodev`, `nosuid` and `noexec` controls for `/tmp`, `/dev/shm`, `/home`, `/var`,
  `/var/tmp`, `/var/log` and `/var/log/audit` act only when the mount exists (for `/tmp`,
  when `tmp.mount` is enabled): they add the option to the `/etc/fstab` entry (a new entry
  for `/dev/shm`) or to a `tmp.mount` drop-in, and remount the live mount. A control that
  cannot be fixed is recorded as a finding and does not fail the run. The audit compares
  the live options. The separate-partition controls (1.1.2.2.1 and 1.1.2.x.1) only report.
  Shared logic is `tasks/lib/mount_option.yml` and `tasks/lib/mount_separate.yml` (#5).
- `cis_reboot_required` (default `false`), set by any control whose fix only takes effect
  after a reboot, and printed in the end-of-run summary. The role never reboots (#5).

### Changed

- `docs/controls.md` marks the 26 mount controls implemented (#5).

## [3.0.0_0.0.10]

### Fixed

- The titles of controls 7.1.2, 7.1.4, 7.1.6 and 7.1.8 in `docs/controls.md` had lost the
  space after the backup file name (`/etc/passwd- is configured`) (#25).

## [3.0.0_0.0.9]

### Fixed

- The placeholder task files for sections 2 to 7 no longer warn that a noop task does
  not support a `when` conditional. They now use a `debug` task that prints only at
  `-v` and above (#22).

## [3.0.0_0.0.8]

### Added

- Controls 1.1.1.1 to 1.1.1.10 (cramfs, freevxfs, hfs, hfsplus, jffs2, overlay,
  squashfs, udf, firewire-core and usb-storage kernel modules). A module that
  is not shipped for the running kernel passes; otherwise it must be blocked from loading
  (`install ... /bin/false`), blacklisted and not loaded. Remediate mode writes
  `/etc/modprobe.d/<module>.conf` (root:root, 0644) and unloads the module, then checks
  again; a control that still fails (a module in use, or a conflicting `install` line
  elsewhere) is recorded as a finding and does not fail the run. Audit mode only reports.
  The shared logic is `tasks/lib/kernel_module.yml` (#5).
- Control 1.1.1.11 (manual) lists the loaded filesystem kernel modules for review (#5).
- A Status column (`planned` or `implemented`) in every control table of
  `docs/controls.md`. `tests/check_controls.py` accepts only those values and fails when
  an implemented control has no task file, a planned control has one, or a control task
  file is not at the path the inventory implies (#5).

### Changed

- `tasks/section-1/level-1.yml` and `level-2.yml` import the section 1.1.1 control
  files instead of the placeholder task (#5). This also removes the noop `when` warning
  for section 1 (#22).

## [3.0.0_0.0.7]

### Added

- `cis_benchmark` in `vars/main.yml` records the benchmark document the role implements:
  title, version (3.0.0) and date (2026-08-28). `docs/controls.md` states the same in its
  header (#17).
- Preflight prints the benchmark title and version, and the end-of-run summary includes
  them (#17).
- `tests/check_benchmark_version.py`, run by CI, fails unless `cis_benchmark`, the
  `docs/controls.md` header and the version prefix of the newest CHANGELOG entry agree.
  CI now also runs `tests/check_controls.py` (#17).

## [3.0.0_0.0.6]

### Added

- ansible-lint configuration (`.ansible-lint`, `production` profile) and a GitHub
  Actions workflow that runs it, plus `ansible-playbook --syntax-check` of
  `tests/syntax.yml`, on pushes and pull requests to `develop`, `main`, `release/**`,
  `feature/**`, `bugfix/**` and `hotfix/**` (#13). The toolchain is pinned in
  `tests/requirements.txt`: Ansible 8.7.0 and ansible-lint 6.22.2, on Python 3.9.
- The README and `CLAUDE.md` describe running the lint locally.

### Changed

- `meta/main.yml` sets `role_name` and `namespace`, so the role name is valid whatever
  the checkout folder is called (#13).
- The auditd reload handler waives ansible-lint's `command-instead-of-module` rule,
  because auditd refuses the service module (#13).

## [3.0.0_0.0.5]

### Added

- Audit mode (#4): `cis_audit_only` (default `false`) checks and reports without
  changing the host, and `cis_fail_on_findings` (default `false`) fails each host that
  ends the run with findings. Preflight rejects values that are not true or false.
- A shared control pattern: a read-only check, remediation only when not in audit mode,
  and `tasks/finding.yml` to record a finding. It is documented in `CLAUDE.md` and in the
  header of `tasks/finding.yml` (#23).
- An end-of-run summary per host listing the failing CIS IDs. Selected audit-only and
  manual controls always count as findings; their IDs come from the new
  `cis_control_dispositions` map in `vars/controls.yml`, which mirrors `docs/controls.md`.
- `tests/check_controls.py` fails when `vars/controls.yml` and `docs/controls.md`
  disagree on IDs, levels, dispositions or totals, and `tests/audit-summary.yml`
  exercises the summary and failure behavior without a RHEL 9 host.

## [3.0.0_0.0.4]

### Added

- Level and profile selection (#3): `cis_apply_level_2` (Level 1 by default, Level 2
  includes Level 1), `cis_profile` (`server` or `workstation`) and `cis_exclusions`.
- `cis_default_exclusions` skips 2.1.20, 2.1.21, 2.1.22 and 5.2.6 by default because
  they can lock out or disrupt a host; override it to run them.
- `vars/controls.yml` records the level of each of the 352 controls per profile, and
  preflight computes `cis_selected_controls`, the list every control task tests.
- Preflight fails with a clear message on an invalid `cis_profile`, a
  `cis_apply_level_2` that is not true or false, a non-list exclusion variable, or an
  unknown CIS ID in the exclusions.

## [3.0.0_0.0.3]

### Changed

- Versions now start with the CIS benchmark version the role implements, for example
  `3.0.0_0.0.3` for role version 0.0.3 on benchmark v3.0.0. Earlier entries are renamed
  to match (#15).
- The role's own version keeps counting when the benchmark version changes, and older
  benchmarks are maintained on `support/<benchmark>` branches (#15).

## [3.0.0_0.0.2]

### Added

- Role skeleton (#2): `defaults/`, `vars/`, `tasks/`, `handlers/` and `meta/` at the repo
  root, with empty placeholder task files for each section (1 to 7) and level.
- Preflight check: the role stops with a clear message unless the host is RHEL 9, and
  records the minor release in `cis_rhel_minor_release` (a string such as `"4"`; compare
  with `| int`).
- Handlers for sshd, rsyslog, chronyd, auditd (reload and rule load) and sysctl reload.
- Role metadata: MIT license, Ansible 2.15 minimum, EL 9 platform, and the
  `ansible.posix` and `community.general` collections.

## [3.0.0_0.0.1]

### Added

- Project setup: README, license, contributor notes and release placeholder.
- Control inventory (`docs/controls.md`) listing every CIS RHEL 9 Benchmark v3.0.0
  recommendation with its profile and planned disposition.
- Stated requirements: Ansible 8.7 (ansible-core 2.15) or later on the control node, with
  the bundled `ansible.posix` and `community.general` collections.
