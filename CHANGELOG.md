# Changelog

All notable changes to this project are documented in this file.

## Unreleased

### Added
- XDP can revoke TCP and UDP admission at socket close, independently of
  the controller and packet relay. The controller verifies replacements
  against live socket cookies, holders, systemd units and container bindings.
  `axdp backend` and dashboard Health show which listener source is active.
  Upgrade the launcher, controller, BPF programs and maps together and
  restart once for the new `listen_gate` map and `listener_watch.o`.
- Running `axdp` without arguments opens the dashboard. Use `axdp stats`
  for the previous statistics report. The installed shortcut can use an
  existing passwordless sudo authorization for `axdp tui` in a terminal.
- In `axdp tui`, **/** finds services, modules, maps and pages. **!** opens
  health issues with suggested next steps. Handler forms now flag drafts,
  show changed values and support **n** for next change and **u** for undo.
  Refreshed lists follow the selected object when rows move.
- Apply SYN Cookie parameters from Handlers or `axdp handler apply syncookie`
  without restarting a running XDP controller or replacing its hooks. The
  controller verifies kernel readback and keeps unrelated file edits pending.
  Upgrade the launcher and controller together and restart once to enable
  live updates. Module enable and disable still use normal activation.
- `[xdp.tcp_cache]` controls established TCP caching, per-CPU capacity
  (256 to 4096 slots in powers of two) and reply hints. The defaults keep
  256 slots and hints enabled. Upgrade the program, maps and controller
  together once, then use SIGHUP to resize the cache. Set `slots_per_cpu`
  to `"auto"` for the daemon to adjust capacity using per-CPU slot activity.
- Enabled SYN-cookie guards in `auto` mode can challenge earlier based on
  recent traffic, successful TC handoffs and TCP accept queue pressure.
  The module remains off by default. Set `modules.syncookie.adaptive = false`
  for fixed thresholds. Upgrade XDP and TC programs together with the
  shared `sync_feedback` map.
- XDP counts IPv4 and IPv6 fragments by position. The opt-in
  `firewall.ip_fragments = "tracked"` mode admits ordered UDP and established
  TCP fragments under current policy and leaves reassembly to Linux. Managed
  port handlers and TCP profiles continue to reject fragmented service
  traffic. The default remains `"drop"`. Upgrade the BPF program and maps
  together for the new fragment state, handler bindings and counters.
  Rebuild custom handlers that declare `pkt_counters` with the matching
  SDK headers before upgrading.

### Changed
- TCP replies can skip the per-CPU scope probe on ports that have never
  populated the ingress cache. The new shared `tcp_fast_ports` map uses
  64 KiB. Linux conntrack still confirms the reply exception.
- Established TCP flows can reuse an authorized address and interface
  scope on the same CPU. Port policy, handler changes and cookie checks
  remain live. TCP and UDP skip dispatch work on ports without a handler.
- TCP rate limits and SYN-cookie policy now share one `tcp_port_cfg`
  record per port. Upgrade the controller, programs and maps together.
  Install port handlers through the managed loader so their presence
  markers are published before the programs.

### Fixed
- XDP keeps approved TCP `SO_REUSEPORT` traffic flowing across an identical
  listener addition and one early close in the same process or a verified
  forked worker. The kernel rechecks the surviving socket and its holder.
  Unverified additions and the last close still suspend the port.
- Effective port lists reflect a kernel suspension before the next policy
  update. Reloading a withdrawn grant suspends the affected group before
  discovery. Identical approved reuseport sockets can continue serving while
  a peer closes. Published TCP and UDP ports on guarded XDP expire when
  the controller can no longer refresh runtime evidence.
- `axdp handler list` and the dashboard verify SYN Cookie against the same
  managed interfaces. Health and Handlers count each loaded module once
  and report the SYN Cookie runtime switch separately.
- The controller now verifies both SYN-cookie hooks and runtime settings
  before opening protected TCP ports. Checks are shared across endpoints.
  TC skips tuple lookups on ports that have never issued a challenge.
- Built-in module settings and drafts reject misspelled fields, invalid
  overrides and values outside the runtime map ranges. Zero ICMP rate
  selects 100 packets per second on both backends.
- Out-of-order timestamps on multiple CPUs no longer refill an empty ICMP
  bucket. Large ICMP limits and SYN-cookie deadlines no longer wrap.
- Port-wide SYN shedding ends at window rollover. During cooldown the
  guard challenges new connections instead of extending a blanket drop.
  CPUs share one atomic port count and lock only on window changes.
- The installer checks all three staged shell entry points individually.
  Upgrades check target XDP ownership before choosing a backend and preserve
  unrelated attachments on removed interfaces unless explicitly approved.
- The first reconciliation now schedules retries on discovery or apply
  failure, including on backends without a separate map verifier.
- A failed policy update no longer closes every authorized service. Ports that
  the update did not touch keep their confirmed admission; only the ports it
  was changing stay closed until an update completes. Everything is still
  closed when a revocation fails, when protection shared by all ports (runtime
  flags such as the bogon filter) cannot be written, or when the failure
  happens before the daemon has confirmed its first update after a start.
- Adding, restarting, or removing one service no longer briefly closes the
  other authorized ports while the change is applied.
- A failing update is retried with increasing pauses (up to 30 seconds) instead
  of every 0.4 seconds. Service changes and configuration reloads still apply
  immediately and restart the retry schedule.
- Enabling the ICMP module through a configuration reload when its handler
  cannot be loaded (for example, the kernel module is not built yet) no longer
  fails every policy update. ICMP stays off and is reported by the daemon log
  and `axdp status`; other policy keeps being applied.
- The dashboard no longer keeps a CPU core busy after an input prompt or the
  module settings page is closed.
- The bogon filter no longer drops replies to TCP and UDP connections that the
  host opened itself to a private or reserved address (a VPC resolver, a
  metadata service, a private NTP server). It still drops such sources when
  they start the conversation, and always drops sources that are never valid
  on the wire (loopback, multicast, reserved).
- The nftables backend no longer drops IPv6 neighbour discovery from
  link-local or unspecified sources while the bogon filter is on.
- The nftables backend works again with a single-family table
  (`[nftables] family = "ip"` or `"ip6"`). Its endpoint rules carried a family
  selector that nft accepts only in an `inet` table, so every policy update
  was refused.
- The daemon, the dashboard and `axdp` port listings release kernel map read
  buffers as soon as each read finishes instead of holding them until Python's
  garbage collector runs. Memory use stays flat instead of climbing by tens of
  megabytes (hundreds with the dashboard open on Python 3.14).
- The XDP backend looks up each zone interface once per policy update instead
  of once per port and endpoint. With the default `tailscale0`/`wg0` zone
  interfaces absent, an update on a host with many services no longer takes
  seconds or starts thousands of `modprobe` helpers, and "Configured zone
  interface does not exist" is logged once per update.
- `axdp tui` works on limited terminals such as serial consoles and rescue
  shells: it starts on `vt100`, `ansi` and monochrome terminals instead of
  exiting, marks the selected row and the active tab in reverse video where
  colours are unavailable, and draws frames, meters and graphs in plain ASCII
  when the locale is not UTF-8 (for example under `LC_ALL=C`) or when asked to
  with `sudo AUTO_XDP_TUI_GLYPHS=ascii axdp tui`. A terminal it cannot use
  (`TERM` unset or unknown, `dumb`, or output that is not a terminal) is
  reported in one line that says what to change.
- With SELinux in enforcing mode (seen on RHEL 10), the systemd service could
  not use the XDP backend and ran on nftables without saying why. Its launcher
  was left in systemd's own SELinux domain, where `ip` and `tc` may not use the
  BPF programs the service loaded and the launcher cannot write its temporary
  files. Both service units now start inside the service domain; reinstalling
  or upgrading rewrites them. A handler egress dispatcher that cannot be
  attached is now reported with the interface that failed and `tc`'s own
  reason. The installer and `axdp` still have to be run from an unconfined
  session (the default for root logins) on such hosts.
- Upgrading with `bash setup_xdp.sh` as an ordinary user works again. The
  installer reads the existing installation's root-only configuration and state
  through sudo instead of stopping at "Validating candidate configuration".
  Copies of root-only files are kept in a private directory and removed when
  the installer exits.
- An upgrade started from inside the source checkout no longer fails at the
  backend step when the ICMP module is enabled. The runtime and the launcher
  imported the `auto_xdp/` directory of the working directory instead of the
  installed package, so the handler object was looked up in the checkout; `axdp
  sync` run from a checkout of another version had the same problem. Every
  Python start made by the runtime now ignores the working directory.
- An interrupted installation is recovered no matter which directory the
  installer is started from.
- On distributions whose sudo does not search `/usr/local/bin` (RHEL,
  AlmaLinux, Rocky Linux, Fedora), the commands printed by the installer
  summary and by `axdp` are spelled `sudo /usr/local/bin/axdp ...`, so they run
  as printed. Output is unchanged where `sudo axdp` works.
- `axdp help`, usage errors and the `needs root; try: sudo ...` hint work again
  for an ordinary user on an installed host. The CLI no longer stops with
  `Permission denied` on the root-only `/etc/auto_xdp/auto_xdp.env`; commands
  that need its settings say that the file cannot be read and exit 77.
- `axdp enable` reports the backend the launcher actually settled on. It used
  to print whichever backend looked healthy right after the service restart,
  which could be XDP a few seconds before a fallback to nftables, or the
  reverse. It now waits until the launcher has finished choosing (up to 90
  seconds instead of 40) and says so when backend preference `auto` ended on
  the nftables fallback.
- `sudo axdp enable` checks the SSH session it is run from again. sudo removes
  `SSH_CONNECTION`, so the lock-out guard was silently skipped; the session is
  now found through the parent processes, also behind `su` and inside a tmux or
  screen started over SSH. The check follows the zone of the address the
  session arrived on, so a wildcard sshd granted in the public zone is not
  refused because other zones have no grant. `--force` and use from a local
  console are unchanged.
- With `preferred_backend = "auto"`, a host that fell back to nftables after
  one failed XDP activation no longer stays on nftables for good. XDP is
  attempted again on the first start after a boot, after `axdp disable`, and
  when `axdp restart`, `axdp enable` or `axdp start` (of a stopped service) is
  run; nftables keeps filtering during the attempt and stays in place if it
  fails. Restarts by the service manager and `axdp sync` keep the fallback, so
  a crashing service does not reload XDP every few seconds.
- Applying a built-in module (ICMP, SYN cookie, Minecraft) with `axdp handler
  apply` or from the dashboard now waits until the restarted policy controller
  has finished loading before it reports the result, so the program it names is
  the one that stays. It used to report the program loaded by the apply itself,
  which the controller replaced a few seconds later. An apply takes
  correspondingly longer, and fails if the controller has not finished starting
  after 90 seconds.
- The sync daemon no longer wakes itself up. Processes it starts for a policy
  update (`podman ps`, `docker ps`, `nft`, `bpftool`) and the `modprobe`
  helpers the kernel ran for absent zone interfaces such as `tailscale0`/`wg0`
  used to count as service changes, so an idle host updated its policy about
  every 0.65 seconds and kept roughly a quarter of a CPU core busy. Services
  that start or stop are still picked up immediately.
- A thread ending inside another program no longer counts as a service
  change while the program's main thread keeps running. Thread pools in
  .NET, Java or Python containers end idle threads every few seconds, and
  each one made the daemon rerun its policy update, on one host about 25
  times a minute, up to a fifth of a CPU core. A program that exits is still
  picked up at once, including one whose main thread exited before its other
  threads.
- Zone interfaces that do not exist are looked up without making the kernel run
  `modprobe` at all, and so is the interface given to `axdp ports` and the
  other port listings.
- A container started within five seconds of the previous policy update is
  picked up when the container listing is next refreshed, instead of waiting
  for the 30-second periodic check.
- A UDP port that a service opens some seconds after it started (.NET, Java,
  DNS servers, a game server's query port), a UDP socket that a running
  program opens or closes, and with the nftables backend any such listener,
  are picked up within about two seconds instead of at the 30-second periodic
  check. None of them comes with a process start or exit of its own, and only
  TCP listeners on the XDP backend had a kernel event. The daemon now reads the
  kernel's socket tables once a second for them (about a third of a
  millisecond of CPU time) and updates its policy only for a listener that has
  lasted two readings. A UDP socket that sends queries counts only while it has
  no peer and only if it lasts over a second, so the per-query source ports of
  DNS resolvers that connect them (unbound, systemd-resolved, glibc) or close
  them within a second cause no updates. Updates it asks for back to back are
  spaced 2, 4, 8 and 16 seconds apart and then 30, and an update for another
  reason once such a pause is over takes the next turn, so a steady stream of
  listeners that each last a few seconds (a media server's per-call ports)
  costs at most one update every 30 seconds after its first minute, and on a
  host that has nothing else to update for, none beyond the periodic one.
- A policy update with nothing to change uses less than half the CPU time it
  did: unused slots of the per-port kernel maps are no longer decoded one by
  one.
- The daemon's process-event socket has an 8 MiB receive buffer instead of the
  208 KiB default, so a burst of short-lived processes no longer overflows it
  ("No buffer space available; reconnecting proc connector"), which cost five
  seconds without process events and two extra policy updates each time.
- A reinstall or upgrade keeps the interfaces the existing installation covers
  again when `config.toml` has the `[interfaces]` table the installer writes
  (`mode = "auto"`, `include` and `exclude` empty). That table counted as an
  interface policy, so every run discovered interfaces anew. On a Docker host
  an upgrade that had covered only `eth0` attached XDP to `docker0` and every
  `br-*` bridge as well, where the bogon filter dropped the containers' own
  outgoing traffic (private source addresses). A table that includes or
  excludes interfaces, or sets `mode = "explicit"`, still decides on its own.
- When a reinstall stops covering an interface, it removes the handler egress
  dispatcher (`tc` egress filter, pref 49153) from it along with the XDP
  program. It used to stay attached until removed by hand.
- A first installation on a host that runs Docker, Podman or CNI containers no
  longer selects the container bridges (`docker0`, `br-*`, `podman0`, `cni0`).
  Automatic interface selection keeps a bridge only while an Ethernet, bond,
  VLAN or TAP port is enslaved to it; a bridge whose ports are all veth, or
  that has none, receives only what the host's containers send, and XDP there
  dropped their outgoing traffic as bogons. `axdp status` no longer lists such
  bridges as interfaces the installation leaves unprotected. A bridge named in
  `[interfaces] include` or on the installer's command line is still covered.
- With `[abuseipdb] enabled = true`, starting or reloading the firewall no
  longer logs "Bad file descriptor" errors or attaches the new firewall
  generation with an empty blocklist. A reload carries the running blocklist
  over, so listed addresses stay blocked across it; on a cold start the
  blocklist is empty until the daemon's first refresh a few seconds later, and
  the start says so.
- Rebuilding the daemon's backend while the AbuseIPDB blocklist is being
  written to the kernel map ends the write at once instead of finishing it or
  writing to maps that were already closed.
- A blocklist download that the server cut short, or a `base_url` without
  `https://`, no longer stops AbuseIPDB updates until the next restart: the
  failed download is logged and tried again.
- After a failed AbuseIPDB refresh the next attempt comes after 60 seconds,
  then 120, 240 and so on up to `refresh_seconds`, instead of a full refresh
  interval later, so a first download that fails on a cold start no longer
  leaves the blocklist empty for an hour. Each failed refresh logs one line
  that says what failed, what the blocklist holds now and when the next attempt
  is.
- With several `[abuseipdb]` sources, a source that cannot be downloaded no
  longer takes its addresses out of the blocklist: the other sources' addresses
  are added and nothing is removed until every source can be fetched again.
- The AbuseIPDB sources `s10090d` and `s100120d` can be loaded: the kernel
  blocklist map holds 1,048,576 addresses instead of 262,144 and uses memory
  only for the addresses that are loaded (about 14 MB per 100,000). The
  installer's reload, or the first start of the service after an upgrade,
  replaces a firewall generation that still has the smaller map and carries the
  running blocklist over. A blocklist that does not fit the map is refused
  before anything is written, and the log line gives the number of addresses
  and the size of the map.
- An unknown name in `[abuseipdb] sources`, a value that is not a list, or
  `enabled = true` with an empty list is a configuration error named in one
  line instead of a warning at every refresh or a silent fallback to `s1003d`.
- `axdp enable` and `axdp mode enforce` start the firewall in a third of the
  time or less: the check of the pinned map layout reads one bpftool listing
  instead of starting about 55 bpftool processes (12 seconds down to under half
  a second on a 2-vCPU host).
- Several `axdp` service commands in a row (for example `axdp restart`, `axdp
  enable` and `axdp mode enforce` within ten seconds) no longer leave the
  packet event relay failed. systemd refused it ("start of the service was
  attempted too often"; "Start request repeated too quickly" in the journal)
  while the commands still exited 0. These commands, the installer and a
  rollback started the relay twice; they now start it once.
- A successful `axdp check-update` no longer risks ending with an "unbound
  variable" error when it removes the downloaded installer.
- `axdp tui` ends quietly with exit status 130 on Ctrl-C instead of printing a
  Python traceback; during a module change it still lets the change finish and
  prints how it ended.
- Dashboard: the traffic panel no longer leaves stray characters such as `peak
  1.00 Mb/s/s` between full redraws, and changing the graph interval no longer
  clears an unrelated message in the footer, such as the result of a failed
  Apply.
- Dashboard: event fields the relay reports as null are shown as `-` instead of
  the text `None`.
- Dashboard: the traffic graph is drawn in plain ASCII wherever the rest of the
  dashboard is (non-UTF-8 locale or `AUTO_XDP_TUI_GLYPHS=ascii`).
- Dashboard: panel footers no longer end in a cut value. The Maps memory total
  and unknown count, the Sources page's GeoIP database dates (now shown as the
  build day) and the Overview ports hints are each shown whole or left out.
- Declining the installer's transaction summary ends the run with exit status 1
  instead of 0, so `bash setup_xdp.sh && next-command` stops. A run that needs
  an answer and has no terminal to ask on ends with exit status 66, a status no
  other outcome uses; `--help` lists the exit statuses.
- When the installer's output is redirected to a file or a pipe, the
  transaction summary, `Transaction cancelled.` and what a refusal leaves
  unchanged are also shown on the terminal that asks `Is this ok [y/N]`.
- An upgrade started without root no longer asks for approval of a plan that
  says `pending` for interfaces and policy: the summary states what it cannot
  read yet, and the installer asks once more, with the resolved interfaces,
  policy mode and downloads, before it changes the runtime, the firewall or a
  service. `--yes` and `--force` skip both questions and record the resolved
  settings in the output.
- An installation started as an ordinary user passes `--yes` on to its
  privileged backend phase, so an approved run is no longer asked about
  irqbalance there, and a non-root upgrade is no longer asked whether to unload
  Auto XDP's own XDP program.
- A `config.toml` the installer cannot use (a syntax error, an unknown
  `policy.mode`, a value of the wrong type) is reported in one `[ERR]` line
  that names the file and the reason and says the installation was not changed,
  instead of a Python traceback. Starting the installer without its
  accompanying files stops with `The installer's sources are incomplete`.
- The installer's `Transaction failed during ...` line no longer names a check
  that was merely reported as missing earlier in the same step.
- Upgrades no longer accumulate old releases under
  `/usr/local/lib/auto_xdp/releases`: after a successful install the active
  release, its rollback target and the newest other one are kept and the rest
  are removed. Only directories the installer named itself are removed; the
  transaction summary and the result list what is kept and removed, and a
  release that cannot be removed is a warning.
- The release of an installation that failed or was interrupted is removed when
  it rolls back, or before the next installation starts, and no longer takes
  the place of a working release when old releases are pruned. A first
  installation that fails before its release goes into service says so instead
  of reporting the release as retained or adopted just before removing it.
- After recovering an interrupted installation, the transaction summary and the
  result name the same rollback target and the same removed releases; where the
  summary could not read the installation state, the resolved settings show the
  difference before anything is changed.
- Hints printed after a failed prerequisite, and by `axdp` for an outdated
  installed package or a relay service that is not installed yet, no longer
  recommend `--force`: they name the plain command, which shows its plan and
  asks, and `--yes` for unattended use.

### Changed
- The sync daemon subscribes to listener changes and can still read older
  relays. A burst of samples shares a wakeup. A full sample queue no longer
  prevents a subscribed daemon from receiving a listener change hint.
- Protected TCP endpoints reuse policy inputs and fingerprints within a
  projection. The dashboard shares global port reads within a refresh
  and uses read-only array mappings when available.
- The source installer previews its changes and asks for confirmation before
  requesting privileges or installing dependencies. Use `--yes` in unattended
  jobs. Installation progress now shows five stages and a final result.
- Dashboard: the header now states the firewall's health in one place (`● OK`,
  or the first problem and how many more there are). The events page shows one
  packet per line. Table headers use one style on every page, module rows are
  coloured by state and show file paths only for the selected row, the traffic
  graphs state their peak, and small map tables report whole percentages.
- Sources listed in `[trusted_ips]` are exempt from the bogon filter in both
  the XDP and nftables backends. A private management or VPC network can now be
  trusted instead of turning the filter off; trust still never opens a port
  that is not authorized. A private range that is already listed starts to
  take effect on upgrade: it was previously dropped by the bogon filter first.
  Because trusted sources also skip rate limits, list a private range only if
  forged packets claiming it cannot reach the host from outside.
- Bogon drops of TCP and UDP packets now report their ports, and a malformed
  TCP or UDP packet from a reserved source is counted under its malformation
  reason instead of the bogon counter.
- The installer and `axdp config init` now create the same configuration.
  `axdp config init` previously used a second template with different values
  (bogon filtering off, per-address rate-limit buckets, no global UDP cap).
- New configurations leave under-attack mode off, so packet decisions are
  visible in `axdp tui` by default. Existing configuration files are unchanged.
- Floods no longer make every CPU queue behind packet-event recording or the
  ICMP rate limiter. Each CPU records at most 256 drop events and 64 allow
  events per second and counts the rest under the new `EVENT_RATE_LIMITED` and
  `EVENT_ALLOW_RATE_LIMITED` counters (both in `axdp stats`; sampled drops are
  flagged in the dashboard header). Pass/drop decisions and all other counters
  are unchanged. The first start after upgrading reloads the XDP program, and
  protocol handlers built against the previous headers must be rebuilt.
- Starting, reloading and installing the XDP firewall no longer requests a full
  verifier log on every program load, which took several seconds and wrote a
  temporary file of about 90 MB each time. Set `AUTO_XDP_VERIFIER_SUMMARY=1` in
  the installer's or launcher's environment to get the verifier summary line
  back. A failed load is still diagnosed with `bpftool -d`, and its report is
  limited to the verifier summary and the last 200 lines of each log
  (`AUTO_XDP_VERIFIER_LOG_LINES`) instead of the whole log.
- `axdp backend` and `axdp status` say why a host is on nftables and how to get
  XDP tried again: the cause of the failed activation is shown as `Fallback`,
  with a `Retry XDP` line. nftables selected by the installer, or with
  `preferred_backend = "nftables"`, is kept as before.
- Dashboard: applying, saving or installing a module on the Handlers page no
  longer freezes the screen. It shows a spinner, the step in progress (for
  example `loading programs and syncing policy`) and the seconds elapsed, and
  ignores keys until the change is complete. A successful Apply then shows the
  state read back from the kernel, such as `● loaded · program 57` in green, or
  what is true instead and why, and keeps following the Handlers list while the
  page stays open. Ctrl-C while waiting for another handler change leaves at
  once with nothing changed; once a change has begun it is completed first.
  Terminals without UTF-8 get an ASCII spinner.
- The installer shows its logo and the `Auto XDP Installer` header again, at
  the start of the run before the transaction summary. Its own progress lines
  read `Auto XDP Transaction Summary` and `Auto XDP [n/5] ...`, so logs that
  also contain package-manager output (dnf's `Transaction Summary`, dnf5's
  `[1/5]` progress) can be checked reliably.
- The installer's `--yes` approves exactly what the transaction summary states.
  With `--check-update`, local files that differ from GitHub are reported and
  kept (`--force` replaces them), and a running irqbalance is left alone. On a
  first installation that enforces, an XDP program attached by another tool is
  listed in the summary and unloaded without a second question once the summary
  is approved; one the summary could not list is asked about on a terminal and
  stops a `--yes` run, naming `--force`. `--help` and the README describe what
  `--yes` and `--force` each approve.
- The installer's `Source` line, the result summary and `release.json` say
  `with uncommitted changes` when the checkout being installed differs from its
  `HEAD`.
- With `[geoip] enabled = true`, the installer provides the dashboard's
  `maxminddb` reader: it uses version 2.7 or newer from the system Python, or
  downloads one pinned, SHA-256-verified release (3.3.0, pure Python) from PyPI
  into the release. An upgrade carries that reader over from the release it
  replaces when its files match the pinned ones, so an upgrade without a route
  to PyPI keeps the country and ASN columns. The transaction summary says
  whether the reader is carried over or downloaded, a failed download is a
  warning, and nothing is downloaded while GeoIP is off.
- `axdp check-update` accepts `--yes` / `-y` for unattended updates and passes
  it to the installer. Without a terminal it says to run `axdp check-update
  --yes` and exits with the installer's status 66; `axdp help` and `axdp
  check-update --help` describe that status.
- `axdp enable` and `axdp mode enforce` say what they are waiting for while the
  firewall loads: one status line with the elapsed seconds on a terminal
  (shortened to stay on one row of a narrow one), a single plain line
  otherwise, both on standard error so scripts reading standard output see no
  change.
- The launcher reports irqbalance as information instead of a warning: it may
  re-place NIC interrupts, filtering is unaffected, and the remedy named
  survives a reboot (`systemctl disable --now irqbalance`, or `rc-service` /
  `rc-update` where systemd does not run it, then `axdp restart`). Nothing is
  said on single-CPU hosts or for interfaces without interrupts of their own.
- Dashboard: the Overview draws received and sent traffic as a graph sampled on
  its own clock (`g` on the Overview or `axdp tui --graph-interval SEC`,
  minimum 0.1 s) and gives recent events the full width; the Host resources
  panel (CPU, memory, load) is removed, and `axdp help` describes `axdp tui` as
  the live dashboard instead of "htop-like".
- Dashboard: the table that has the focus is marked with `›` and a highlighted
  title; where colours are unavailable the title is bold instead, so reverse
  video still marks only the selected row, the active tab and input fields.
- Dashboard: `d` on the Events page shows each packet's endpoints, interface,
  length and reason under its row; the country and ASN columns and the
  source-network line appear only when a GeoIP database is enabled and could be
  opened. With `[geoip] enabled = true` and no `maxminddb` reader, the Sources
  and Health pages say to rerun `setup_xdp.sh`, which installs it.
- `config.toml`: the `[abuseipdb]` comments list the eight source names, say
  that each list contains the shorter ones, give the size and kernel memory of
  the 3d, 60d and 120d lists, and state that `enabled = false` leaves earlier
  entries in the kernel map unused.

### Documentation
- Refreshed the README with a theme-aware logo, grouped icon badges, clearer
  navigation, and seven screenshots from real isolated Linux sessions.
  Screenshot captions now use consistent small italic text.
- Updated the roadmap around distribution compatibility, the operator panel,
  native packaging and repository inclusion, and protection-module quality.

## v26.11.12a - 2026-11-12

### Added
- **Service-aware authorization:** explicit workload grants matched against
  live listeners, service ownership, destination addresses, interfaces, and
  network zones. Discovery alone does not authorize incoming connections.
  The CLI and TUI support discovery, audit explanations, approval requests,
  and approval history.
- **Connection-aware reply admission:** Linux conntrack checks for replies to
  outgoing IPv4/IPv6 TCP and UDP connections, with managed activation rules
  and recovery if those rules disappear. Optional ICMP Echo Reply validation
  uses the bundled `axdp_icmp` kernel dependency.
- **Optional SYN-cookie protection:** service-aware IPv4/IPv6 challenges,
  listener handoff through a TC ingress companion, and shared challenge,
  validation, and handoff telemetry.
- **Protection-module management:** discovery, installation, configuration,
  draft/save/apply operations, and build/activation diagnostics for built-in
  and custom modules through the CLI and TUI. Modules can declare typed
  compiler settings and kernel dependencies.
- **Paired handler entries and compatible state reuse:** one module can share
  private state between XDP ingress and TC egress. Declared public maps and
  private-state contracts are checked before activation; compatible replacement
  preserves existing state, while incompatible replacement retains the running
  handler.
- **Operator visibility:** responsive dashboard, service approvals, packet
  decisions, handler inventory, and BPF map views; versioned packet events,
  explicit loss counters, bounded relay replay, and optional local GeoIP
  enrichment.

### Changed
- Policy reconciliation now uses a shared configuration snapshot and explicit
  observed, desired, and applied state. Revocation precedes preparation and
  admission, and failed or unconfirmed operations remain visible.
- SYN Cookie, ICMP, and protocol/port/profile handlers use a common module
  lifecycle with verified publication, rollback, and ownership-aware cleanup.
  Minecraft session proof is tied to full policy/profile generations and
  observed server progress.
- Dedicated notification reception and relay wakeups reduce avoidable discovery
  delays. XDP reply paths defer unnecessary timestamp/configuration reads;
  per-CPU traffic totals and batched map verification reduce repeated work.
- Interface discovery uses kernel attributes. Attachment mode and backend
  coverage are verified, container interfaces require explicit opt-in, and ENA
  fallback preserves the configured MTU.

### Fixed
- Grants tied to temporarily absent zone interfaces wait for those interfaces
  instead of widening access. Port inspection reports effective scoped policy.
- Corrected UDP policy structure writes and bounded transport parsing by the
  declared IP length rather than trailing packet bytes.
- Corrected SYN-cookie rate budgets, ACK grace handling, ECN negotiation,
  packet lengths, and native-XDP handoff tailroom. Unsupported or unverifiable
  NAT configurations are rejected before listener handoff.
- Relay reconnects retry while packet events are unavailable, reset retained
  socket history when sessions change, and report listener closure accurately.
- Improved vendor-kernel verifier diagnostics, host architecture build flags,
  and ICMP kfunc resolution on newer kernels. Installed payload validation,
  transactional reload/recovery, and configuration permissions were hardened.

### Upgrade notes
- Back up `/etc/auto_xdp/config.toml`. Non-empty legacy `permanent_ports` rules
  must be migrated to workload exposure grants and zones; empty legacy port
  sections remain accepted.
- Fresh installations start in audit mode. Authorize SSH and intended public
  services, inspect the decisions, then enable enforcement explicitly.
- Upgrade the controller, BPF objects, map manifests, and handlers together.
  Incompatible pinned programs/maps fail readiness checks.
- XDP requires the kernel conntrack lookup/release capabilities checked by the
  loader. Required XDP profiles and SYN-cookie protection remain closed when
  unavailable, including on nftables fallback. Optional SYN-cookie handoff
  also requires request-socket support and a verified NAT-free namespace.
- Optional ICMP validation needs the running kernel's development files and
  module BTF support when its dependency must be built. Secure Boot requires
  a trusted module signature; this dependency is not managed by DKMS.

### Validation
- Release validation passed **11/11 jobs**, including static/type/unit/component
  checks, installer smoke tests, and Ubuntu nftables fallback end-to-end checks.
- Installation, compilation, and overwrite reinstall passed on Debian, Ubuntu,
  Fedora, openSUSE, Arch, Alpine, AlmaLinux, and Rocky Linux containers. These
  share the runner kernel and do not establish eight separate kernel-support
  results.
- Ubuntu XDP lifecycle validation passed **35/35 real kernel integration cases**,
  including generic/native ICMP replies and SYN-cookie native handoff, plus
  upgrade/rollback, uninstall, and reinstall checks. These are functional
  results, not a new throughput or latency benchmark.

[Release and migration details](https://github.com/Kookiejarz/Auto_XDP/releases/tag/v26.11.12a)
· [Release validation](https://github.com/Kookiejarz/Auto_XDP/actions/runs/43178017402)

## 2026-08-31

### Added
- **Atomic nftables policy transactions** (`auto_xdp/backends/nftables.py`):
  the fallback backend now applies ports, ACLs, rate limits, and bogon
  filters as one versioned `nft` batch. Parse or kernel validation failure
  keeps the previous table; v1 → v2 migration preserves active admission
  sets so listeners never pass through an empty generation.
- **Shipped default configuration** (`auto_xdp/default_config.toml`):
  the installer now installs a documented default `config.toml` and the
  package ships it as package data. Operator CLI (`axdp`) no longer carries
  a second copy of the config schema.
- **Hardened BPF dataplane state** (`bpf/include/rate_limit.h`, `tc_flow_track.c`):
  long-lived TCP connections keep prefix and per-port aggregate counters
  alive; map capacities are shared via `map_sizes.h` across XDP, tc, and
  slot handlers.
- **Secured packet-relay lifecycle** (`pkt_relay.py`):
  the Unix event socket now checks peer credentials, locks a pidfile, and
  creates its socket directory with restricted permissions before accepting
  TUI/telemetry clients.

### Fixed
- **Discovery failures no longer wipe policy** (`auto_xdp/syncer.py`):
  initial and periodic `DiscoveryError` keep the last applied policy instead
  of reconciling to an empty port set.
- **Installer bootstrap and release validation** (`lib/setup/`):
  candidate runtime install now merges bootstrap and release checks so a
  staged tree cannot be activated without the packages, BPF objects, and
  service files it needs.

### Changed
- **Layered test suites** (`tests/run.sh`):
  tests register with `# auto-xdp-test-suite:` metadata. Suites are
  `static`, `unit`, `component`, `smoke`, `build`, `kernel`, `installed`,
  and `uninstall`. CI runs a single Full Validation workflow instead of
  separate typecheck / distro / e2e jobs.
- **Installed-lifecycle coverage**:
  new bash contracts cover nftables fallback, upgrade/rollback, installed
  runtime behavior, and complete uninstall residue checks.

## 2026-07-06

### Changed
- **Per-port rate-limit isolation via ARRAY_OF_MAPS** (`bpf/include/maps.h`):
  `syn4`, `syn6`, `udprt4`, `udprt6` are now `BPF_MAP_TYPE_ARRAY_OF_MAPS`
  outers indexed by destination port; the daemon creates one LRU inner map per
  rate-limited port (with fixed capacity matching the compiled inner-map ABI),
  so a flood on one port can no longer evict another port's rate-limit state.
  Pin names are unchanged, but external scripts reading these maps must now
  dereference the inner map by dport.
  Unsupported dynamic inner-map capacity settings are rejected instead of
  silently failing map installation.

### Added
- **Map update failure reporting and kernel state verification** (Python):
  `XdpBackend.apply_reconcile_plan` now counts failed BPF map updates
  (`last_apply_failures`) instead of silently ignoring them; userspace-owned map wrappers
  gain `verify()` which re-reads kernel contents, repairs the local cache, and reports
  discrepancies; the syncer triggers `verify_kernel_state()` after failed applies and on
  the periodic 30s health check, scheduling a corrective sync when drift is found.

## 2026-04-14

### Changed
- **Project renamed from `basic_xdp` to `auto_xdp`**: all paths, configs, nftables tables, and service names updated accordingly.
- **CLI tool renamed from `bxdp` to `axdp`**: installed at `/usr/local/bin/axdp`.
- **Helper module renamed** from `basic_xdp_bpf_helpers.py` to `auto_xdp_bpf_helpers.py`.
- Updated all installation paths: `/etc/auto_xdp/`, `/usr/local/lib/auto_xdp/`, `/run/auto_xdp/`.
- nftables table is now `inet auto_xdp` (was `inet basic_xdp`).

### 🌟 Added

1. Per-IP SYN Rate Limiting (Anti-Brute-Force)
   * xdp_firewall.c: Implemented a new rate-limiting mechanism that tracks SYNs per source IP within a 1-second window. It uses two new BPF maps:
     syn_rate_ports for configuration and syn_rate_map for tracking state.
   * xdp_port_sync.py: Automatically configures these rate limits based on the services detected on whitelisted ports (e.g., stricter limits for sshd and mysqld, higher for mail services).
   * bxdp: Added a new counter SYN_RATE_DROP to track packets dropped by this mechanism.

  2. VLAN Support (802.1Q and QinQ)
      * xdp_firewall.c: Added logic to strip and parse VLAN tags (including double-tagged QinQ). This ensures that firewall rules are correctly applied to the inner IP traffic instead of treating VLAN-tagged packets as generic non-IP traffic.

  3. Improved TCP State Handling

        * ECN-Aware SYN Matching: Updated SYN detection in both xdp_firewall.c and tc_flow_track.c to handle ECN-negotiating SYNs (e.g., flags with ECE or CWR set).

        * Connection Eviction:
            * RST Packets: Now evict conntrack entries and pass to the kernel (instead of dropping) to allow the OS to handle socket cleanup properly.
            * FIN Packets: Connections are now evicted immediately upon seeing a FIN+ACK or standalone FIN, freeing up map slots faster.

        * Scalability: Increased the max_entries for TCP and UDP conntrack maps from 64K to 256K entries.

  4. Build & Environment Updates

        * setup_xdp.sh: Added gcc-multilib to the package installation list to support cross-compilation or specific header requirements.

        * tc_flow_track.c: Increased conntrack map capacity to match the XDP

---

## v26.4.13 - 2026-04-13

### 🌟 Added

- ICMP Token-Bucket Rate Limiter: High-performance XDP-level protection against ICMP/Ping flood attacks.
- Smart IPv6 NDP Awareness: The rate limiter specifically targets Echo Requests while automatically whitelisting critical Neighbor Discovery Protocol (NDP) traffic (RS/RA/NS/NA) to ensure IPv6 connectivity.
- New `CNT_ICMP_DROP` counter for monitoring dropped ICMP packets via global packet counters.

### Improved
- Concurrency safety for rate limiting using `bpf_spin_lock` in XDP maps.
- Precision token refill logic using nanosecond-level time deltas to prevent over-accumulation.

## v26.4.7a - 2026-04-07

### 🌟 Added

- `axdp ports` subcommand to inspect currently allowed TCP/UDP ports.
- Daemon log-level support (`--log-level`) and `axdp log-level` management command.
- Multi-distro environment checks and dry-run validation flow in installer.

### Improved
- Installer package-manager/init-system detection across Debian/Ubuntu, Fedora/RHEL, openSUSE, Arch, and Alpine.
- Runtime fallback behavior between XDP and `nftables` backends.
- Conntrack seeding and flow-tracking integration for smoother XDP reload behavior.

### Notes
- This is the first date-based public release tag for Auto XDP.
