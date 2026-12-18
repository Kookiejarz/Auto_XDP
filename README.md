<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="svg/Auto_XDP_logo_white.svg">
    <source media="(prefers-color-scheme: light)" srcset="svg/Auto_XDP_logo_smooth.svg">
    <img src="svg/Auto_XDP_logo_smooth.svg" width="180" height="180" alt="Auto XDP raptor logo">
  </picture>
</p>

<h1 align="center">Auto XDP</h1>

<p align="center">
  <strong>A service-aware firewall for Linux</strong>
</p>

<p align="center">
  Approve the services you want to expose.<br>
  Auto XDP keeps incoming access in sync as they start and stop.
</p>

<p align="center">
  <a href="https://axdp.dev/"><strong>Website</strong></a> ·
  <a href="#installation"><strong>Install</strong></a> ·
  <a href="#first-run">First run</a> ·
  <a href="#more-screenshots">Screenshots</a> ·
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki">Wiki</a> ·
  <a href="#support-auto-xdp">Support</a>
</p>

<p align="center">
  <a href="https://github.com/Kookiejarz/Auto_XDP/releases/latest"><img src="https://img.shields.io/github/v/release/Kookiejarz/Auto_XDP?style=flat-square&amp;label=Release&amp;logo=github&amp;logoColor=white" width="172" height="24" alt="Latest release"></a>
  <a href="https://github.com/Kookiejarz/Auto_XDP/actions/workflows/distro-check.yml"><img src="https://img.shields.io/github/actions/workflow/status/Kookiejarz/Auto_XDP/distro-check.yml?branch=main&amp;style=flat-square&amp;label=CI&amp;logo=githubactions&amp;logoColor=white" width="109" height="24" alt="Distro Checks"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg?style=flat-square&amp;logo=opensourceinitiative&amp;logoColor=white" width="145" height="24" alt="License: MPL 2.0"></a>
</p>

<p align="center">
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB.svg?style=flat-square&amp;logo=python&amp;logoColor=white" width="131" height="24" alt="Python 3.10 or newer"></a>
  <a href="https://ebpf.io/"><img src="https://img.shields.io/badge/eBPF%2FXDP-blue.svg?style=flat-square&amp;logo=linux&amp;logoColor=white" width="100" height="24" alt="eBPF / XDP"></a>
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/systemd%20%2F%20OpenRC-555555.svg?style=flat-square&amp;logo=linux&amp;logoColor=white" width="157" height="24" alt="systemd and OpenRC"></a>
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/XDP_needs-CT_kfuncs-blue.svg?style=flat-square&amp;logo=linux&amp;logoColor=white" width="181" height="24" alt="XDP backend requires kernel conntrack lookup and release kfuncs"></a>
</p>

<p align="center">
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/Debian%2FUbuntu-A81D33.svg?style=flat-square&amp;logo=debian&amp;logoColor=white" width="133" height="24" alt="Debian and Ubuntu supported"></a>
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/Fedora%2FRHEL-294172.svg?style=flat-square&amp;logo=fedora&amp;logoColor=white" width="119" height="24" alt="Fedora and RHEL supported"></a>
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/openSUSE-73BA25.svg?style=flat-square&amp;logo=opensuse&amp;logoColor=white" width="102" height="24" alt="openSUSE supported"></a>
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/Arch-1793D1.svg?style=flat-square&amp;logo=archlinux&amp;logoColor=white" width="64" height="24" alt="Arch Linux supported"></a>
  <a href="https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements"><img src="https://img.shields.io/badge/Alpine-0D597F.svg?style=flat-square&amp;logo=alpinelinux&amp;logoColor=white" width="73" height="24" alt="Alpine Linux supported"></a>
</p>

<br>

[![Auto XDP Overview showing XDP Generic, live traffic, two allowed TCP ports, and BPF packet counters.](assets/readme/xdp-overview.png)](assets/readme/xdp-overview.png)

<p><sub><em>
XDP Generic on isolated Linux, captured November 8, 2026.<br>
Real HTTP requests reach approved ports 8080 and 9100; unapproved port 9090 is blocked.
</em></sub></p>

## Why Auto XDP?

Manually maintained port rules can become outdated as services start, stop or
change. Auto XDP matches your approvals to live listeners and keeps active
allow rules current, reducing repetitive firewall maintenance.

- **Keep rules aligned with services.** Approve access once; active allow rules
  follow the service's listeners.
- **Drop unwanted traffic early.** Native XDP filters packets before the normal
  Linux networking path on supported hosts.
- **See what is allowed and why.** Inspect service approvals, traffic counters,
  and packet decisions in the CLI or live dashboard.

For example, approve `nginx.service` for public HTTPS on TCP `443`. With
enforcement enabled:

| What happens on the host | What Auto XDP does |
|---|---|
| Nginx starts listening on port 443 | Adds an allow rule for incoming connections to that listener |
| Nginx stops and its listener disappears | Removes that allow rule |
| Nginx starts listening again | Restores the rule when the listener matches your approval |
| An unapproved app starts listening on port 8080 | Keeps incoming connections to that app blocked |

**Only approved listeners can open a port.** With the XDP listener hooks
active, the kernel stops admitting traffic when the last approved TCP or
UDP socket closes, even if the controller is paused. A replacement must
pass discovery and policy checks. Other host firewalls and cloud security
groups still apply.

Run `sudo axdp backend` to check the **Listeners** line. `kernel revoke`
means XDP checks socket changes directly. `controller revoke` and
`SOCK_DIAG` require a running controller. [Listener coverage and timing](architecture.md#listener-lifecycle)
explains shared sockets, containers, SCTP and compatibility modes.

The CLI, dashboard, approval API, and module settings check whether the
configuration changed while you were editing it. If an edit conflicts, reload
the latest configuration and retry. The controller closes revoked access before
retrying modules. Starting the runtime or applying module settings can build a
missing dependency.

XDP is used when supported, with nftables fallback when permitted. Services
requiring XDP-specific protection stay closed when it is unavailable.
See [how it works and how it compares](https://github.com/Kookiejarz/Auto_XDP/wiki#how-it-works).

## Installation

Requires Linux, Python 3.10+, and `sudo`. The installer checks kernel capabilities
and installs the required dependencies. See the Wiki for
[supported systems and full requirements](https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade#requirements).

Install the latest published release:

```bash
(
  set -e
  # quick-install-version:start
  AUTO_XDP_VERSION=v26.12.13a
  # quick-install-version:end
  auto_xdp_tmp=$(mktemp -d)
  trap 'rm -rf "$auto_xdp_tmp"' EXIT
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -sSfL \
    "https://github.com/Kookiejarz/Auto_XDP/archive/refs/tags/${AUTO_XDP_VERSION}.tar.gz" \
    | tar -xz -C "$auto_xdp_tmp" --strip-components=1
  cd "$auto_xdp_tmp"
  sudo bash setup_xdp.sh
)
```

When installing from this checkout, run `bash setup_xdp.sh` and review the
transaction summary. Enter `y` to start, or press Enter to cancel; a cancelled
run exits with status 1.

For unattended installs, pass `--yes`. It approves exactly what the summary
states, including the settings the summary announces as resolved after the
prerequisite checks. Nothing else is approved: with `--check-update`, local
files that differ from GitHub are reported and kept, a running `irqbalance` is
left alone, and an XDP program that another tool attached is unloaded only when
the summary listed it (otherwise the run stops and says so). `--force` approves
all of these without asking. Without a terminal and without either flag the
installer changes nothing and exits with status 66, which no other outcome
uses.

On an upgrade, the installer compares the XDP program on each target with
the pinned Auto XDP generations, including any interrupted switch. If it
cannot identify the program, it stops before switching backends. Check the
attachment before considering `--force`. When retiring an interface, the
installer rechecks the XDP program ID after the switch and only removes a
TC dispatcher whose ID matches a previous Auto XDP pin.

An upgrade started without root cannot read the saved configuration before
`sudo` is available. The summary says so, and the installer asks once more when
it knows the interfaces and the policy mode, before it changes the runtime, the
firewall, or a service.

With `[geoip] enabled = true` and no `maxminddb` 2.7 or newer in the system
Python, the installer downloads one pinned, checksum-verified `maxminddb`
release from PyPI for the dashboard. An upgrade carries that reader over from
the release it replaces when its files are exactly the pinned ones, so it is
not downloaded again and an upgrade without a route to PyPI keeps the country
and ASN columns. The summary says which of the two will happen.

After an upgrade, the active release, its rollback target, and the newest
other release stay in `/usr/local/lib/auto_xdp/releases`; the summary names the
older ones that are removed. The release of an installation that failed or was
interrupted is not kept: it is removed when that installation rolls back, or
before the next one starts.

For [source installation, interface selection, and upgrades](https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade),
see the installation guide.

## First run

Fresh installs remain audit-only until explicitly enabled. Start by discovering
services on the host:

```bash
sudo axdp discover
```

Approve the services you want to make reachable. On a remote host, approve SSH
first. These examples assume `ssh.service` listens on port 22 and
`nginx.service` is already configured to serve HTTPS on port 443; use the actual
service names and ports reported on your host (for example, `sshd.service`):

```bash
sudo axdp allow ssh.service tcp/22 --zone public
sudo axdp allow nginx.service tcp/443 --zone public
```

These commands record approvals; they do not install, configure, or start the
services. Review the resulting decisions, then enable enforcement:

```bash
sudo xdp-port-sync --mode audit --explain
sudo axdp enable
```

Auto XDP now synchronizes allow rules for approved listeners as they appear and
disappear. Check the effective policy with `sudo axdp ports`. Run `axdp` in
a terminal to open the live dashboard. The explicit `axdp tui` command still
works. Use `axdp stats` for a one-time statistics report.

If the installed configuration requires root, the interactive shortcut uses
passwordless sudo only when already authorized. Otherwise run
`sudo /usr/local/bin/axdp`. The full path also works on RHEL systems where
sudo cannot find `/usr/local/bin`.

Press **/** to find a port, service, module, map or page. Try `tcp/443`,
`nginx` or `draft`. In Requests you can also find a request by ID or
subject. Press **!** to see all reported issues and the suggested next
step for each. **Enter** in either list opens the destination without
changing policy. **Esc** returns to the previous view.

XDP drops IP fragments by default. If a service needs fragmented UDP or
established TCP traffic, set `ip_fragments = "tracked"` in the existing
`[firewall]` section of `/etc/auto_xdp/config.toml`. Review the
[ordering and handler restrictions](architecture.md#ip-fragments) first.

The optional XDP SYN-cookie module stays off by default. When it is enabled,
`auto` can challenge new connections earlier if a listener's queue fills,
recent SYN volume rises above its baseline, or few challenges reach the
listener. Set `adaptive = false` under `[modules.syncookie]` for fixed
thresholds. See [SYN-cookie limits and recovery](architecture.md#syn-cookie-limits-and-recovery)
before enabling the module.

## More screenshots

More views from the XDP session, plus a separate nftables fallback example.
Click any preview to open the full-size image.

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Events · packet decisions</strong><br>
      <a href="assets/readme/xdp-events.png"><img src="assets/readme/xdp-events.png" width="100%" alt="XDP Events showing sampled allow and drop decisions, including PORT_NOT_AUTHORIZED for TCP 9090."></a>
      <br><sub><em>Recorded packet samples with allow/drop reasons.</em></sub>
    </td>
    <td width="50%" valign="top">
      <strong>BPF Maps · live firewall state</strong><br>
      <a href="assets/readme/xdp-maps.png"><img src="assets/readme/xdp-maps.png" width="100%" alt="Live XDP BPF maps showing their types, entry counts, and kernel-reported memory."></a>
      <br><sub><em>Pinned maps, entry counts, and reported memory.</em></sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Audit · service authorization</strong><br>
      <a href="assets/readme/xdp-audit.png"><img src="assets/readme/xdp-audit.png" width="100%" alt="XDP audit showing approved web and metrics services and the denied admin service on TCP 9090."></a>
      <br><sub><em>Approved web and metrics services; admin access denied.</em></sub>
    </td>
    <td width="50%" valign="top">
      <strong>Requests · review before approval</strong><br>
      <a href="assets/readme/xdp-requests.png"><img src="assets/readme/xdp-requests.png" width="100%" alt="Pending approval request for the admin service on TCP 9090 in the XDP session."></a>
      <br><sub><em>The admin listener stays blocked while approval is pending.</em></sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Handlers · optional protection</strong><br>
      <a href="assets/readme/xdp-handlers.png"><img src="assets/readme/xdp-handlers.png" width="100%" alt="XDP handler catalog with optional protection modules listed and none enabled in this demonstration."></a>
      <br><sub><em>Module availability; optional handlers are not enabled here.</em></sub>
    </td>
    <td width="50%" valign="top">
      <strong>nftables · fallback example</strong><br>
      <a href="assets/readme/linux-overview.png"><img src="assets/readme/linux-overview.png" width="100%" alt="Separate same-day nftables capture showing real traffic and two allowed TCP ports."></a>
      <br><sub><em>A separate same-day Linux test using the fallback backend.</em></sub>
    </td>
  </tr>
</table>

<p><sub><em>
Images are rendered from real terminal captures in an isolated Linux test environment.
They show functional behavior, not a throughput benchmark.
</em></sub></p>

## Documentation

- [Installation, upgrades, and recovery](https://github.com/Kookiejarz/Auto_XDP/wiki/Installation-and-Upgrade)
- [Common commands](https://github.com/Kookiejarz/Auto_XDP/wiki/Common-Commands)
- [Policy, compatibility, and protection details](https://github.com/Kookiejarz/Auto_XDP/wiki/Compatibility-and-Protection-Details)
- [Dashboard and telemetry](https://github.com/Kookiejarz/Auto_XDP/wiki/Monitoring-and-Telemetry)
- [All Wiki guides](https://github.com/Kookiejarz/Auto_XDP/wiki)

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for contribution guidelines and local test commands.

## Support Auto XDP

Auto XDP receives donations through its fiscal host, [Open Source Europe (OSE)](https://www.opensourceeurope.org/).
Donations help us run test servers, test Auto XDP on more Linux kernels and
network cards, and maintain our release tools. You can donate or see the project's
income and expenses on [Open Collective](https://opencollective.com/auto-xdp).

### GitHub Sponsors

<!-- sponsors --><a href="https://github.com/OakChaser"><img src="https:&#x2F;&#x2F;github.com&#x2F;OakChaser.png" width="60px" alt="User avatar: OakChaser" /></a><!-- sponsors -->

## License

[MPL 2.0](./LICENSE) © 2026 Yunheng Liu
