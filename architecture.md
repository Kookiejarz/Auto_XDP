# Auto XDP: workload-aware exposure

Auto XDP has two decisions in separate layers:

```text
operator intent + live endpoint + workload attribution + ingress zone
                              -> effective exposure
```

`LISTEN != AUTHORIZATION`. The control plane discovers runtime endpoints and
compiles only approved endpoints into the existing XDP or nftables backend.
The dataplane never needs to understand PIDs, systemd, containers, or policy
files.

[Architecture overview](architecture.svg) · [Listener reconciliation](diagrams/reconciliation.svg) ·
[Event delivery](diagrams/events.svg) · [Packet processing](diagrams/data-plane.svg) ·
[Upgrade transaction](diagrams/installation.svg)

## Reconciliation data contract

A round captures one deeply immutable `ConfigSnapshot`. Discovery, policy,
backend operations and explanation readers receive that same snapshot.
`parse_toml_config()` validates candidates without changing live configuration;
only a fully validated candidate may be published by `apply_toml_config()`.

| Model | Meaning |
|---|---|
| `ConfigSnapshot` | Fixed discovery settings, authorization/protection policy and backend settings for this round. |
| `ObservedState` | Facts and attribution evidence; discovery never authorizes traffic. |
| `DesiredState` | Complete endpoint targets plus explicit global tuning and the configuration snapshot. |
| `AppliedState` | Actual admission facts, kernel-confirmed resources, cached execution records and unknown state. Missing evidence means unknown. |
| `ReconcilePlan` | Target, endpoint changes and dependencies: revoke → prepare → admit → cleanup. |
| `ApplyResult` | Successful operations, failed operations with reasons, blocked targets, confirmed closed endpoints and unconfirmed resources. |

`EndpointKey` is `(protocol, address, port, zone)`. `EndpointPolicy` attaches
resolved authorization, protection limits, SYN-cookie mode, profile and
`instance_id` to that key. Linux identifies each socket by network namespace
and socket cookie. The inventory retains its inode and a file descriptor per
holder for attribution. NAT-only publications use container ID and start time
when available.
Shared listener lifetimes are retained together. Restarting a protected listener
changes its policy generation even if discovery missed the closed interval.

Endpoint policies are the only endpoint targets in `DesiredState`. Flat port,
zone, rate and profile fields belong to `BackendProjection`, compiled at the
backend boundary. Legacy port adapters/bootstrap explicitly construct that
projection. XDP executes `ReconcilePlan.steps` and records every operation failure
in `ApplyResult`; its compatibility failure count is derived from that journal. XDP uses
`endpoint_scopes` (24-byte key, 4-byte value) to check address family, destination
address and ingress interface before TCP/UDP/SCTP admission. Public fallback
cannot override named private-interface deny entries. nftables applies the same
scope gate ahead of trust and protection rules, using one atomic transaction.

Protection maps still use native port keys (profiles use zone/port keys). When
endpoint targets require incompatible values on one such key, the projection
keeps those targets closed and reports the limitation. Missing protection maps
also block admission. nftables cannot supply XDP profiles or SYN-cookie protection;
those endpoints remain closed after a successful transaction. Scope outside a
single-family nftables table is reported as unknown, never confirmed closed.

XDP revocation failures stop dependent preparation and cleanup. Successful
writes form a cached execution journal; kernel readback confirms resources and
admission separately. Read errors preserve the last cache and mark the resource
unknown. nftables transaction acknowledgment confirms that generation; later
cache reads are labeled cached. Dry runs never report successful application.
Failed or unconfirmed one-shot enforcement exits with status 1.

The new map is required by the loader and ABI manifests. Upgrade/rebuild the BPF
object and reload the installed runtime together with the Python controller;
existing pinned programs without `endpoint_scopes` fail the readiness check.

### XDP reconciliation and readback

Each policy pass indexes systemd units, process names and fallback subject
names in configuration order. Earlier container predicates retain precedence.
The pass resolves each listener once and shares the grant's port set across
listeners in the same subject, zone and protocol. A new snapshot starts with
fresh indexes.

TCP and UDP each store both rates and the two source prefixes in one record
per port. The sparse `tcp_port_cfg` hash also carries SYN-cookie mode, the
whole-port base and the accept-queue hint. A port with a nonzero mode keeps
its record even when both source limits and the base are zero. A policy
change replaces one complete record in the prepare stage. Refreshing only
the queue hint leaves existing grants open. A failed policy update enters
the operation journal and keeps the affected group closed. Confirmation
compares the full record with the target after kernel readback.

Each endpoint depends on its direct scope keys. Public endpoints also depend
on the final entries for named interfaces, where an explicit zone entry takes
precedence over the default deny. Confirmation resolves interfaces again and
compiles all endpoints together. It publishes the endpoint cache only after
readback. Scope hash reads drain each batch including the final partial page.
An unsupported batch operation or an oversized bucket restarts the scan by
key. A failed scan leaves the previous cache intact.

### Optional read-only array mapping

Set `AUTO_XDP_MMAP_ARRAYS=1` in the build environment to enable
`BPF_F_MMAPABLE` for `tcp_whitelist`, `udp_whitelist` and `sctp_whitelist`.
Use the same setting for a complete
build of XDP, TC, and the handlers. The default build keeps the original flags.
Changing flags requires newly created maps and matching objects. The controller
checks the live map type and flags and continues to use batch reads on old
pins or if mapping fails. Existing pins are never converted in place.

The mapping uses `PROT_READ` and the kernel's eight-byte slot alignment.
Writes still use BPF system calls. Verification scans all slots, skips zero
blocks and closes the mapping with its map descriptor. This does not provide
an atomic snapshot across independently updated slots or maps.

The separate `listen_gate` array always uses `BPF_F_MMAPABLE`. A guarded
controller needs a 64-bit process and writes only its own aligned fields.
Rebuild the programs, launcher and controller together. Restart once to
create a matching map generation. A reload of configuration alone cannot
add lifecycle hooks to an older program.

## Runtime objects

`RuntimeEndpoint` records protocol, bind address, port, bind scope, ingress
zone, subject, attribution state, and evidence source. Bind scope is descriptive:
`0.0.0.0:5432` is a wildcard bind, not a public-access grant.

Attribution is evidence, not authentication:

| State | Evidence | Exposure behavior |
|---|---|---|
| `exact` | systemd cgroup or socket activation target | may match a grant |
| `delegated` | explicit process-name mapping | may match a grant |
| `shared` | more than one owner on a port | only compatible grants may match |
| `ambiguous` / `unknown` | no safe owner | deny; never widen exposure |

The Linux observer combines SOCK_DIAG with file descriptors in `/proc`,
systemd cgroups and socket units matched by protocol, bind address and port.
The same socket can belong to PID 1 and the activated service. Docker and
Podman supply running container identities and published addresses. Runtime
reservations are checked against the executable and binding evidence. An
application named `docker-proxy` or `conmon` cannot claim a published port
by name alone.

## Policy

Policy is TOML because it is the project's existing configuration format:

```toml
[policy]
mode = "enforce" # observe | audit | enforce

[zones.public]
interfaces = []

[zones.trusted]
interfaces = ["tailscale0", "wg0"]

[unknown_subjects]
public = "deny"
trusted = "deny"

[subjects.minecraft.resolve]
systemd_unit = "minecraft.service"

[subjects.minecraft.exposure.public.tcp]
ports = [25565]

[subjects.minecraft.protection]
profile = "minecraft"
```

The resolver evaluates, in order:

1. a live endpoint exists;
2. its ownership matches a configured subject;
3. the subject has a grant for its zone, protocol, and port;
4. the optional protection profile is attached to that already-authorized port.

No listener, service-name catalog, trusted source, or protection profile can
create an exposure grant. Public grants use the global port maps; non-public
grants use interface-index/port maps (or equivalent nftables interface rules).
When several owners share one port, incompatible protection profiles close the
port because the runtime inventory cannot prove one compatible policy.

`observe` prints endpoint evidence and makes no backend changes. `audit` also
compares the runtime inventory with grants and makes no backend changes.
`enforce` reconciles the approved live set. Every decision can be printed with
`xdp_port_sync.py --mode audit --explain`; reconcile latency is logged in
milliseconds.

## Listener lifecycle

An event can close an admission and request new evidence. Only the policy
controller can grant access. The registry tracks a group per protocol and
local port. It keeps addresses, interfaces, zones and all candidate owners
separate when checking the grant. A change can suspend the whole group
while other ports retain their policy.

```text
TCP listen / close     UDP bind / unhash / connect     FD transfer
        |                         |                         |
        +-------------------------+-------------------------+
                                  |
                 matching network namespace
                                  |
                  fence unproven changes ----------> XDP checks each admission
                                  |                            ^
                  controller ring (ls_events)                  |
                                  |                            |
           snapshot generation -> SOCK_DIAG -> holders         |
                                  |                            |
                    resolve grants and apply policy            |
                                  |                            |
                   read back and confirm generation -----------+
```

### Kernel revocation

On supported Linux hosts the launcher attaches a complete set of seven
CO-RE links before collecting the candidate XDP policy. It verifies the
network namespace, ABI, link identities and shared map ID. Replacing a
guarded generation with an unguarded candidate fails. Each XDP generation
has its own pins and a separate controller ring. The relay reads a
best-effort copy from `ls_monitor`.

Each TCP or UDP port owns a 24-byte slot in `listen_gate` (3 MiB total).
The kernel advances the serial before reporting a revocation. XDP checks it
against the controller's approved limit and checks any publication expiry.
This also applies to cached TCP admissions and tracked fragments. A failed
ring reservation increments the loss counter and leaves the new serial in
force. This check limits future packet admission. It sends no reset and
cannot recall a packet already delivered to Linux.

The controller snapshots serials **before** discovery. It verifies each
socket cookie, rejects retired cookies still visible during unhash, and
confirms policy readback before publishing a matching limit. It never
writes the kernel's serial. A concurrent change therefore wins. A validated
configuration withdrawal first fences the group, then removes admission
scopes and invalidates cached decisions. A failed update cannot use stale
evidence to lift that fence.

For N interchangeable authorized sockets with the same addresses, subject
and profile, the limit can cover N−1 closes. An unverified join, UDP peer change or
descriptor transfer advances by 65,536, beyond any departure allowance.
A duplicated file descriptor shares one cookie. Connected UDP sockets,
mixed scopes and container publications receive no departure allowance.

An already admitted host TCP service can add a matching `SO_REUSEPORT`
socket without suspending the port. After policy readback the controller
records a socket cookie, holder FD, PID namespace, process start time,
name, cgroup v2 identity and serial in the observer's private `ls_join` map.
Both the pre-listen hook and the successful return check that evidence,
the live anchor, credentials, exclusive files, private FD table, address
family, bind address and IPv6-only setting. The new FD must be below 256.
Missing evidence, shared files, device bindings, publication leases,
profiles and SYN-cookie modes other than off retain normal revalidation.

The joining process can also be a forked child or sibling. The hook checks
the original task, its live descriptor, a shared executable file object,
fork and exec history, credentials, names, PID namespace and cgroup. A
worker must release any inherited copy of the listening FD first. An
independent exec of the same binary requires discovery. A single extra
reference held by select or poll is discounted only when the inline poll
entry matches the holder, file and socket wait queue. Unrecognized wait
layouts and unavailable task lookups fall back to normal revalidation.

With observer ABI 2, an ordinary TCP close costs two serial units. The
controller can reserve one unit for a single eligible listener. A successful
equivalent listen records both cookies, tasks and FDs in `ls_pair`. The
first close can consume the reservation by atomic compare-and-swap only
while the other socket and its exclusive holder still match. The last
close, a stale pair or missing evidence costs two. The reservation never
stacks with the normal N−1 allowance for a confirmed group. UDP and the
older ABI still charge one unit per close.

The controller still receives the addition and close events. An overflowing
addition fences the port. A dump that straddles a verified handoff cannot
publish the retired member again. The controller retries while keeping
only the existing admission for that exact pair and unchanged policy.
Rolling back to the live original FD permits another equivalent join,
but a second handoff must wait for fresh proof. An explicit withdrawal or
lease expiry takes precedence throughout. Upgrade the observer and
controller together when enabling this behavior.

### Discovery and recovery

The controller thread owns discovery, reload, apply and readback. Its
receiver thread keeps at most 256 changed groups. Active groups request
immediate work. New groups get a 25 ms coalescing window, allowing a
short-lived UDP client to disappear without a policy update. Only an open
and close with the same cookie can cancel each other. A targeted refresh
replaces both address families for the affected groups. Events received
during an apply remain pending for the next round.

A lost event, invalid record, source change or queue overflow discards
partial work and requests a complete inventory. A dropped connection to
the hooks also reactivates socket diagnostics. The controller retries failed
or unconfirmed writes, checks for changed map descriptors and runs a full
reconciliation every 30 seconds. Process events can request an earlier
inventory. The following intervals are scheduling targets on a running
controller. Slow discovery or backend writes can delay the next round.

| Evidence | Coverage and timing |
|---|---|
| Native XDP | TCP listen and close, UDP bind, unhash and peer changes, and observed descriptor transfers invalidate the corresponding namespace-local grant in the kernel. A new listener still needs identity, scope, policy and backend confirmation. |
| Shared and inherited descriptors | A one-second audit checks known holders and searches new processes for inherited sockets. A fork, exec or ownership change with no socket event depends on this audit or a full inventory. |
| Connected UDP | Discovery requires another socket on the port, a receive backlog or recorded drops. A traffic-only change can wait for a full inventory. A connected UDP client alone carries no grant. |
| Docker and Podman | Host networking uses the socket and cgroup. Published ports use live runtime listings, including NAT without a host socket. Selected nftables changes request an inspect after 250 ms. A periodic listing runs every five seconds. On guarded XDP the last verified listing gives published TCP/UDP groups a 15-second lifetime. Reusing the cache never extends it. |
| SCTP | With SCTP diagnostics available the controller checks admitted listeners every 200 ms and looks for new listeners on a one-second tick. The endpoint scope and SCTP handler enforce the resulting policy. |
| nftables | When hooks attach, the controller uses events to insert temporary drops in the managed admission chain before discovery. On loss it suspends known active TCP/UDP groups. nftables needs the controller to perform revocation. |
| SOCK_DIAG fallback | Without the native observer the controller checks admitted listener groups every 200 ms. New listeners use a one-second scan, consecutive readings and bounded backoff. Process and legacy relay hints can trigger earlier discovery. |

Use `axdp backend --json` to inspect `listeners.source`, `kernel_guard`,
`netns` and cumulative `lost`. An inconsistent observer reports
`unverified` and degrades backend health. The CLI and TUI filter XDP
port lists by the live generation. On nftables they subtract the marked
temporary drops from the table's port sets. The observer covers
the managed network namespace. A private container socket requires a host
publication or a separately managed interface in its namespace.

## Control and data planes

```text
systemd / sockets / containers
              |
              v
       Runtime endpoint observer
              |
              v
       Workload attribution
              |
              +--> Exposure grants
              +--> Protection profiles
              |
              v
       Policy reconciler + explanation
              |
              v
       XDP maps or atomic nftables ruleset
              |
              v
       XDP ingress -> Linux network stack
```

XDP consumes ingress-interface/protocol/port policy, source ACLs, rate limits,
and handler state. A service handler is one object with one XDP ingress entry
and an optional TC egress entry, sharing private protocol maps. The generic
TC dispatcher resolves the ingress service binding, rechecks current policy,
then queries Linux conntrack before tail-calling the handler. The `minecraft`
profile automatically binds both entries before exposure. It validates the Minecraft Java handshake and first
status/login packets, rate-limits status and login attempts by source prefix,
and uses Linux conntrack plus TC egress server progress to verify a session.
The bounded `mc_verified` LRU stores full 64-bit policy/profile generations;
the compact connmark is only a hint, never sufficient authorization. Generation
changes or missing proof records revoke an already verified flow without
reopening handshake probation. Server replies must traverse this host's egress
hook. If XDP or the handler is unavailable, the
profile's ports remain closed instead of silently falling back to generic
nftables protection.

The base XDP program also queries Linux conntrack for TCP/UDP IPv4/IPv6 replies
before checking service exposure, but after packet validation. Only confirmed
connections in REPLY direction receive this exception: inbound service traffic
in ORIGINAL direction still traverses authorization, limits and handlers.
The first UDP reply and TCP SYN-ACK need not have SEEN_REPLY/ESTABLISHED yet.
XDP lookup neither creates nor refreshes entries; the normal stack owns their
timeouts, TCP validation, NAT and teardown. The TC service-binding LRU stores
only route metadata; it does not emulate transport state or authorize traffic.
Unsupported NAT tuple translations are observation misses. Versioned compatible
handler replacement reuses its pinned private state maps and retains the state
epoch; object hashes independently trigger code reloads. Minecraft preserves
pending dialogue, verified proof and rate limits. Incompatible state contracts
reject replacement and retain the previous handler; explicit unload discards
state. Both dispatch entries roll back on publication failure without losing
in-flight updates. The cross-hook switch is not atomic, so the compatibility
contract includes concurrent old/new access. Main firewall map recreation and
cross-schema field conversion are outside this contract. See
[the handler SDK](handlers/README.md).

Startup activates namespace-local IPv4/IPv6 conntrack hooks using the owned
`inet auto_xdp_conntrack` nftables table (an output counter, no packet verdict).
Successful candidate loading verifies the lookup/release kfuncs before replacing
the running XDP program. Missing activation support fails startup; normal
transactional fallback rules still apply. Stop preserves this table with the
active data plane; full disable and uninstall remove it without flushing other
rules or connection entries. The 12-byte lookup ABI uses the ingress device's
network namespace and conntrack zone 0 (not an Auto XDP exposure zone).
NOTRACK, nonzero conntrack zones, or connections tracked only in another netns
do not get the reply exception. Host SNAT reply tuples are supported; arbitrary
cross-namespace/container routing requires separately verified hook placement.

The XDP backend requires Linux conntrack lookup kfuncs; unavailable
profile protection remains closed. Optional SYN-cookie request-socket handoff
also rejects NAT or unverifiable NAT state in its network namespace, since NAT
LOCAL_IN can clear the assignment before TCP consumes it.

### Established TCP and optional port handlers

An empty TCP or UDP port-handler slot skips context preparation, egress
route tracking and the tail call. The loader publishes `frag_handlers`
before each port program, verifies the binding and clears the marker only
after removing the program. Use the managed loader when installing custom
handlers. Required TCP profiles are dispatched separately and still fail
closed if unavailable.

The `[xdp.tcp_cache]` section controls the established TCP cache. The default
`slots_per_cpu = 256` uses 14 KiB per possible CPU for entries. The other
choices are 512, 1024, 2048 and 4096 (up to 224 KiB per CPU), plus map
overhead. The `tcp_fast` outer array points to up to 16 pages of 256
per-CPU entries, each 56 bytes. On SIGHUP the controller adjusts the page
count and hash width. Setting `enabled = false` releases all pages.
Missing pages during a resize fall back to ordinary checks. The controller
reads back the allocation and retries incomplete changes.

With `slots_per_cpu = "auto"`, the controller keeps an existing supported
capacity or starts at 256. In watch mode it samples the same 64 slots per
CPU every five seconds. Each cache fill or hit increments a per-CPU activity
counter in the entry's former padding. Replies that go straight to conntrack
do not contribute. The signal is the number of counters that changed on the
busiest CPU. It estimates demand without counting sockets or adding a BPF
map lookup per packet.

Two consecutive intervals with at least 16 active slots double the capacity.
At most four active slots for 60 continuous seconds halve it. Each step stays
within 256–4096 and starts a fresh measurement window after readback.
A gap longer than ten seconds or a failed sample discards the old baseline.
Fixed sizes bypass sampling and counter writes. Automatic sizing requires
the matching XDP program and controller. A one-shot sync preserves the
initial size until the daemon begins sampling.

Only a confirmed ESTABLISHED flow in the original direction can populate a
slot after scope authorization. The key includes ingress interface, address family, both
addresses and both ports. A collision or CPU change can cause a miss and
the regular lookup path runs. The cache carries no conntrack reply privilege.

The shared `tcp_fast_ports` array uses one byte per TCP port (64 KiB total).
Setting `reply_hints = false` bypasses hint reads and writes on the packet
path and probes every eligible flow while caching is enabled. The shared
array stays allocated even when caching is disabled. With the defaults,
a successful fill marks the destination port. Until then, packets skip the
per-CPU probe and go directly to conntrack, including replies arriving on
client ports. This works for services on high ports and zone-only bindings.
The controller clears all marks once before publishing a fresh scope
generation. A stale mark can cause an extra probe, but the full key,
policy and scope generation are still checked.
Clearing a mark only forces a new lookup. Neither value authorizes a packet.

Only unfragmented ACK or ACK-with-data packets without SYN, FIN or RST
are eligible. Private sources subject to the bogon check use the regular
path. A hit replaces the connection lookup and address-scope search only
when the current zone or port still grants access, no profile or port
handler applies, and a pure ACK needs no cookie validation. In these cases
the result is the same for an original packet, a reply or a missing flow.
Linux still checks TCP state after XDP passes the packet.

The controller writes zero to `tcp_scope_epoch[0]` before each TCP scope
mutation. Zero disables cache reads and fills. A failed invalidation stops
the write. After successful readback the controller publishes a fresh
nonzero generation. Cache fills retain the generation sampled before the
scope lookup. A later generation cannot reuse an earlier decision. Tools
writing `endpoint_scopes` directly must follow this protocol or leave the
epoch at zero. A raw scope write alone cannot invalidate cached decisions.

Upgrade the program, controller and maps together. The loader requires
`tcp_fast`, `tcp_fast_ports`, `tcp_scope_epoch` and `tcp_port_cfg` and rebuilds generations
that use the old flat cache or separate SYN-cookie policy arrays.

### SYN-cookie limits and recovery

The optional module uses XDP to send SYN-ACKs and TC ingress to assign
validated requests to a Linux listener. Deploy the main program, both
module programs and their maps together. The new shared `sync_feedback`
array takes 3 MiB of value storage and counts challenges sent and successful
TC assignments by destination port across IPv4 and IPv6. An assignment does
not guarantee that the application called `accept()`.

Before admitting protected TCP endpoints the controller checks the XDP
dispatch entry and the pinned TC program on every managed interface. The
installer and launcher pass the interface list in `IFACES`. A direct
controller invocation must also supply it when using SYN cookies. Each
reconciliation shares one initial check and one check before admission
across all endpoints. The controller updates `sync_run_cfg` only on
change and verifies the effective settings before admission. If the
binding changes or the settings cannot be confirmed, the affected TCP
ports stay closed until a successful reconciliation. A reload stages its
policy before loading the module and verifies both hooks after the switch.

TC skips the tuple lookup for ordinary ACKs on ports where `sync_feedback.sent`
is still zero. XDP increments this counter before transmitting a challenge.
Once a port has issued a challenge, TC continues checking its tuples for the
rest of the map generation, including ACKs carrying data and ACKs received
after a policy change. Keep the feedback counters and handoff maps together
across reloads. Never reset the counters while retaining the handoff maps.

The guard counts eligible SYNs across all CPUs in one window per port.
With the default one-second window and a base of 1,000, static `auto`
starts challenging at 900 and drops new SYNs at 2,000. `always` challenges
from the first SYN and drops at 1,000. A zero per-port override disables
the rate triggers. A zero global default derives the base from the greater
of 1,000 and the per-source limit.

Only a window change takes the port lock. Concurrent CPUs use one atomic
increment to get distinct counts below the limit. Once the count reaches
the limit, subsequent drops skip this write. Use the packet counters for
drop totals because the rate counter stops tracking excess volume.

Dropping ends at the next window. While the cooldown is active, new SYNs
below the challenge threshold get a cookie. They do not prolong recovery.
Once the cooldown ends, normal admission resumes below the threshold.
The guard still validates outstanding cookie ACKs for 125 seconds after
the deadline. The default cooldown is five seconds.

With `modules.syncookie.adaptive = true`, the guard computes the next
`auto` challenge threshold at rollover. It never raises the configured
threshold or changes the drop limit.

- After four qualifying windows, use twice the exponentially weighted
  average of eligible SYNs, bounded between half the configured activation
  and that activation. Each new sample contributes one quarter. During
  challenges, only windows with at least 16 challenges and 75% successful
  handoffs train the average, using successful handoffs capped by challenges
  sent. A new base or a gap of two window lengths resets the history.
- If fewer than 25% of at least 16 challenges led to handoffs, use half
  the configured activation in the next window. ACKs can cross a window
  boundary, so this ratio is an estimate.
- A TCP accept queue at least 75% full triggers challenges from the first
  SYN in the next window. The daemon samples listening sockets with
  SOCK_DIAG. Pressure hints expire after 35–45 seconds without a refresh.
  The hint shares the port's existing cookie policy record.
  If queue data is unavailable, the other signals still apply.

### IP fragments

The XDP backend counts first, middle, final and IPv6 atomic fragments before
applying `firewall.ip_fragments`. The default is `"drop"`. Set it to
`"tracked"` to admit **ordered** fragments for UDP and established TCP.
This switch leaves the nftables backend unchanged. Upgrade the XDP program
and its maps before enabling it. Subsequent mode changes use the normal
daemon configuration reload.

The first fragment must contain a complete transport header. Each piece goes
through the source and conntrack checks. Inbound service traffic must still
match current interface, address and port rules. UDP rate limits charge each
eligible piece at its actual IP length. A UDP header's length must match the
end of the final piece. TCP needs a confirmed, established Linux conntrack
entry and an ACK with neither SYN nor RST. Service ports with an Auto XDP
port handler or TCP profile reject fragmented input, including IPv6 atomic
packets. Keep the default if you load custom programs outside Auto XDP.

The shared `frag_cache` LRU holds up to 16,384 associations, keyed by IP
family, addresses, protocol, datagram ID, ingress interface and visible VLAN
stack. Each record holds ports, UDP length, an expiry and a byte cursor.
Only an authorized first piece creates a record. An atomic update advances
the cursor on each accepted continuation. A final piece closes the record.
Duplicate IDs remain unavailable until expiry or eviction. The two-second
deadline starts at the first piece and never extends. Missing state, gaps,
overlaps, repeated pieces and datagrams exceeding 128 pieces fail closed.
An IPv6 atomic packet is checked independently and uses no cache entry.

Tracked packets require a fixed IPv4 header or a direct IPv6 Fragment
header followed by TCP or UDP. Other fragmented protocols, IPv4 options
and additional IPv6 extension headers remain blocked. Linux buffers the
payload and performs reassembly and final transport validation. Enable
tracking only where needed, as incomplete datagrams consume kernel
reassembly resources and reordered traffic can be lost. This setting does
not add TCP stream reassembly or cross-packet application inspection.

`axdp stats` reports `FRAG_FIRST`, `FRAG_MIDDLE`, `FRAG_LAST` and
`FRAG_ATOMIC` for detection, and `FRAG_PASS` and `FRAG_DROP` for decisions.
Detailed rejection counters include `FRAG_INVALID`, `FRAG_STATE_MISS`,
`FRAG_PROTECTED` and the relevant existing policy or rate-limit reasons.
These overlap with the decision counters.

## Safety rules

- Malformed TCP/UDP packets, truncated Ethernet/VLAN/IP headers, and IP
  fragments that cannot be classified safely are dropped before policy lookup.
- Unsupported protected protocol cases are dropped or explicitly delegated to
  a backend that can classify them.
- A missing or failed discovery snapshot does not replace the last known-good
  backend state with an empty policy.
- New protection state is prepared before a newly authorized port is exposed;
  closing a port happens before its supporting state is removed.
- Relay, TUI, and packet telemetry are observability only and cannot widen or
  disable enforcement.

## Current implementation map

| Concern | Implementation |
|---|---|
| management commands, approvals and shared readers | `auto_xdp/admin/` |
| endpoint model | `auto_xdp/state.py` |
| socket and cgroup observation | `auto_xdp/discovery/listeners.py` |
| socket generations and XDP enforcement | `bpf/listener_watch.c`, `bpf/include/listener_gate.h` |
| observer installation, ring consumption and generation confirmation | `auto_xdp/bpf/listener.py`, `ring.py`, `gate.py` |
| targeted discovery and fallback scheduling | `auto_xdp/discovery/registry.py`, `notifications.py`, `listener_check.py` |
| holder audits and publication hints | `auto_xdp/discovery/ownership.py`, `publications.py` |
| TOML policy validation | `auto_xdp/config.py` |
| grant compilation and explanations | `auto_xdp/policy.py` |
| observe/audit/enforce and latency | `auto_xdp/syncer.py`, `auto_xdp/cli.py` |
| fast ingress enforcement | `bpf/xdp_firewall.c`, `bpf/include/`, and zone-port maps |
| backend application | `auto_xdp/backends/xdp.py`, `nftables.py` |
| packet-event emission and loss counters | `bpf/include/telemetry.h`, `counters.h` |
| stable reason catalogue and v1/v2 event decoder | `auto_xdp/telemetry/events.py` |
| ring consumption, bounded replay, relay health | `pkt_relay.py` |
| socket client, session/sequence deduplication | `auto_xdp/telemetry/relay_client.py` |
| retained sample aggregation and diagnostic models | `auto_xdp/telemetry/traffic.py` |
| optional local country/ASN enrichment | `auto_xdp/telemetry/geoip.py` |
| observation rendering and shared curses primitives | `auto_xdp/tui/traffic.py`, `auto_xdp/tui/widgets.py` |
| interface counter sampling and the Overview traffic graph | `auto_xdp/tui/metrics.py`, `auto_xdp/tui/dashboard.py` |
| TUI navigation, snapshots and management pages | `auto_xdp/tui/app.py` |

The package root keeps configuration, policy, state and reconciliation modules.
`auto_xdp.admin_cli` remains a compatibility command entry point; current callers
use `auto_xdp.admin.cli`. The installer preserves nested package paths, discovers
update candidates recursively, and validates imports against the installed
payload independently of the source checkout.

The observation path is `XDP/TC → counters/ringbuf → relay → client → views`.
The first enqueue after a drain begins wakes the broadcaster through a
nonblocking socketpair. Further enqueues share that wakeup until the next
drain. Shutdown also wakes the broadcaster. The bounded queue preserves the
order of retained events.

The native controller consumes its own lifecycle ring directly. When using
the compatibility relay, the daemon sends a single ASCII `P` byte. The relay sends
an initial `port_change` hint and then at most one hint per drain, even if
the packet queue filled. These hints trigger discovery and carry no policy
data. Clients that send nothing keep the normal history, live and health
stream. A subscription that races with history replay switches to hints
once read. The daemon can also consume the full stream from an older relay.
TC handoff counters reuse the main pinned counter map. Built-in tail-call
programs account for their terminal verdict exactly once, since successful BPF
tail calls do not return to the main program's accounting wrapper. Custom
handlers must explicitly implement this shared-map contract to contribute to
the totals; loading arbitrary external handlers does not imply full coverage.

Event v2 keeps the original 48-byte prefix and appends ingress ifindex, original
frame length, and version metadata (64 bytes total). The new relay supports both
versions. Counter IDs are append-only, but increasing the counter array capacity
changes its map ABI and requires coordinated program/map loading. Diagnostic
stages overlap and must never be summed into packet totals. Unknown or absent
metrics remain unknown, including when reading older producers.

Packet events are a bounded sample, not a log. Each second every CPU writes at
most 256 drop events and 64 allow events (`EVENT_BUDGET_PER_WINDOW` and
`EVENT_BUDGET_ALLOW_PER_WINDOW` in `telemetry.h`; the per-CPU state is the
`evt_budget` map, shared by the main program, the SYN-cookie program and
handlers) and counts the rest as `EVENT_RATE_LIMITED` and
`EVENT_ALLOW_RATE_LIMITED`. The two allowances are separate, so admitted
connections and dropped packets cannot crowd each other out of the record. The
bound is per CPU, not per host: the ceiling is 320 events per second times the
number of CPUs receiving traffic, which on a host with dozens of busy cores is
more than the relay and TUI keep up with. Those counters are distinct from
`EVENT_SUPPRESSED` (events switched off) and `EVENT_LOST` (ring full). Verdicts
and all other counters are exact regardless.

Source summaries use the same retained client window as DROP distributions.
Only displayed addresses are enriched, using local databases and a bounded
cache; neither the dataplane nor the ring consumer performs GeoIP lookup.
GeoIP is disabled as shipped. The event table gains its country and ASN
columns, and packet details their source-network line, only for a database
that is configured and could be opened. Opening one needs the `maxminddb`
reader, which `setup_xdp.sh` provides when `[geoip] enabled = true`: after
enabling GeoIP, run the installer again. Until then the Sources and Health
pages say that the reader is unavailable.

Each TUI refresh reads the configuration once and takes the map ID from
the statistics sample. Maps and Ports share a global TCP/UDP inventory.
Only Ports applies the selected interfaces' zone overrides. The inventory
reader uses the first flag word of each array slot and cannot write slots.

The TUI samples the interface counters behind the Overview traffic graph on a
clock of its own (`axdp tui --graph-interval`, or `g` on the Overview), apart
from the slower inventory of ports, maps and handlers. It draws through
`widgets.py` alone, which is where a terminal's limits are met: ASCII glyphs
where the locale is not UTF-8, and on a terminal without colour reverse video
for the selection only, with the focused panel marked by a bold title.
`axdp tui` exits with status 130 on Ctrl-C; during a handler change it first
lets the change finish and prints how it ended.

## V1 boundary

Implemented here: TCP/UDP/SCTP endpoint inventory, normal systemd and socket
activation attribution, separate bind scope and ingress zone, explicit grants,
explainable decisions, effective-port reconciliation, stale exposure removal,
latency measurement, and fail-closed structural parsing.

Implemented after the V1 baseline: Docker/Podman published-port attribution,
including NAT-only publications, and the approval workflow.

Deferred until separately evidenced: additional service-specific profiles,
destination-CIDR policy selectors, strict
per-packet workload authentication, full L7 inspection, custom BPF conntrack,
and upstream volumetric mitigation.

### Protocol handler lifecycle

GRE (47), ESP (50), and SCTP (132) use the common handler object loader and
transactional XDP/optional-TC publication. Their built-ins remain stateless,
with explicit empty state contracts; SCTP policy stays in the public whitelist
and endpoint-scope maps. Canonical pins live in `protocol_handlers/PROTO/`.
Legacy flat pins are adopted only with verified ownership; unknown private
state requires an explicit unload. Compatible custom protocol modules reuse
versioned private maps across replacement, including in-flight updates.

`tc_proto_handlers` dispatches complete outgoing GRE/ESP/SCTP datagrams by
protocol capability. Its context carries the wire tuple and an explicit
unavailable conntrack direction, without inferring a service or association.
Protocol-specific correlation belongs to the module. TCP/UDP service handlers
retain their existing ingress-policy and confirmed-reply checks. See the
[handler SDK](handlers/README.md) for both context contracts and lifecycle.
