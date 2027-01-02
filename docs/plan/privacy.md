# S5Veil Privacy

Proposed work, with no assigned release. Start by auditing the current
[S5Veil protocol](../veil-spec.md) and both endpoints. Record which properties
already hold, which need changes and which depend on deployment.

## Traffic across all modes

S5Veil traffic should fit the application's actual workload and avoid
distinctive patterns associated with common VPN services. Treat unexpected
network warnings, challenges and connection refusals as findings to investigate.
Apply this goal to Direct, Privacy and Multi-Hop, including native UDP,
WSS, failover and [Reverse Tunnel](README.md#bidirectional-connections).

An observer may see a connection without identifying the application. Record
unknown, VPN and other classifications separately when labels are available.
Low adoption and the absence of a warning do not establish how an ISP
classifies a flow.

For each release candidate that changes observable traffic:

1. Run the same browsing, bulk transfer, gaming, idle and reconnect workloads
   over a direct application connection, S5Veil and representative VPN services
   on controlled networks. Record versions, network conditions and sample sizes.
2. Compare connection lifetimes, packet sizes, timing, idle traffic and
   reconnect behavior. Check for recurring patterns across unrelated workloads.
   Record network alerts separately from site challenges and exit IP reputation.
3. Establish acceptance thresholds from baseline measurements before testing
   the candidate. Investigate reproducible regressions and report latency,
   bandwidth, CPU and memory costs, including on physical MIPS routers.

Keep captures private and publish aggregate results. A clean run only covers
the tested networks and workloads. It cannot guarantee that every observer
will trust the traffic or that a service will accept a particular exit IP.

## Gaming latency

Minimize added round-trip time (RTT) and preserve packet timing during play.
Keep single-hop Direct with native UDP as the preferred gaming path where
available. Additional hops require explicit selection. Never silently drop
a requested privacy guarantee to improve ping.

- Forward game datagrams immediately. Keep artificial delays, batching timers
  and waits for padding off the gaming path.
- Use the [gaming tests](gaming.md) as a starting point. Alternate runs to
  the same game endpoint without a proxy, through the current S5Veil release
  and through the candidate on the same nodes. Report both the total RTT
  difference from the direct route and the change from the current release.
- Measure application RTT (median, p95, p99), jitter, loss and stalls during
  long sessions, both on an idle link and with concurrent bulk transfers.
  Report native UDP, TCP fallback and each optional route separately.
- Set latency and loss budgets from repeated baseline runs on each target,
  including MIPS. Block changes to the default gaming path that exceed those
  budgets even if the traffic classification results improve.

## Routing and trust

| Mode | Path | Intended visibility |
| --- | --- | --- |
| Direct | Client → server → destination | One server sees both endpoints. Preserve the lightweight path. |
| Privacy | Client → entry → exit → destination | Entry sees the client. Exit sees the destination. |
| Multi-Hop | Client → entry → relay → exit → destination | Each intermediate relay learns only its adjacent hops from routing instructions. |

- **Double-Hop and encrypted destinations.** Protect the destination request
  from client to exit, including DNS names and UDP targets. Verify that entry
  cannot read it and exit receives no original client address or stable client
  identifier. Encryption between adjacent hops alone leaves this unresolved.
- **Onion routing.** Evaluate layered encryption for the proposed
  [Multi-Hop extension](README.md#session-continuity-and-routing).
  Check what each node learns during setup, errors and reconnection.
- **Ingress and egress separation.** Support independent entry and exit
  networks. Evaluate route diversity across operators, hosting providers and
  autonomous systems. Separate IPs alone do not establish independent control.
- **Reverse Tunnel.** Evaluate outbound-only node connections under the same
  visibility rules. Check both connection initiation and payload direction.

Document the limits of each mode. The local network can see the first hop,
the destination sees the exit address, and observers at both ends may correlate
timing and volume. Shared administration or logs can also link the endpoints.

## Leak prevention and session privacy

- **DNS and IP leaks.** Resolve destination names at the exit in privacy
  modes. Test IPv4, IPv6, DNS, TCP and UDP during startup, tunnel loss,
  failover and recovery. Protected traffic must fail closed if the required
  route disappears. Document which guarantees require OS routing or firewall
  support and which apply to applications using the local SOCKS listener.
- **Metadata minimization.** Audit logs, metrics, diagnostics and account
  records for addresses, names and identifiers. Define retention and redaction
  rules and test them on failed connections as well as successful ones.
- **Session isolation.** Separate users and application contexts when pooling
  or resuming connections. Use short-lived session identifiers and check that
  independent hops cannot link sessions through a shared identifier.
- **Perfect forward secrecy.** Audit key establishment and resumption. Verify
  whether disclosure of long-term credentials can expose recorded sessions.
  Evaluate this separately from periodic traffic key rotation.

For each mode, capture evidence at the client, each hop and a controlled
destination. Compare observed addresses, DNS requests and retained metadata
against the intended visibility above. Record gaps before enabling a mode.
