# Gaming profiles and DNS failover

Proposed work, with no assigned release. Profile names below describe test
cases. They are not configuration keys. Start from the [gaming measurements](gaming.md),
[transport fixes](game-fixes.md) and [current configuration](../guides/configuration.md).

## Keep the game path stable

A client can reach an S5Core ingress by IP while the game launcher cannot
resolve its login service. A SOCKS5 request carrying a hostname can succeed
at the same time. Test both paths. Keep healthy sessions on their current
ingress when only DNS fails.

| Candidate profile | Behavior to test | Reasons to reject it |
| --- | --- | --- |
| Low latency | Prefer verified native UDP for UDP flows. Keep game TCP traffic separate from bulk downloads. Bound queue age and avoid artificial jitter. | More long pauses under load or starvation of other flows. |
| Loss recovery | Compare adaptive FEC with selective duplication on independent paths. Deduplicate before delivery and cap extra bytes per flow. | Late recovery, duplicate delivery or bandwidth above the cap. |
| Stable route | Pin each game flow to its path. Require sustained failure before switching. Test the existing UDP-to-TCP fallback when UDP stops working. | Route flapping, a changed public source IP mid-match or avoidable reconnects. |

1. Replay identical tick sequences with a direct control and current defaults.
   Include a clean link, jitter with zero loss, saturated upload, burst loss,
   an idle interval followed by a burst and a UDP black hole. Test TCP-only
   games separately. Tunnel FEC cannot remove TCP ordering delays end to end.
2. Record p95/p99 tick gaps, longest freeze, missed tick deadlines, reorder,
   reconnects, wire bytes, CPU and peak memory. Count late packets even when
   the game reports no loss. Compare one change at a time on a real router.
3. Before enabling a profile by default, require repeatable improvement in
   its target scenario, no extra disconnects and no clean-link p99 regression
   outside baseline variation. Set CPU and bandwidth limits before each run.

## Establish the tunnel without DNS

1. Exercise the existing IP-only path first. Configure a literal IP and port
   in `SERVER_ADDR` and ordered backup IPs for the same server in
   `INGRESS_FALLBACKS`. Keep `INGRESS_CAROUSEL` off. Route all ingress IPs
   through the physical uplink so reconnection cannot loop into the tunnel.
2. For WSS, use the primary IP in `WS_URL`. Preserve the configured Host,
   TLS identity, CA and pins across attempts. Verify cold start and reconnect
   with an empty cache and all local resolvers unreachable. A certificate or
   authentication failure must never weaken verification.
3. Test primary IP -> backup IP 1 -> backup IP 2 under one bounded retry
   budget. Check authenticated traffic in both directions. A successful TCP
   connect alone is insufficient. Verify native UDP separately. Record the
   selected IP, failure class, time to first useful packet and retry count.
4. If every IP on one host fails, evaluate a separately configured secondary
   server with its own identity and credentials for new connections. Losing
   the whole host defeats same-host IP redundancy. Existing sessions may need
   a game reconnect if the exit IP changes. Do not promise seamless migration.

## Resolve destinations during an outage

Keep the resolver policy at the component that receives the lookup. A client
that resolves locally before opening a socket needs a working DNS forwarder
on the device or router. S5Core cannot recover a request it never receives.

| Input | Ordered behavior |
| --- | --- |
| Destination IP already known | Forward the literal address through the selected tunnel without a reverse lookup. Preserve routing and destination restrictions. |
| SOCKS5 hostname | Pass the name to the exit when policy allows. Ensure the exit resolver is independent of the failed client resolver. Apply address restrictions after resolution. |
| Public DNS query from a device | Try the configured primary. On timeout, transport failure or SERVFAIL, use an approved encrypted resolver reached by fixed IP through an authenticated tunnel. Allow a direct encrypted backup only by explicit policy. |
| Private or split DNS name | Use its designated local resolver only. Return an error if unavailable. |

For the router test, use Quad9 without ECS as the approved backup. Verify
the TLS identity independently of the dial IP. Send no queries to the backup
while the primary works. Respect valid NXDOMAIN, NODATA and policy denials.
Never silently fall back to plaintext DNS or send game traffic directly.

Cache valid answers for their TTL. Coalesce concurrent misses and share
failure state across lookups so every new query does not pay the primary
timeout. Bound the total lookup time by the caller's deadline. Probe the
primary with a fixed test name during an outage and require consecutive
successes before returning. Apply recovery to new lookups and connections
without restarting the tunnel or flushing active flow mappings.

## Acceptance tests

Run each case from cold start and during a match. Capture DNS queries at
the client and exit, check the selected ingress and measure login time,
time to first packet, longest tick gap and recovery time.

- [ ] Healthy primary. No backup DNS traffic and no DNS lookup for ingress.
- [ ] Client DNS down. Literal-IP flows continue, SOCKS5 hostname requests
      succeed remotely and an application using system DNS can log in via
      the router fallback. No ingress switch due solely to DNS failure.
- [ ] Primary ingress down with DNS healthy. New connections reach the next
      configured IP without switching resolvers.
- [ ] DNS and primary ingress down together. Establish the backup tunnel
      by IP first, then resolve a previously unseen public name through it.
- [ ] All permitted paths down. Return a bounded error with a distinct
      ingress or resolver reason. No direct traffic leak or retry loop.
- [ ] Intermittent recovery. Verify stable failback, no repeated switching,
      no forced reconnect of healthy flows and no external private queries.
