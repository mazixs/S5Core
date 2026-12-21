# IP ingress and DNS failure tests

On 2026-12-21, three disposable Linux network namespaces held the client,
S5Core server and destination. The client had a dummy default tunnel route
for IPv4 and IPv6 and individual physical routes to three ingress IPs and
the primary DNS IP. The server had a second interface towards the echo
services and a test DoH server. No test packet left the namespaces.

The binaries used Go 1.27.5 and the integrated client and server from
PRs #77 through #85. The DNS cache checks include the HTTP freshness
fix in #77. The test DoH endpoints used a temporary CA, with TLS name
verification enabled. The secondary used the same address and name as
Quad9 inside the isolated network. This test measures the routing and
failure logic, independent of any public resolver.

## Cold start

The primary silently discarded packets, the first alternate refused
connections and the second alternate served both obfs and WSS. The
client used literal IPs, `DIAL_TIMEOUT=1500ms`, `PREWARM=false` and
`UDP_NATIVE=true`. Each row and column started a fresh client. Times
include local SOCKS setup through the first successful payload echo.

| Transport | TCP first | UDP first |
| --- | ---: | ---: |
| obfs | 4.822 s | 4.741 s |
| WSS | 4.738 s | 4.823 s |

* All four runs also carried TCP and UDP to IPv4 and IPv6 destinations
  and to a SOCKS hostname. Native UDP carried application packets.
  The client resolver saw zero requests until a separate system lookup
  deliberately timed out. The server resolver saw A and AAAA queries.
* A hostname with only loopback answers failed over TCP and UDP.
  A mixed answer containing loopback IPv4 and reachable IPv6 used IPv6.
  When the server resolver stopped answering, a fresh hostname failed.
  Established IP flows continued and the ingress did not change.
* The same WSS authority verified on the alternate. A separate direct
  test using the wrong server name failed certificate verification with
  zero echoes at the destination.

## Established service, loss of both entrances and return

For each transport, two independent instances used the same credentials
and different IPs. Each stage opened TCP and UDP connections by IPv4,
IPv6 and hostname and looked up a fresh name via the tunneled backup.
A test primary returned SERVFAIL for those names.

1. Six application exchanges and the DNS lookup succeeded on the first IP.
2. After stopping that listener all six new exchanges and DNS succeeded
   on the other IP.
3. Both listeners stopped. No new echo arrived and the DNS caller
   received SERVFAIL.
4. After restarting the first listener and waiting out the two-second
   retry delay, all six new exchanges and DNS succeeded.

Each transport made two ingress switches. On the client, nftables
output counters for the IPv4 and IPv6 echo destinations and the backup
DNS address stayed at zero. The application target and DoH backup saw
only the exit's addresses. The local resolver saw no requests.
An established stream cannot be transferred to a different process.

## Resolver transitions

A local test server logged requests without real user names. Private
zones were refused locally. NXDOMAIN, REFUSED and empty successful
answers stayed on primary. A SERVFAIL reached the backup for just that
name. EDNS client subnet data was absent from both upstreams.

* Twelve concurrent TCP and UDP lookups for the same name shared a
  single stalled primary query and one backup query. All completed in
  1.621 to 1.625 seconds. The next uncached name took 50 ms.
* With health checks succeeding, failing, succeeding and succeeding,
  the primary resumed only on the fourth check. A live cache entry was
  retained. A two-second entry was refreshed after expiry.
* A response with TTL 30 and HTTP Age 25 originally returned 30.
  Both the first and cached reply returned 5 after the fix. Two lookups
  for a no-store response produced two upstream requests.
* Stopping the SOCKS client produced SERVFAIL for two fresh names.
  The backup received no direct connection.

These tests cover explicit SOCKS callers and a local DNS forwarder.
A real TUN adapter, operating system firewall, router split DNS and
existing applications with their own resolvers require separate checks.
