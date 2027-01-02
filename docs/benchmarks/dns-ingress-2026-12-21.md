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

## Full-tunnel follow-up

A second setup replaced the dummy interface with a Linux TUN device
owned by Mihomo v1.19.35, using gVisor. The default IPv4 and IPv6 routes
went to TUN and a single SOCKS5 outbound with UDP support. Ordinary
application sockets used the system resolver, with two five-second
attempts on loopback. The primary DoH endpoint and all ingress IPs had
physical host routes. The backup DoH fixture was reachable only through
S5Core. Packet counters guarded the physical interface.

With the earlier client and the default dial limit, a stalled primary
resolver plus a silent primary ingress exhausted both system resolver
attempts. Reducing the initial TCP wait to two seconds let DNS succeed.
With two silent IPs the first IP-only request still hit Mihomo's observed
five-second setup deadline. A second WSS dial after a successful health
check cost another handshake on the long path.

The revised client used the default dial and setup settings, prewarming
off and authenticated obfs or WSS. TCP could take 1.5 seconds to open,
or 500 ms per health check. The initiating request could claim its own
verified alternate once. All cases started cold. With both the active
and first alternate ingress silently dropping traffic and 120 ms added
in each direction, the second alternate carried the first echo.

| Transport, 240 ms RTT | TCP first | UDP first |
| --- | ---: | ---: |
| obfs | 4.415 s | 4.387 s |
| WSS | 4.888 s | 4.911 s |

Each run also exchanged TCP and UDP payloads over both IP families.
The client and exit resolvers and DoH fixtures saw zero queries on
these IP-only runs. The echo service saw only exit addresses. A separate
WSS fixture waited 2.3 seconds after accepting TCP before forwarding
TLS and succeeded. An incorrect certificate name failed. Optimistic
setup also passed for TCP over obfs and UDP over WSS without the TLS
session cache.

For the following system DNS runs there was no added link delay.
The time to both echoes includes resolving a fresh public name, opening
an application TCP connection and sending a UDP datagram. The test
models a login without contacting a game server.

| Failure | Transport | System lookup | Both echoes |
| --- | --- | ---: | ---: |
| None | obfs | 0.053 s | 0.233 s |
| Stalled primary DNS | WSS | 1.716 s | 1.728 s |
| Silent ingress, first alternate refused | WSS | 0.056 s | 2.754 s |
| Stalled DNS, silent ingress, first alternate refused | WSS | 4.256 s | 4.267 s |
| Same, first alternate also silent | WSS | 4.780 s | 4.793 s |
| Same, both ingress IPs silent | obfs | 4.772 s | 4.781 s |

Healthy DNS produced no backup calls. A DNS-only outage kept the same
ingress. On the combined failures the first backup DNS request came
from the exit. The next fresh name took 43-47 ms. After two positive
checks the primary served a new name in 5.4-9.9 seconds from restoration.
Existing TCP and UDP sockets exchanged messages throughout, with gaps
under 20 ms between completed pairs including a 15.625 ms sleep.
The physical bypass counters remained zero.

These are individual local samples. With a longer route, additional
unreachable IPs, a stalled TLS handshake or tighter caller deadlines
the first application request can still expire. Site-specific split DNS,
the target router, Windows filtering and a live match remain field checks.

## Earlier low-latency listener

The profile below was removed in favor of [automatic recovery](automatic-recovery-2026-12-21.md).

The initial 750 ms obfs probe limit failed twice on the 240 ms route,
including an isolated run where the server had reached its request
reader. The first 1.5 s WSS probe also expired under concurrent load.
Retaining the 500 ms TCP limit while allowing 1.5 s overall for obfs
and 2 s for WSS let four simultaneous cold starts reach the second
alternate after two silent IPs. With `GAME_PROFILE=low-latency` the
first TCP and UDP echoes took 4.137 and 4.147 seconds on obfs, and
4.895 and 4.862 seconds on WSS. There is little margin on a link this
long, especially with additional jitter or server load.

## A silent WSS spare during ingress failure

The 2026-12-22 follow-up used a member-only WSS client with
`OPTIMISTIC_CONNECT=true`, prewarming, one configured address and two
alternates. An initial TCP and UDP exchange and HTTPS health checks
left a connected spare. In a Linux network namespace two ingress
addresses were then silently dropped. A synthetic application through
Mihomo retried new connections until the TCP and UDP destinations
reported the original host's exit address. No route to the Internet
was present. With stock Mihomo v1.19.35 the third IP answered both
transports after 11.124 s on `83092f5` and 2.764 s with the changes
below. When all three addresses stopped answering, a separate server
in the ten-second fallback group answered after 12.209 s. A stream
on that server continued working through the first server's return.

The prepared socket bypassed the TCP dial timeout. With the previous
implementation, a deterministic test waited the full 15 seconds for
an unanswered greeting. The prepared socket now has the same 1.25 s
limit as a new TCP connection on an ordered path. Shorter limits still
win. A separate test returns the destination's reply 2.5 seconds after
the greeting and confirms that the original deadline applies again.
The first request may already have reached the server. It is not
replayed on another IP.

A second fixture sent two bursts of 16 new SOCKS CONNECT requests to
the local WSS client. The first burst began 1.48 seconds after the
failure, and the next 100 ms after the first completed. An output
filter counted all SYN packets to the WSS port, including retransmits,
probes and spare dials from the failure through the second burst.

| Fault | Independent dials during a check | Shared check | Valid replies in the bursts |
| --- | ---: | ---: | --- |
| First two IPs silent, third available | 73 SYNs | 39 SYNs | 32 echoes in both runs |
| All IPs silent | 74 SYNs | 6 SYNs | 32 failures in both runs |
| Server stopped, immediate refusal | 65 SYNs | 7 SYNs | 32 failures in both runs |

The control already had the shorter spare greeting deadline and
suspended early success during checks. The change here is waiting for
the active check before opening a socket. After a confirmed complete
outage the client shares the negative result for 500 ms. A later
burst within the two-second cooldown can trigger one fresh check of the
selected IP. The cooldown does not grow with the number of callers.
There are no scheduled background dials. After immediate restoration
the first new echo took about 0.41 s in both complete-outage cases,
compared with 0.003 s for silent IPs and 0.107 s for a stopped server
in the control. The application retried every 100 ms at that point.
The count reduction trades a short recovery delay for fewer failed
connection attempts. All timings are individual local observations.
