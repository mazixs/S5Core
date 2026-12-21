# DNS failover on an ARM64 router

A physical three-core ARM64 router with Linux 4.9 ran temporary loopback
instances of mosdns v5.3.4 and s5dns. The operating resolver and router
configuration stayed in service. The test primary used a local TLS
fixture trusted only by the test processes. The public fallback was
the actual Quad9 endpoint via an existing S5Core SOCKS connection.
The primary and the SOCKS listener used literal addresses. Both the
obfs and WSS ingress routes selected the physical uplink.

| Check | mosdns | s5dns |
| --- | --- | --- |
| Single label, LAN and an additional private suffix | Refused locally | Refused locally |
| Repeated A over UDP then TCP | One primary lookup | One primary lookup |
| NXDOMAIN, REFUSED and NODATA | Preserved | Preserved |
| 12 simultaneous identical misses returning SERVFAIL | 12 primary calls, 12 public answers | 1 primary call, 12 public answers |
| Silent primary with 1.5 s deadline | Public answer in 1.554 s | Public answer in 1.554 s |
| Primary recovery | Next query | Two consecutive successful probes |

The primary received zero private names. The DoH fixture supplied TTL
120, HTTP Age 40 and max-age 90. Both local replies from s5dns carried
TTL 50. The DoT fixture supplied TTL 120 without HTTP headers. The
s5dns primary probe sequence was success, failure, success, success.
The recovery log followed the fourth probe. A fresh name then returned
the primary answer. Five focused checks also ran directly on the router,
including a failed SOCKS transport and oversized local DNS input.

## Independent route observation

A separate check sent two DoH requests for example.org over each
of the existing obfs and WSS SOCKS listeners on the router. Both
verified the Quad9 certificate and received two valid HTTP/2 DNS
answers. The initial requests took 209 ms and 205 ms respectively.
The second requests after 14 seconds took 49 ms and 51 ms. While
the connections were active the server independently observed the
same source address and ephemeral port that the router showed on its
physical uplink for both transports. This checks the sampled TCP paths
on a router with a public uplink. It does not cover NAT, a Windows TUN
adapter or every destination. No addresses were retained in this report.

This checks the two sidecars, split-zone refusal, actual fallback
connectivity and the route to the VPN. The primary outage and local
zone were synthetic. No production DNS settings changed. This does
not measure a game's login timeout or the effect of replacing an active
resolver during a match.
