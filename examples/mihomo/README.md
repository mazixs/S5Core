# A second S5Core host for new connections

Use [host-fallback.yaml](host-fallback.yaml) on a machine that runs two
s5client processes. It exposes a separate local SOCKS5 entry at
`127.0.0.1:1090`. Keep your existing router rules. When integrating this
into an existing Mihomo configuration, copy the proxies and group only,
then point the chosen rules at `s5-available`. The sample's MATCH rule
applies to **all** traffic sent to its dedicated entry.

## Separate the two identities

Run each client with its own server's credentials, node ID and PSK.
Keep these values outside Mihomo. Only addresses belonging to the same
server identity go into that client's `INGRESS_FALLBACKS`. For example,
use these client overrides with separate, private environments.

| Client setting | Primary | Secondary |
| --- | --- | --- |
| `CLIENT_LISTEN_ADDR` | `127.0.0.1:1081` | `127.0.0.1:1082` |
| `SERVER_ADDR` | `192.0.2.11:41443` | `192.0.2.12:41443` |
| `INGRESS_FALLBACKS` | `192.0.2.21` | `192.0.2.22` |
| `DIAL_TIMEOUT` | `1s` | `1s` |
| `UDP_NATIVE` | `true` | `true` |

Replace all documentation addresses. Use routes outside the tunnel for
**every ingress IP** including backups. Keep both local SOCKS ports on
loopback and restrict access to trusted local processes. The table assumes
obfs and one alternate per host. For WSS retain each host's own TLS name,
CA and pins. Allow time for TLS, upgrades and any same-host retries.

## Check the whole path

Replace the URL with a dedicated endpoint you operate, independent of both
hosts. It must accept HEAD at a literal IP and return 204. Check both exit
policies permit that destination. A plain HTTP probe carries no secrets
but a forged response can give the wrong health result. Prefer HTTPS with
a valid IP certificate on untrusted paths. Never disable verification.
The check exercises TCP and server authentication. Test UDP separately.

Mihomo's [fallback group](https://wiki.metacubex.one/en/config/proxy-groups/fallback/)
tries the first healthy member in order. With the example's active checks,
both clients generate traffic even when idle. Allow for the 10 s polling
interval, 5 s probe timeout and application reconnects. A request during
the detection window can still fail. Size the timeout above a measured
healthy cold connection including same-host retries. If both probes fail,
the group can still try a configured proxy. There is no DIRECT member.
A failed probe endpoint can make both servers look unhealthy.

A switch can change the public source address. Existing TCP connections
stay on their chosen exit while it is available. If it disappears, the
application must reconnect. A game may need a new UDP association or login.
Do not use automatic return for services that require a fixed exit IP.

## Isolated verification

With Mihomo v1.19.35, two authenticated loopback clients, two separate
server processes and distinct exit addresses, a killed primary moved
new TCP and UDP echoes to the secondary in about 9 seconds. A primary
with the wrong password stayed out of use. Correct credentials restored
new connections in about 10 seconds while a held TCP echo stayed on the
secondary. With both IPs on the primary silently dropping traffic, new
TCP and UDP echoes reached the secondary in 12.9 seconds. Stopping both
servers prevented delivery over either protocol.
The local DNS sink saw zero queries. These are single Linux test runs.
Before enabling the group, check both exits independently and repeat the
outage test with your actual routes and deadlines.

If applications use Linux TUN, also test what happens when the device
disappears. The [isolated output filter example](locked-client.md)
shows both physical routes and a check for direct packets during restart.

## Two transports on the first host

For a host offering WSS and obfs, order the group as primary WSS,
primary obfs, secondary obfs. Use separate loopback ports and keep
both primary clients' IP lists limited to the primary identity. The
secondary client has its own credentials. Exclude `DIRECT` from
this group. An outer selector can refer to the group by name.

In an isolated [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35)
test with S5Core at `ab85f1f`, the group used a local HTTPS 204 target,
a 6 s timeout, lazy checks and two failed attempts. The origin reported
a distinct source IP for each server. Both TCP and UDP were verified.
The figures include time until the next test request. They describe
individual observations.

| Event | 30 s interval | 10 s interval |
| --- | ---: | ---: |
| First local WSS client stopped, primary obfs available | 0.39 s | 0.42 s |
| Primary host stopped, its local obfs client still running | 28.90 s | 9.04 s |
| Primary restored, new connections back on WSS | 28.40 s | 7.86 s |

A local SOCKS endpoint can still accept TCP after its server goes away.
In this version the [SOCKS client](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/transport/socks5/socks5.go#L264-L275)
reads the CONNECT response header without checking its status before
reading the address. Repeated application failures did not always cause
immediate failover. A periodic end-to-end check remains important.
Shortening the interval from 30 s to 10 s triples the scheduled check
rate while the group is in use.

In another case, two silent ingress addresses left WSS on the same
host via a third IP after 2.77 s. With all three silent, new TCP and
UDP requests reached the secondary in 12.63 s. A held TCP connection
there survived primary recovery. With neither exit running, neither
TCP nor UDP reached the destination.

The optional local DNS forwarder reached an isolated Quad9 fixture
through the secondary when both the primary DNS endpoint and all
primary ingress IPs stopped answering. The first fresh name took
4.05 s. A different name took 2 ms. With working primary DNS, no
backup query was observed. NXDOMAIN and REFUSED stayed local to the
chosen resolver, and a private suffix never left the forwarder.
No system resolver requests were observed. This used synthetic addresses
and a private test CA, with no route to the public Internet.
