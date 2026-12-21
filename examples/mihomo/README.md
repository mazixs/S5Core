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
