# Game traffic with missing path MTU feedback, 2026-12-21

> These profile measurements and commands apply to the historical branch
> through `165cba6`. The current listener selects [automatic recovery](automatic-recovery-2026-12-21.md)
> without a game profile.

On four 1,400-byte paths without Packet Too Big feedback, the two gaming
profiles delivered 700 of 1,600 application datagrams in each direction
before the TCP size limit. With the limit they delivered 1,600 of 1,600.
Small probes could keep working while the TCP fallback stream repeatedly
sent a segment too large for the path.

## Setup

Go 1.27.5 on Linux in four isolated namespaces. The end links had MTU
1500. Two routers added 5 ms each and shared a middle link of the stated
MTU. The filtered cases discarded ICMP fragmentation-needed and ICMPv6
Packet Too Big at the routers. A separate management link carried counters.
Each size had 100 upload datagrams and 100 small requests for a reply
of that size. The origins and the tunnel ran on the same hosts as their
direct controls. Each cell opened a fresh association.

Use a separate output directory per build and profile. The updated
[stand](../../scripts/matrix/mtu_stand.py) checks the selected profile
against the client startup record. The sizes are **UDP application
payloads** of 1,001, 1,300, 1,364 and 1,400 bytes.

```sh
python3 scripts/matrix/mtu_stand.py build --bin bench/mtu/candidate
python3 scripts/matrix/mtu_stand.py udp --bin bench/mtu/candidate \
  --game-profile low-latency --n 100 --sizes 1001,1300,1364,1400 \
  --cells v4-1500-pass,v6-1500-pass,v4-1400-filter,v6-1400-filter,v4-1280-filter,v6-1280-filter \
  --out bench/mtu/low-latency
```

Repeat with `stable-route` and its own output directory. Omitting
`--game-profile` selects the ordinary listener. The warm-up uses a separate
run from native discovery. Before that correction 50 measured requests
could appear to yield 55 responses. Repeated sequence numbers now have
separate counters. All reported tunnel runs had zero duplicate packets
and zero local send errors.

## Results

Numbers in the table are delivered datagrams in each direction. Upload
and reply counts were equal for all these rows. The comparison before
the cap used the integrated client at `cea332b` with the corrected probe.

| Transport and limit | Middle link and feedback | Profiles | Tunnel per direction | Direct UDP per direction |
| --- | --- | --- | ---: | ---: |
| obfs, original | 1400, filtered | low-latency | 400/800 | 500/800 |
| obfs, original | 1400, filtered | stable-route | 300/800 | 500/800 |
| obfs, client limit | 1400, filtered | both | 1,600/1,600 | 1,000/1,600 |
| obfs, client limit | 1280, filtered | both | 1,600/1,600 | 400/1,600 |
| obfs, client limit | 1500, allowed | both | 1,600/1,600 | 1,600/1,600 |
| WSS, client limit | IPv4 1400 and IPv6 1280, filtered | both | 1,600/1,600 | 800/1,600 |
| obfs and WSS, server limit only | IPv4 1400 and IPv6 1280, filtered | low-latency | 1,600/1,600 | 800/1,600 |

For the last two rows the stand also started a WSS listener with a local
test certificate, a trusted CA and a matching TLS name. The last row
used the earlier client with `GAME_TCP_MTU_LIMIT=true` on the server.
There were no changes to host interfaces, routing or system-wide MTU.

With feedback allowed at MTU 1400 and 1500, the original default obfs
listener delivered 1,568/1,600 uploads and 1,600/1,600 replies. The client
reported eight deliberate oversized drops per association. Both gaming
listeners already avoided these drops and delivered all 1,600 uploads
and replies per profile. That policy alone did not repair the filtered
cases.

## TCP transfers and HTTP/3 controls

The same topology also carried one 512 KiB download and one 512 KiB
upload per path using the integrated client at `519ea09`. The time limit
was six seconds per transfer with kernel TCP MTU probing disabled.
The stand now requires an HTTP 200 response and the exact byte count
from the receiver. An incomplete transfer has no reported speed.

| TCP path | MTU 1400 without feedback, IPv4 and IPv6 | MTU 1500 with feedback, IPv4 |
|---|---:|---:|
| Direct, repeated for each profile | 0/12 | 6/6 |
| Default obfs | 0/4 | 2/2 |
| Low latency | 4/4 | 2/2 |
| Stable route | 4/4 | 2/2 |

The incomplete transfers reached the time limit. Separately, both gaming
profiles and their direct controls completed 24/24 HTTP/3 transfers of
128 KiB at MTU 1500 over IPv4 and IPv6. These were two downloads and one
upload per path. This tests QUIC application traffic over UDP.

```sh
python3 scripts/matrix/mtu_stand.py tcp --bin bench/mtu/candidate \
  --game-profile low-latency --small 524288 --large 524288 --timeout 6 --repeats 1 \
  --cells v4-1400-filter-probing0,v6-1400-filter-probing0,v4-1500-pass-probing0 \
  --out bench/mtu/low-latency
python3 scripts/matrix/mtu_stand.py quic --bin bench/mtu/candidate \
  --game-profile low-latency --down 131072 --up 131072 --timeout 5 \
  --cells v4-1500-pass,v6-1500-pass --out bench/mtu/low-latency
```

## Scope and costs

Both game profiles request the limit on the outer TCP socket, including
prewarmed connections. Linux sets [TCP_MAXSEG](https://man7.org/linux/man-pages/man7/tcp.7.html)
to 1,200 before connection establishment. Both ends of a Linux test pair
reported an MSS at or below 1,200. Windows uses
[IP_USER_MTU](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)
or its IPv6 equivalent on the local socket. At an IP MTU of 1,280, Windows
loopback reported local TCP segment sizes of 1,240 and 1,220 bytes. The
peer still reported 1,460 and 1,440. The Windows checks did not include a
physical narrow link.

Smaller segments cost extra headers and packets for bulk transfers. The
server option defaults to off and affects the obfs and WebSocket listeners
of that instance. Plain SOCKS5, the native UDP path, egress sockets and
other services keep their existing settings. If a separate proxy terminates
TLS, the external TCP endpoint is that proxy.

These counts describe delivery within the measurement window. They cannot
establish game tick latency or diagnose any particular WAN session. Repeat
on the target fixed and mobile paths before treating the field issue as
resolved.
