# Automatic recovery on a shared listener

The candidate removes three experimental controls for game profiles,
segment limits and early egress retries. A native UDP path still requires
permission to use UDP to the selected ingress. Authentication, route
selection, explicit WebSocket jitter and ingress rotation keep their
existing settings.

## Packet delivery

The Linux stand used isolated network namespaces, Go 1.27.5, 5 ms
one-way delay, and fresh SOCKS associations. The comparison build was
`165cba6` with its ordinary listener. Filtered cases suppress the
routers' IPv4 fragmentation-needed and IPv6 packet-too-big messages.

For each of IPv4 and IPv6 at 1500 with feedback and 1400 without it,
plus IPv6 at 1280 without feedback, the application sent 100 messages
of each size 1001, 1300, 1364 and 1400 bytes in each direction. All
2,000 messages in each direction arrived. The five associations
reported no oversized sends on the stream. Each saw one stream reply
during startup. All twelve HTTP/3 phases on the two 1500 paths, IPv4
1400 and IPv6 1280 completed. The IPv6 1280 run used a 1232-byte initial
QUIC packet.

Forwarding every oversized datagram on the stream alone had moved
722 outgoing messages and 2,489 replies to TCP in one earlier IPv4
HTTP/3 run. [Two-packet delivery](../design/capability-negotiation.md#two-packet-native-delivery)
keeps the common sizes on UDP without parsing application traffic.
It costs an extra packet. If either piece is lost the datagram is
lost. Datagrams over the combined limit use the encrypted stream.

Reproduce with the binaries for the version being measured in `bin/`.

```sh
python3 scripts/matrix/mtu_stand.py udp --bin bin --out bench/auto \
  --sizes 1001,1300,1364,1400 --n 100 \
  --cells v4-1400-filter,v6-1400-filter,v6-1280-filter,v4-1500-pass,v6-1500-pass
python3 scripts/matrix/mtu_stand.py quic --bin bin --out bench/auto \
  --down 8388608 --up 4194304 --timeout 9 \
  --cells v4-1500-pass,v6-1500-pass,v4-1400-filter,v6-1280-filter-i1232
```

## TCP and throughput

With TCP MTU probing off at MTU 1400 without feedback, the baseline
failed all four 512 KiB transfers. The automatic segment limit delivered
all four within seven seconds including one download and one upload
per address family. The receiver checked the exact byte count. One
IPv6 download took 2.18 s. This check predates paired UDP delivery.

The first uncapped loopback comparison was noisy. TCP median throughput
in the two builds was 84.19 and 46.74 MB/s across sixteen transfers
each. Direct controls also moved from 76.65 to 55.69 MB/s. These
numbers do not isolate the cost of the new TCP limit.

A second comparison used the final packet path, 15 ms delay each way
and `netem rate 100mbit limit 1024` on both inner router interfaces.
The order was candidate, baseline, baseline, candidate. Values below
are medians in decimal MB/s, pooled across send and receive phases.
Each build used twelve TCP transfers of 8 MiB and six HTTP/3 phases
per family with 4 MiB downloads and 2 MiB uploads.

| Path | Baseline | Candidate | Direct with baseline | Direct with candidate |
| --- | ---: | ---: | ---: | ---: |
| TCP over IPv4 | 9.34 | 9.23 | 9.57 | 9.57 |
| HTTP/3 over IPv4 | 8.29 | 8.26 | 8.52 | 8.51 |
| HTTP/3 over IPv6 | 8.12 | 8.15 | 8.46 | 8.44 |

The segment limit trades packet rate for reliability on paths that
silently discard large packets. The paced run cannot establish a
throughput bound on a faster link or on a CPU-limited router.

## Single-vCPU check

On a live single-vCPU Linux 6.12 host, separate low-priority processes
ran the burst stand on a private loopback network. No production
listeners, routes or sysctls changed. Twelve waves per mode used 450
replies of 928 bytes over 5 ms followed by 450 replies spaced 500 us
apart. The gap was 150 ms. Host load started at 0.07. This run used
the automatic listener before the addition of paired packets.

| Mode | Received | Worst first reply | Kernel buffer drops |
| --- | ---: | ---: | ---: |
| Direct | 10,800 / 10,800 | 0.589 ms | 0 |
| Native UDP | 10,800 / 10,800 | 2.162 ms | 0 |
| Stream | 10,800 / 10,800 | 2.665 ms | 0 |

An independent observation on the deployed version found UDP receive
buffer drops during normal traffic. The namespace counter includes
every UDP socket, including any resolver in that namespace. The burst
stand does not reproduce the observed workload or identify the socket.

## Per-socket pressure

On Linux the native listener (`native_ingress`) and the target reply
socket (`target`) now read `SO_MEMINFO` once per 128 receives and at close.
A warning gives the socket's drop delta, the sampled peak and the old
and new buffer limits in bytes. There are no addresses or flow IDs.
The live warning is limited to one every 30 s per socket, with any
remaining delta at close. Other UDP sockets, including DNS, can still
contribute to namespace counters. An older kernel without this socket
option keeps the original buffers and namespace reporting.

A socket with drops and at least 75% observed fill can grow once from
4 to 8 MiB as reported by Linux. At most two sockets per process can
grow at once and only within the unprivileged system limit. Closing
the socket returns its allowance. There is no system tuning or
additional background reader. A larger queue can add delay under
sustained overload. It cannot restore packets already dropped.

To isolate this case on the same one-vCPU host, a temporary test ran
in a fresh loopback network namespace with three receivers open
together. Each cycle submitted 2,450 datagrams of 1,200 bytes before
draining the socket. Each receiver delivered 1,821 in its first cycle
and counted 629 drops. With two limits raised, both delivered 2,450
in the second cycle. The third stayed at 4 MiB and delivered 1,821
again. All reservations returned on shutdown. The same test on
WSL delivered 1,820 then 2,450, with the control at 1,820 both times.
This demonstrates recovery on a second burst. Attribution of the
historical drops still requires a matching observation in normal use.

## Client and server version combinations

An isolated Linux network ran stock Mihomo v1.19.35, a local S5Core
client, a server and a UDP receiver. The fixture used both WSS and
obfs control streams with native UDP and no route candidates.
On each path it checked a TCP echo before and after each of two UDP
runs. One sent variable-sized payloads and required byte-for-byte
echoes. The other sent 80-byte requests and required replies of the
same variable sizes as the first run. The receiver recorded which
requests arrived. The application checked reply content, source,
sequence numbers and duplicates.

Each run started with 35 small packets. Twelve repetitions of 80, 200,
1,300, 1,364, 1,400, 1,490, 1,500, 120 and 1,600 bytes followed, then
seven more small packets. These are application sizes. The IPv4 SOCKS
header adds ten bytes. On two current peers a 1,490-byte payload fits
the negotiated pair limit and a 1,500-byte payload uses the stream.

| Client | Server | Mixed echoes | Variable replies to small requests |
| --- | --- | ---: | ---: |
| v2.4.0 | v2.4.0 or `83092f5` | 142/150 | 142/150 |
| `b9c2165` | v2.4.0 or `83092f5` | 142/150 | 142/150 |
| `83092f5` | v2.4.0 or `83092f5` | 150/150 | 150/150 |

Every combination in a row gave the same delivery counts separately
on WSS and obfs. The earlier clients dropped the first eight oversized
datagrams. In the first run they were absent at the destination. In the
second run every request arrived and the loss occurred on return. No
delivered data was corrupt or duplicated. Changing just the server left
the previous behavior in place. Updating the client first provides
immediate stream fallback with the old server. Both peers must support
the extension to use two native packets.
