# Game ticks during a saturated upload

Every TCP run returned 2,304 of 2,304 echoes. At a 3 Mbit/s FIFO
bottleneck the longest pause through the low-latency client reached
774 ms. A flow-aware queue on the same router brought it down to 22 ms.
No profile can drain packets that have already accumulated upstream.

## Reproduce the comparison

Use the matrix origin on a controlled host with its source allowlist.
From `scripts/matrix`, run the following separately on a direct route and
on each local SOCKS5 listener. Omit `-socks` for direct. Use separate
output filenames and start a fresh upload each time.

```sh
go run . -origin origin.json -socks 127.0.0.1:1080 -control=false \
  -only =game/tcp-64hz-200b-upload -scale 0.01 \
  -scenario-timeout 60s -out tcp-game.json
```

`game/tcp-64hz-200b` omits the upload. Fixed-size reads separate ticks
on a single TCP connection even when writes split or coalesce.
`loss_pct` counts scheduled ticks with no echo. Check `skipped_ticks`
for deadlines missed by the sender. `over_100ms_pct` uses an absolute
RTT threshold for received ticks. `late_tick_pct` compares with the
median plus one tick. A long pause and steadily elevated RTT are
different symptoms. `bulk_MBps` counts writes accepted by the sender,
including buffered bytes. Measure throughput at the receiver separately.

## Test topology

Four isolated Linux networks hosted the application, router, S5Core
server and origin. Both paths crossed the same virtual router. Direct
traffic traversed the server as an IP router. The proxy used authenticated
obfs. Prewarming was off. The test added 50 ms on the return link.
The router shaped the outbound link with HTB at 3 Mbit/s with a 6 KiB
burst. The two child queues were a 270,000-byte FIFO and FQ-CoDel with
a 270,000-byte memory cap, 184 packet limit, 5 ms target and 100 ms
interval. Offloads were disabled on the shaped path.

The 36-second test sent 200 bytes at 64 Hz on a dedicated TCP stream.
Another TCP connection uploaded from second 20 to 36. Each row is
one cold run. RTT is in milliseconds.

| Queue and client | Idle p99 | Loaded p99 | Longest tick gap | RTT over 100 ms |
| --- | ---: | ---: | ---: | ---: |
| FIFO, direct | 50.71 | 768.14 | 54.76 | 44.01% |
| FIFO, normal | 52.77 | 1409.80 | 718.40 | 43.71% |
| FIFO, low latency | 53.45 | 1402.11 | 774.30 | 43.71% |
| FQ-CoDel, direct | 51.24 | 54.25 | 22.79 | 0% |
| FQ-CoDel, normal | 52.28 | 54.57 | 23.44 | 0% |
| FQ-CoDel, low latency | 51.96 | 54.56 | 22.20 | 0% |

A separate fixture ran simultaneous game TCP and native UDP alongside
an 11-second TCP upload. The receiver counted bytes during seconds 1-10
and acknowledged the final byte count after half-close. Using default
socket buffers, low-latency obfs delivered 2.481 Mbit/s on FIFO and
2.442 Mbit/s with FQ-CoDel. UDP p99 fell from 769.15 to 56.03 ms and
received ticks rose from 637 to 640 out of 640 in the loaded window.
The direct control also saw 769.24 ms on FIFO. On WSS with native UDP
the corresponding values were 768.33 and 56.35 ms.

These observations support checking queue management on the congested
uplink before tuning a game profile. Packet drops at a router and
missing application messages are different counters. These short runs
do not establish the cause of lag on any particular home network.
Repeat with the actual uplink, application and traffic mix before
changing router settings.

## Does marking UDP help TCP game updates?

The automatic client at `ab85f1f` sent simultaneous 200-byte TCP and UDP
ticks at 64 Hz through obfs in the same four isolated networks. Its SDK
`TunnelControl` hook set IPv4 DSCP CS4 only on upstream UDP sockets in the
two marked runs. No router or production default changed. A receiver on
the ingress counted the DSCP bits before decapsulation. The priority
queue put marked UDP into a 12,000-byte FIFO ahead of an ordinary
258,000-byte FIFO. The other two queues used the limits above.

The upload ran from second 4 to 15. The table covers ticks scheduled
from second 5 up to second 15. Each row represents one run. The origin
measured upload throughput over the middle nine seconds and confirmed
the final byte count. Both tick streams had idle p99 below 52 ms.

| Queue | Marked UDP at ingress | TCP p99 | UDP p99 | TCP / UDP received of 640 | Upload, Mbit/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| FIFO | 0/1,275 | 1,425.35 ms | 769.64 ms | 640 / 638 | 2.452 |
| FIFO with CS4 | 1,276/1,276 | 1,429.76 ms | 769.85 ms | 640 / 639 | 2.455 |
| Priority for CS4 | 1,276/1,276 | 1,471.85 ms | 54.46 ms | 640 / 640 | 2.317 |
| FQ-CoDel | 0/1,275 | 54.62 ms | 55.30 ms | 640 / 640 | 2.450 |

The DSCP count covers all received outer UDP packets, including probes,
for the whole session. No TCP packet carried CS4. With priority for CS4,
every loaded TCP tick exceeded 100 ms. With FQ-CoDel, neither stream
had a loaded tick over 100 ms. A marked packet still waited in line
when the bottleneck ignored the mark.

These results favor per-flow queue management at the bottleneck. They
give no reason to mark every UDP flow globally. A physical Wi-Fi test
still needs to check WMM mapping, contention and the effect on other
traffic. The virtual link has no radio or access point.
