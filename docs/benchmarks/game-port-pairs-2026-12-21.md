# Paired game ticks on fresh UDP ports

## Scope

The earlier client ran `GAME_PROFILE=low-latency` with prewarming off.
The [current listener](automatic-recovery-2026-12-21.md) applies recovery
automatically. The profile option has been removed.

Each measurement sent 200-byte ticks at 64 Hz for 20 s through S5Core and a
second stream directly to the same echo service. Two isolated Linux network
namespaces shared a virtual link with 25 ms delay each way, MTU 1500 and no
configured loss, jitter or background load. The echo service ran on the
server host. Both transports used native UDP after setup.

There were nine rounds, alternating which transport went first. Each run
opened new sockets. Socket snapshots confirmed 18 distinct pairs of direct
and tunnel source ports. There was one route and no ECMP. The measurement tool at
`4cd11ad` checked the source, tick number and echoed timestamp. Client
and server binaries came from `ba2bfc1`, before the correction below.

## Results

All 23,040 proxied ticks and 23,040 direct ticks returned. The client
reported 1,273 native and seven TCP-carried packets in each direction per
run. No route changed, neither link queue dropped packets, and neither
stream saw reordering, a break or a reply gap over 100 ms. Two replies
in a direct control were more than one tick slower than its median.
The proxied streams saw none.

| Metric, ms | obfs | Direct beside obfs | WSS | Direct beside WSS |
| --- | ---: | ---: | ---: | ---: |
| Median run p99 | 51.015 | 50.586 | 50.983 | 50.609 |
| Median run mean absolute RTT change | 0.097 | 0.069 | 0.112 | 0.076 |
| Longest reply gap in all runs | 18.223 | 17.303 | 17.098 | 17.044 |

Subtract the simultaneous direct p99 within each run before taking a
median. The following differences are in run order.

| Transport | Nine differences, ms | Median, ms | Ranks 2 to 8, ms |
| --- | --- | ---: | ---: |
| obfs | 0.376, 0.313, 0.346, 0.460, 0.406, 0.568, 0.593, 0.506, 0.542 | 0.460 | 0.346 to 0.568 |
| WSS | 0.383, 0.323, 0.332, 0.364, 0.364, 0.450, 0.433, 0.554, 0.410 | 0.383 | 0.332 to 0.450 |

With independent runs from a common continuous distribution, the interval
from the second to eighth sorted difference covers its population median
with probability `1 - 2 * (1 + 9) / 2^9 = 96.09%`. The two intervals are
individual estimates. Repeated runs on one host may share scheduling noise.
Individual ticks within a run do not constitute independent runs.

Every local difference was below the 1 ms target. The
[historical WAN hour](nativeudp-game-loss-2026-09-25.md) exceeded it by
0.085 ms. That result stands. A repeat on physical routes needs fresh port
pairs on the same build and concurrent direct controls. These UDP figures
do not establish latency in a game carried over TCP.

## Accounting for route replies

The original client logged three missing native packets per run even though
all application ticks arrived. It retired each candidate socket as soon as
the candidate could no longer win. On a 50 ms link a route had to respond
in about 40 ms to win. A normal reply then reached a closed socket and
left a gap in the receive counters. All 18 runs showed this pattern.

The client still applies the original RTT threshold. It keeps reading
the candidate for a bounded time to account for the response. A slow
candidate cannot move the application. No extra probes are sent.

Two more 20 s runs after the correction returned 1,280/1,280 ticks each
with three candidates, no route changes and `native_lost=0` for both
obfs and WSS. Paired p99 differences were 0.601 ms and 0.504 ms respectively.

Two 10 s obfs checks then dropped one native reply each on the isolated
link. The packet filter counted exactly one packet per check. Both
direct controls and separate WSS controls received 640/640. Here the
application result depends on where the drop occurred.

| Drop location | Native replies | TCP replies | Application replies | Client `native_lost` |
| --- | ---: | ---: | ---: | ---: |
| Server output, local send failed | 632 | 8 | 640/640 | 1 |
| Client input, send had succeeded | 632 | 7 | 639/640 | 1 |

A local send failure permits a TCP fallback. A datagram lost after a
successful send has no such indication. Neither count on its own describes
the application's delivery or the spacing of its updates.

## Repeating the measurement

Start the matrix origin with `-serve` and restrict `-allow` to the controlled
client and exit addresses. Use a fresh result file on every run. Example
with the local proxy listening on port 1080 and a separate origin file.

```sh
matrix -origin origin.json -socks 127.0.0.1:1080 -control=true \
  -only =game/64hz-200b -scale 0.005555555555555556 \
  -scenario-timeout 30s -out run-01.json
```

Check `complete`, `n`, `errors`, `extra.ctl_received_ticks`,
`extra.ctl_errors` and both loss percentages before comparing `p99_ms` with
`extra.ctl_p99_ms`. Include interrupted or unsuccessful runs in the report.
The tool omits direct latency estimates when no control reply arrived.
Keep raw origins, addresses, result files and logs private.
