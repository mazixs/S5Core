# Session workload checks, 2026-12-21

## Scope

Compared stock v2.4.0 with the combined development build in a controlled
Linux amd64 network under WSL. Both builds used Go 1.27.5. The same
client, router, server and origin topology gave a 40 ms base round trip.
Direct and kernel WireGuard runs provided application controls. All
endpoints were synthetic. No external domains, production accounts or
live traffic were involved.

Each row represents one complete sequence. Require exact body contents
and lengths, a reply to every clean-link tick, working connections after
idle and successful reconnects. Compare timing and resource consumption
descriptively. A single run cannot establish a latency improvement.

- Open twelve separate HTTPS connections and check 64 KiB on each.
- Upload and download 8 MiB each three times, checking the byte count at
  the receiver and the full download at the client.
- Echo 1,024 UDP updates of 200 bytes at 64 Hz with an idle TCP control.
- Hold another TCP connection for 42 seconds and check a new echo.
- Open, echo and close five more connections with 180 ms between them.

S5Core had prewarming enabled, native UDP on and route candidates off.
The WSS server used automatic early data except in the final row. The
test of that switch covers application behavior across the two settings.
It does not count how many individual upgrades carried early bytes.

## Results

All body checks and all 7,168 game updates succeeded. The five S5Core
runs each logged 25 TCP closes, one UDP close and zero setup failures.
The idle connection worked after 42 seconds in every run.

| Path | First HTTPS, ms | Next 11 median, ms | Game p99, ms | Longest tick gap, ms | Resume, ms | Reconnect median, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 245 | 203 | 40.59 | 16.70 | 40.49 | 80.83 |
| WireGuard | 288 | 205 | 41.19 | 16.96 | 40.88 | 81.57 |
| v2.4.0 obfs | 499 | 245 | 41.16 | 16.80 | 40.75 | 122.85 |
| Candidate obfs | 509 | 245 | 41.33 | 18.70 | 40.80 | 122.99 |
| v2.4.0 WSS | 990 | 246 | 41.21 | 16.85 | 40.97 | 123.11 |
| Candidate WSS | 592 | 245 | 41.18 | 16.80 | 40.93 | 123.28 |
| Candidate WSS, early data off | 593 | 246 | 41.22 | 16.95 | 40.83 | 123.37 |

Wire bytes include both directions on the client uplink, control packets
and retransmissions. Idle bytes include closing spares. TCP starts count
outgoing SYNs on that link. A prewarmed socket can still be open when
the client shuts down, so starts and completed spare counters need not
balance. CPU seconds are sampled deltas during the workloads. RSS is
the process high-water mark including startup. The kernel VPN and direct
runs have no comparable S5Core process.

| Path | Uplink MiB | Idle bytes | TCP starts | Spares used / wasted | Client / server CPU s | Client / server RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 57.28 | 628 | 25 | - | - | - |
| WireGuard | 61.74 | 1,152 | 0 | - | - | - |
| v2.4.0 obfs | 55.40 | 1,164 | 29 | 20 / 2 | 0.43 / 0.69 | 12.7 / 149.0 |
| Candidate obfs | 57.08 | 1,436 | 29 | 20 / 3 | 0.44 / 0.68 | 13.2 / 148.6 |
| v2.4.0 WSS | 56.99 | 2,265 | 29 | 20 / 2 | 0.67 / 1.34 | 16.5 / 149.4 |
| Candidate WSS | 54.45 | 1,364 | 28 | 20 / 1 | 0.55 / 0.86 | 16.6 / 149.7 |
| Candidate WSS, early data off | 57.86 | 1,452 | 28 | 20 / 1 | 0.62 / 0.91 | 16.7 / 149.8 |

A header-only count of the first outgoing TCP packet with payload gave
a median IP length of 1,500 bytes for the direct run and both WSS builds.
It was 479 and 455 bytes rounded for the two obfs samples. Some spares
never sent application data. The WireGuard control uses UDP. Do not
compare its handshake to a first TCP payload.

The WSS uploads varied from under a second to over seven seconds
across the runs. Investigate the sender's TCP window and the lab link
before using these totals to compare transfer speeds. There was no
repeatable failure of the first request, game, idle or reconnect checks.
No detector, website challenge, exit reputation, mobile radio, physical
MIPS or ARM behavior was measured. These data describe local performance
and connection lifecycle only.

## Per-connection early frame counts

The follow-up at `ab85f1f` repeated the WSS sequence on the same isolated
40 ms topology with [early frame diagnostics](../guides/operations.md#early-websocket-writes).
Every run closed 25 TCP and one UDP tunnel, verified the transfers,
received 1,024/1,024 game replies, resumed after 42 seconds and finished
five reconnects. No setup failure was recorded.

| Server | Prewarm | Spares used | Early connections | Frames | Payload bytes | WS bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Auto | On | 20 | 5 | 10 | 1873 | 1953 |
| Auto | Off | 0 | 25 | 50 | 9266 | 9648 |
| Off | Off | 0 | 0 | 0 | 0 | 0 |

All 30 early connections completed the upgrade and read peer data. Each
sent two complete frames before observing the upgrade result. The first
connection must learn the server capability. Spares finish the upgrade
before use. The count excludes TLS and TCP headers. A regression test
also forces an incomplete write and checks that it cannot advance the
upgrade or add to the frame totals.

These are aggregates for three synthetic sequences. Background build
load was uncontrolled. The comparison measures frame accounting and
correct delivery. It supplies no basis for a site-specific service
profile or for predicting performance on a physical path.
