# Connection setup and unused WSS transports

Measurements on Linux 6.18 under WSL2, Go 1.27.5, 2026-12-21. Two
separate network namespaces used a 20 ms delay per direction. A third
served a TCP echo. The application timed a fresh local SOCKS connection
through the first echoed 100 bytes. Both peers used synthetic credentials.
Optimistic CONNECT was on. All trials started with a fresh process pair.
The first request includes startup and authentication work. Several
trials ran concurrently, so CPU and cold-start timing are indicative.

## WSS prewarming

The previous policy opened a spare when the last connection was less
than 30 seconds ago. Every spare expires within ten seconds. A periodic
check just outside this lifetime therefore paid for an extra TCP, TLS
and WSS setup on every poll after the first.

The candidate uses ten seconds for WSS and keeps 30 seconds for obfs.
After a gap of 10 to 30 seconds, the first new WSS connection no longer
orders a spare. If a burst follows, the second connection may now pay
the full setup time. A subsequent one can still take a ready spare.

| Workload | Policy | p50 / p90 ms | Used / expired or discarded | TCP opens | Link bytes | Client CPU s |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Five polls, 10.3 s apart | Off | 204 / 616 | 0 / 0 | 5 | 44,436 | 0.02 |
| | Previous | 205 / 618 | 0 / 4 | 9 | 65,298 | 0.02 |
| | Candidate | 205 / 516 | 0 / 0 | 5 | 48,052 | 0.01 |
| 16 requests with varied gaps | Off | 204 / 206 | 0 / 0 | 16 | 145,254 | 0.05 |
| | Previous | 123 / 205 | 14 / 1 | 17 | 150,716 | 0.05 |
| | Candidate | 123 / 205 | 14 / 1 | 17 | 152,212 | 0.06 |
| Six bursts of five concurrent requests | Off | 205 / 624 | 0 / 0 | 30 | 270,302 | 0.08 |
| | Previous | 205 / 615 | 5 / 1 | 31 | 277,316 | 0.09 |
| | Candidate | 206 / 516 | 5 / 1 | 31 | 283,024 | 0.09 |

The varied waits were 100, 400, 500, 750, 1,100, 50, 1,600 and 250 ms,
repeated twice. Bursts were 650 ms apart after completion. The test
waited over ten seconds after activity for expiry. Counts come from
the client minute log and initial SYNs. Link bytes include both
directions of the client's physical interface and vary with padding.
With five polls the p90 is the cold observation. The repeatable effect
in this fixture is removal of the four unused connections.

## TCP Fast Open

A separate obfs run used 22 connections 120 ms apart with prewarming
off. Both sides enabled or disabled TFO together. The server network
namespace enabled kernel support for this test only. The client counted
SYNs carrying data on the test interface without retaining payloads.

| Mode | First response ms | Warm p50 / p90 ms | SYNs with data |
| --- | ---: | ---: | ---: |
| Off | 455 | 163 / 163 | 0 of 22 |
| On | 464 | 123 / 123 | 21 of 22 |

The first SYN carried no data. Another enabled run also measured 21
data-bearing SYNs and a warm median of 123 ms. With prewarming enabled,
14 of 16 varied requests used spares in both modes. Only one SYN carried
data with TFO on. Medians were 122 ms in both modes.

Keep TFO opt-in. The benefit depended on a warm route, kernel support
and the absence of an already open socket. The test covered no real
middleboxes or WAN loss.
