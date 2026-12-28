# UDP socket replacement during continuous traffic

The matrix case `game/voice-50hz-120b` sends a numbered 120-byte
datagram every 20 ms. Once a minute it opens a new association and
keeps reading the old one for two seconds. A planned switch does not
count as an outage. A closed control connection or stalled stream at
a switch still counts. The echo check uses the origin address, sequence
number and timestamp.

Run this example from `scripts/matrix` on an isolated test network with
a permitted echo origin. It covers four replacements. Omit `-socks`
for a direct-only run. Set `-control=false` to disable the simultaneous
direct control when a direct route is inappropriate.

```sh
go run . -origin origin.json -socks 127.0.0.1:1080 \
  -only =game/voice-50hz-120b -scale 0.069 \
  -scenario-timeout 295s -out voice.json
```

- `voice_switch_*` covers the first five seconds of each scheduled
  replacement. `voice_steady_*` covers the rest, excluding the first five
  seconds of initial startup. Overall loss and latency include startup.
- These windows use the time from the scheduled tick to its echo,
  including local scheduling and socket setup. `miss100_pct` includes
  missing ticks and echoes later than 100 ms. `lost` and `reordered`
  are counts. Check `ticks` before comparing short runs.
- The per-switch lists `voice_first_echo_ms` and `voice_missed_ticks`
  show the first reply to any tick in the window and total missed
  deadlines. A missing reply for the whole window gives -1. The
  `ctl_` prefix marks a simultaneous direct control.
- There is no audio, codec, jitter buffer or retransmission feedback.
  These numbers describe transport delay. They cannot establish
  speech quality or an application's NACK rate.

## Isolated comparison

Four Linux network namespaces held the application, a router, the
S5Core peer and an echo origin. Mihomo v1.19.35 forwarded the application
socket to a local SOCKS5 client. Both directions had 36 ms of added
delay. There was no route to the Internet. S5Core used member
authentication, native UDP and prewarming with normal SOCKS replies.
The baseline used the client from `ab85f1f`. The candidate added the
scheduled spare. Both used the same server.

Start the exchanges only after a successful TCP echo through the proxy.
A preliminary obfs run starting half a second after launching Mihomo
had an idle TCP EOF and six missing startup packets. The client saw its
first UDP association about 120 ms after the schedule started. There is
no attribution of those six packets to the tunnel. All four runs below
used the readiness check and a 12-second wait after it.

Each row covers 12,420 echoes on the proxy and 12,420 on an independent
direct socket. Every scheduled echo came back. The receiver observed
five distinct proxy source ports, no duplicates and no sequence
inversions. The direct streams had zero missed deadlines after startup.
The table reports time to the first echo in each switch in milliseconds.
The final column counts late or missing ticks in the last two switch
windows out of 500 scheduled.

| Transport | 60 s | 120 s | 180 s | 240 s | Missed 100 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| WSS baseline | 297.1 | 296.3 | 296.6 | 296.2 | 31 |
| WSS candidate | 295.9 | 296.5 | 150.3 | 152.3 | 10 |
| obfs baseline | 222.7 | 222.3 | 222.5 | 222.9 | 14 |
| obfs candidate | 223.6 | 223.3 | 151.1 | 151.2 | 6 |

The direct first echoes were 73-74 ms. Steady traffic missed no
deadlines on any of the four paths. At the origin, the first packet of
each of the two predicted switches arrived after 112-114 ms, down from
258-259 ms on WSS and 184-185 ms on obfs. The association counters
recorded 12 datagrams over the stream before native traffic, down from
19 on WSS and 15 on obfs. The old socket still carried replies during
the overlap. A transport change does not guarantee delivery order on
a variable-delay link. In a separate password-authenticated WSS run
seven replies arrived after a newer tick, even though all arrived.

## Transport preparation in the original benchmark

The existing `PREWARM` pool retains one recent UDP interval per client.
Three successful opens on the same transport, address and WebSocket
frame settings must give consecutive intervals of 30-120 seconds
that differ by at most one second. Four seconds before the next
expected opening the client samples existing counters. Two seconds
later there must be at least 20 additional datagrams in each direction
on that association. A route change, a closed session or an existing
spare prevents another dial. The policy skips chains and ingress
rotation. It stores no game identifier or destination. The ordinary
server handshake and authorization checks still apply.

Each candidate used two spares. Each run, including each baseline,
discarded one spare from the initial burst. An unused predicted spare
expires like an ordinary one. Nothing schedules a repeat until a new
association opens. The [clock-controlled regression](../../internal/s5client/prewarm_synctest_test.go)
checks silence, irregular timing, a new node, cancellation, disabled
prewarming and a missed prediction. A user who ends activity just after
a prediction can still pay for one unused dial.

## Follow-up with concurrent TCP traffic

The original spare saved the transport handshake, but a concurrent TCP
request could take it before the predicted change. Short UDP lookups
also disrupted the timing history. With `PREWARM` enabled, a client can
now reserve one separate native UDP association. The server must accept
the exact `0x84` request for `0.0.0.0:0`. The client sends no application
data or native probes on that association until a local request claims it.

In this comparison three active opens had to show two matching intervals.
Each had to carry at least 20 datagrams in each direction during its first
two seconds. The last association also had to pass that check from four to
two seconds before the expected switch. The reservation lasts at most
three seconds including setup. A matching request can claim it from
one second before the prediction until one second after it. Another
application with the same request in that window can take the reservation.
Each request still has its own local socket, authentication and port checks.

Chains, ingress rotation and optimistic replies skip this reservation.
If the server refuses, the route changes or the reply is still pending,
the request follows the normal setup path without waiting for the prediction.
The client logs `setup_ms`, `transport_spare` and `udp_handoff` at open and
close. Minute counters include used and discarded reservations.

In an isolated 50 Hz replay with a 48 ms proxy RTT, another 10 ms to the
echo service, 30 TCP requests and two short UDP exchanges per minute, the
last two first echoes fell from 132 and 113 ms to 79 and 64 ms. Misses of
the 100 ms deadline in those two windows fell from 7 to 1 out of 500 ticks.
The first two changes still took about 113 ms. TCP setup p95 was 49 ms in
both runs. These are synthetic results for regular, overlapping sockets.
See the [mixed-traffic and authentication tests](../../internal/s5client/udp_handoff_test.go)
and the [expired reservation test](../../internal/s5client/udp_handoff_expiry_test.go).

## First minute of a native stream

The [field observation](../plan/draft.md#ч-39-голосовой-клиент-меняет-udp-сокет-раз-в-минуту-07102026)
showed a new voice socket every minute. Waiting for two measured intervals
left the first two changes exposed to setup latency. With `PREWARM`, the
client now tries one prediction at 60 seconds on a fresh native route or
after more than two minutes between active opens. If the first measured
interval is within one second of that estimate, the client can also
prepare for the second change. From then on the ordinary rule of two
matching measured intervals applies, including intervals other than a minute.

Early predictions check the first two seconds, the two seconds ending
two seconds before the predicted change, and the average from opening
through that second sample. The busier direction must average 10–100
datagrams per second, the quieter at least one per second. Both must
average at most 512 bytes per datagram including the SOCKS header.
Sparse traffic from a listener also qualifies during later native handoffs.
Once a series starts, a sparse exchange outside the expected window
cannot displace it. The existing two-way threshold of 20 datagrams per sample
still qualifies streams with a measured cadence regardless of size.

The predictor uses counters only. A game with similar rates may also trigger
one unused reservation. No further reservation is scheduled until another
active open. A silent direction, a crowded route with unrelated active UDP
opens, or a gap outside the prediction window can leave a switch on the
normal setup path. The limit of one reservation for up to three seconds
including setup and the local authentication rules above still apply.

The [clock-controlled tests](../../internal/s5client/udp_handoff_test.go)
exercise four socket changes from a fresh start and the expiration of
an unused reservation. They measure setup in a simulated transport.
The benchmark tables above predate this change.
