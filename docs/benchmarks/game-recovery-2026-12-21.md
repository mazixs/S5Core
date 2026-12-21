# UDP fallback, burst loss and packet sizes

> These profile measurements and commands apply to the historical branch
> through `165cba6`. The current listener selects [automatic recovery](automatic-recovery-2026-12-21.md)
> without a game profile.

These are local measurements on 2026-12-21. The initial peers were built with Go 1.27.5
from the local integration of PRs #77 through #85, including the game
profiles in #81 at `9151844`. The legacy server was built from v2.2.0.
All tests used disposable Linux network namespaces with loopback only
on WSL2. No live game, physical uplink or router was involved.

## Bursts

Build `cmd/udpprobe`, `cmd/s5core` and `cmd/s5client` into `bin/`.
Use a client supporting the selected profile, an available CPU number
and a host with user namespaces and nftables. For example, run

```sh
python3 scripts/udp_burst_stand.py --probe bin/udpprobe \
  --server bin/s5core --client bin/s5client --path native --pin 3 \
  --label low-down --game-profile low-latency --bursts 5 --gap 800ms \
  --cut-native 1.5 --cut-direction down
```

The stand requests a wave of 450 replies in 5 ms followed by 450 replies
500 us apart. Each reply carries 928 bytes. The cut blocks one direction
of the native path until the end of the run. The report includes the
number intercepted by nftables, the first reply time for each burst
(null for no reply or an older probe), kernel drops and server counters.
An outage run with zero intercepted packets fails.

| Mode | Lost out of 4,500 with replies blocked | Lost with requests blocked |
| --- | ---: | ---: |
| Ordinary native | 900 | 900 |
| low-latency | 0 | 0 |
| stable-route | 900 | 900 |

The cut happened between bursts two and three. The faster profile
switched in the interval. Losing a single upstream request can remove
an entire reply burst. The downstream counter includes probes too.
All six cases had zero socket and backlog drops.

With `--optimistic` and no cut the low-latency listener delivered 4,500
replies on each of the current server and v2.2.0. The first reply took
2.42 and 2.21 ms respectively, measured from the first burst request.
The older peer refused command 0x84. Retrying 0x83 also worked when
the current server accepted 0x84 without offering a native port
(`--no-native-port`). With two bursts 2.4 s apart, the old server lost
17 replies from the first wave. Its own socket drop count and the
namespace receive buffer error counter both increased by 17. The second
wave was intact. The direct, current TCP and stable-route controls
delivered all 1,800 replies in that run.

## Continuous traffic

A numbered 1,200-byte echo every 4 ms carried 2.4 Mbit/s of application
data each way for 26 seconds. Both Go processes shared one CPU, each with
`GOMAXPROCS=1`. The application and echo endpoint were separate. An input
filter blocked packets from the native server port during seconds 3 to 7,
then packets to it during seconds 14 to 18. The control stream stayed up.

| Mode | Lost of 6,500 | First interruption | Second interruption | p99 RTT of received replies |
| --- | ---: | ---: | ---: | ---: |
| Ordinary native | 500 | 1,004 ms | 1,004 ms | 1.00 ms |
| low-latency | 337 | 707 ms | 648 ms | 0.89 ms |
| stable-route | 505 | 1,004 ms | 1,024 ms | 0.77 ms |

Each mode used one exit port, switched to TCP twice and returned to
native twice. There was no reordering, duplication, stream queue expiry,
queue overflow, socket buffer error or host backlog drop. A low RTT
among successful replies can coexist with a long interruption.

A second series recreated the association at 5, 10, 15 and 20 seconds
with no packet filter. All 6,500 echoes arrived in each run, each using
five exit ports. CPU figures are process CPU seconds divided by elapsed
seconds, as a percentage of one core.

| Mode | Largest gap | Server CPU | Client CPU |
| --- | ---: | ---: | ---: |
| 0x83 | 8.00 ms | 4.15% | 3.69% |
| 0x83, optimistic | 11.32 ms | 4.12% | 3.62% |
| v2.2.0, optimistic retry | 9.04 ms | 4.38% | 4.00% |
| stable-route, optimistic | 8.43 ms | 3.73% | 3.54% |

The receive buffer ceiling was 4 MiB. This measures whole processes,
not the reader alone. The fixture did not change the public exit IP
or include an application login.

## Packet size

After 100 small warm-up echoes, vary the application payload from 1,001
through 1,400 bytes in one-byte steps, twice, at 5 ms intervals. Hold
the opposite direction at 80 bytes. In the constrained runs, discard
native IPv4 packets over 1,300 bytes including the IP header in only one
direction. This is a silent size filter, not an interface MTU change.

* Direct IPv4 and both game profiles delivered every size both ways on
  loopback. The ordinary client deliberately discarded the first eight
  oversized datagrams in each direction, starting at 1,357 bytes in the
  upload run and 1,361 in the download run.
* With each one-way filter, ordinary native again lost eight packets in
  each sweep pair. The first discarded size varied from 1,226 to 1,236
  bytes. Low-latency delivered every size in all four combinations.
  Both game profiles use TCP for oversized packets immediately.
* Low-latency also passed both sweeps to an IPv6 destination using the
  IPv4 tunnel. None of the runs recorded a receive buffer error.

The negotiated native limit includes tunnel overhead. It varies between
runs. These observations cannot establish PMTU or delay on a mobile link.

## Receive queue pressure

A follow-up used the combined candidate through PR #89. The server alone
ran with GOMAXPROCS=1 pinned to CPU 3. The competing worker was a busy loop
on the same CPU. Each row covers twelve waves of 450 + 450 replies as above,
10,800 total, with a 150 ms gap. The profile build sampled server CPU.
A separate process read /proc queues roughly every millisecond. Each peak
is a lower bound. Queue memory includes kernel overhead.

| Transport | Competing worker | Server SO_RCVBUF bytes | Peak answer queue bytes | Missed replies | CPU samples in answer loop / total |
| --- | --- | ---: | ---: | ---: | ---: |
| Native | No | 4,194,304 | 117,504 | 0 | 140 / 180 ms |
| Native | Yes | 4,194,304 | 829,440 | 0 | 80 / 100 ms |
| Native | No | 425,984 | 168,192 | 0 | 160 / 190 ms |
| Native | Yes | 425,984 | 423,936 | 813 | 60 / 100 ms |
| Native | No | 65,536 | 59,904 | 962 | 150 / 190 ms |
| Native | Yes | 65,536 | 64,512 | 2,814 | 70 / 90 ms |
| TCP | Yes | 4,194,304 | 829,440 | 0 | 120 / 150 ms |
| TCP | Yes | 65,536 | 64,512 | 2,816 | 90 / 90 ms |

Every missing reply matched a drop on the server socket receiving the
target's answers. The namespace receive error delta matched too. The native
listener and backlog recorded zero drops. Switching the tunnel to TCP still
leaves this UDP socket between server and target. The eight-wave repeat
also lost zero with the full buffer. Under contention the 425,984-byte
native run lost 480 of 7,200. Do not infer a production loss rate from
these figures. The answer loop includes reads, processing and delivery.
At 10 ms per sample the short CPU profiles only identify the active loop.
The native listener received few requests and had no samples in its read
loop. A real single-vCPU host with competing services remains unmeasured.

Build the server with profiling enabled and use a fresh label. Profiles
are private local artifacts. The optional sampler runs only during the probe
and requires read access to the server's socket descriptors.

```sh
go build -tags profiling -o bin/s5core-profile ./cmd/s5core
python3 scripts/udp_burst_stand.py --probe bin/udpprobe --server bin/s5core-profile \
  --client bin/s5client --path native --pin 3 --hog --bursts 12 --gap 150ms \
  --label pressure --out bench/burst --server-profile
go tool pprof -top -cum bin/s5core-profile bench/burst/pressure.prof/cpu.pprof
```

For the constrained controls only, a temporary Go build overlay changed
`internal/udpbuf.Want` in the server to 212,992 or 32,768 bytes. Linux
reported twice the requested values. The client, probe, host limits and
shipping defaults were unchanged. Compare the server buffer log, sampled
`server_queues`, per-socket drops and namespace counters together.
