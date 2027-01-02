# S5Core comparison pipeline

The pipeline compares direct connections with fixed S5Core builds on local,
emulated and WAN paths. It records content checks, latency, throughput, resource
usage and unrelated load.

Run `python3 scripts/matrix/game_recovery.py` for the
[offline UDP loss and deadline comparison](../../docs/benchmarks/game-loss-recovery-2026-12-21.md).
It prints CSV and uses no live endpoints.

The [continuous UDP handoff comparison](../../docs/benchmarks/voice-handoff-2026-12-22.md)
uses `-only =game/voice-50hz-120b`. It changes sockets once a minute
and compares the first five seconds with steady traffic.

The [TCP gaming comparison](../../docs/benchmarks/tcp-game-queue-2026-12-21.md)
uses `game/tcp-64hz-200b` and `game/tcp-64hz-200b-upload` for continuous
ticks on one connection, with an optional concurrent bulk upload.

The [QUIC DATAGRAM comparison](../../docs/benchmarks/quic-game-2026-12-21.md)
uses `-only =game/quic-64hz-200b`. When running a separate origin,
give its `-serve` command the same filter to enable that UDP socket.
The [stable-route handoff check](../../docs/benchmarks/game-switch-2026-12-21.md)
covers two selector changes with and without a change of exit IP.
The [paired UDP measurements](../../docs/benchmarks/game-port-pairs-2026-12-21.md)
compare each run with a simultaneous direct stream on fresh ports. Verify
`ctl_received_ticks` and `ctl_errors` before using the control latency.

See [the complete command reference and measurement methodology](details.md)
(in Russian) and the example plans in [plans](plans).

```bash
python3 scripts/matrix/matrix.py run scripts/matrix/plans/quick.toml
```

Keep host addresses and private plans under the ignored `bench/` directory.
No speed claim should include noisy cells or substitute cross-compilation for
measurements on physical ARM hardware.

## One UDP socket for game ticks and voice handoffs

Build both ends from the same revision in `scripts/matrix`. On the origin,
use a concrete interface IP and allow only the source IP of the test exit.
For a local run keep the default loopback listener.

```sh
go build -o matrix .
umask 077
timeout 360 ./matrix -serve origin.json -serve-udp-only \
  -listen "$ORIGIN_IP" -allow "$EXIT_IP/32"
```

Copy the descriptor to the generator while the origin runs. Each case below
lasts 130 seconds plus a two-second wait for delayed replies. The voice case
replaces its socket after 60 and 120 seconds.

```sh
./matrix -origin origin.json -socks 127.0.0.1:1080 -control=false \
  -only '=game/64hz-200b,=game/voice-50hz-120b' \
  -scale 0.03611112 -scenario-timeout 160s -out measurements.json
```

This mode opens one UDP echo socket. The TCP idle check stays off. Use the
regular origin for TCP, QUIC, upload, wake or soak tests. To include a
simultaneous direct control, authorize its source in the comma-separated
`-allow` list and set `-control=true`.

Check `complete`, `errors`, `aborted`, and the reply count `n` before using
the results. The `extra` fields separate several kinds of delay.

- `p95_ms` is the RTT percentile alongside the top-level `p50_ms` and
  `p99_ms`. `jitter_ms` is the mean absolute difference between successive
  received RTT samples in tick order.
- `offered_ticks` counts scheduled ticks outside planned pauses. Its
  difference from `n` includes `skipped_ticks` that never left the generator.
  `late_ticks` and `reordered_ticks` count unique replies.
- `origin_ticks` should equal `n`. The origin puts a monotonic timestamp
  into each tick's existing padding. `origin_gap_p95_ms`, `origin_gap_p99_ms`
  and `origin_reordered_pct` describe the order and spacing there for the
  subset echoed back. This cannot identify which leg lost a missing reply
  or measure one-way latency.
- `voice_switch_skipped` counts unsent ticks within `voice_switch_lost` in
  the first five seconds of each handoff. Compare `voice_switch_miss100_pct`
  with `voice_steady_miss100_pct`. The 100 ms deadline starts at the scheduled
  tick, so it includes setup time. The `marks` arrays give the first echo
  delay and missed deadlines per switch. This measures transport only.

## Game jitter with no injected loss

On Linux with network namespaces and netem, run:

```bash
cd scripts/matrix
python3 matrix.py run plans/game-jitter.toml --out /tmp/s5-game-jitter
python3 -m pipeline.degradation /tmp/s5-game-jitter
```

The plan runs a 64 Hz stream directly, over TCP and over native UDP for
one minute each, with steady delay, jitter and intermittent delay spikes.
Check actual loss in each cell. The generator and host can also drop packets.

- `gap_p95_ms` and `gap_p99_ms` describe the spacing between successive
  unique replies in arrival order. Scheduled pauses do not count.
- `late_tick_pct` is the share of received replies whose RTT exceeds the
  stream median by more than one tick (15.625 ms at 64 Hz). It is a relative
  delay indicator. An actual game's playback deadline may differ.
- `reordered_pct` counts unique replies arriving behind a higher sequence
  number as a percentage of received replies. Duplicates are ignored.

Compare `vs_direct` within each series. Percentage differences are in
percentage points. A single run describes the test setup only.
