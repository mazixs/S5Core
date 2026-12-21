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
