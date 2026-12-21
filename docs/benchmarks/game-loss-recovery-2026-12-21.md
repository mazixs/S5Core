# When a recovered game update arrives in time

Keep redundancy disabled in the live tunnel. A single parity packet
helped isolated losses. Most losses in a sustained burst still missed
the 50 ms one-way deadline. A second independent path remains a model
assumption, and the tunnel cannot infer which encrypted game messages
matter most to the application.

Run `python3 scripts/matrix/game_recovery.py` from the repository root.
This offline experiment uses four fixed seeds and ten minutes per seed,
153,600 ticks per case at 64 Hz, with 200 payload bytes per tick and
25 ms one-way latency plus uniform jitter of ±3 ms. No network is used.

| Trace | Policy | Extra payload | Lost | Miss 50 ms | Miss 100 ms | Arrive after a newer tick |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Independent 5% | Original | 0% | 5.013% | 5.013% | 5.013% | 0% |
| Independent 5% | Parity per eight | 12.5% | 1.705% | 4.157% | 2.940% | 2.654% |
| Independent 5% | Parity per four | 25% | 0.969% | 2.992% | 0.969% | 2.499% |
| Independent 5% | Adaptive parity | 24.724% | 0.995% | 3.022% | 1.020% | 2.495% |
| Independent 5% | Copy on same link | 25% | 3.803% | 3.803% | 3.803% | 0% |
| Burst 5% | Original or same-link copy | 0% or 25% | 4.978% | 4.978% | 4.978% | 0% |
| Burst 5% | Parity per four | 25% | 4.503% | 4.891% | 4.503% | 0.432% |
| Burst 5% | Adaptive parity | 21.750% | 4.543% | 4.902% | 4.591% | 0.395% |
| Burst 5% | Independent copy | 25% | 3.807% | 3.807% | 3.807% | 0% |

A miss includes an absent or late tick. The last column also counts
reordered updates arriving before their own deadline. A game can still
discard one after processing a newer state.

- One XOR parity payload leaves with the last tick of a group. Recovery
  needs the other members and the parity. The model checks reconstructed
  bytes and keeps the earliest valid copy for each sequence number.
  The first tick in four waits 46.875 ms even before propagation.
- Adaptive parity examines a four-second loss window ending one second
  ago. It adds nothing on a clean window, one parity per eight below
  2% loss and one per four otherwise. On a mix changing every 30 s
  between clean, 1%, 5% and burst loss, it spent 15.026% extra and
  lowered 50 ms misses from 2.831% to 2.269%.
- Burst loss averages four consecutive ticks with 5% long-run occupancy.
  All simultaneous packets on that link share the outage. A copy protects
  one preselected tick per four, rotating its position. An independent
  copy reduced 50 ms misses on those selected ticks from 4.961% to 0.276%
  in the burst case. Shared bottlenecks can remove that benefit.
- When 2% of ticks had an extra 80 ms delay and zero packets were lost,
  the loss-only adaptive policy left 1.973% late at 50 ms. Loss alone
  cannot guide a jitter policy.

These budgets cover equal-size payloads. Headers, feedback traffic,
encoding and receiver memory still need measurement. A real implementation
must enforce a wire-byte cap and handle variable sizes and MTU. The model
assumes no induced congestion and no delay penalty on the independent link.
