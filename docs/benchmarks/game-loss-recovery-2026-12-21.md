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

## Two isolated tunnels with a wire budget

An additional check used two separate S5Core client/server pairs from
`bd5f1ba`, independent Linux network interfaces and a common test
receiver. Native UDP was on and ingress rotation and route candidates
were off. Both tunnel links had MTU 1280. The destination networks
used MTU 1500. Each update had a sequence, timestamp and known byte
pattern. The receiver checked the pattern, accepted one copy of each
sequence and acknowledged only that copy. The sender checked the
complete set of acknowledgements.

Each row replays 1,280 ticks at 64 Hz with a fixed sequence of 80, 120,
200, 600, 1,000 and 1,400 byte updates. Every group of 80 ticks loses
four consecutive primary updates at the receiver's input filter. The
secondary either shares those losses or loses a different four. Both
outbound legs add 25 ms except for the last row. The second leg there
adds 60 ms. These are imposed loss patterns after decapsulation,
independent of tunnel probes.

The sender considers one tick in four, rotating its position. It sends
a copy only if secondary transmitted bytes plus a conservative frame
charge and 2,048 bytes of headroom fit in one quarter of the primary's
transmitted bytes. For IPv4 the charge includes a 10-byte SOCKS header,
up to 32 padding bytes and 26 bytes of native overhead per packet,
28 bytes for IP and UDP, and 14 bytes for Ethernet. For updates above
1,164 bytes the charge allows two packets and two 12-byte piece headers.
The interface counters include setup and probes. A final check requires
total secondary transmit bytes to remain under the cap.

| Second path | Extra TX | Copies sent | Duplicates discarded | Missing | Missed 50 ms | Tunnel CPU, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| None | 0% | 0 | 0 | 64 | 64 | 0.51 |
| Same burst | 24.58% | 305 | 290 | 64 | 64 | 0.57 |
| Separate burst | 24.49% | 304 | 274 | 49 | 49 | 0.61 |
| Separate burst, late | 24.56% | 305 | 275 | 49 | 64 | 0.57 |

CPU is the sum of process user and system time during each run after
warmup. The control had one client/server pair, each other run had two.
There was less than 1 KiB of background traffic on the unused interface
in the control. Single short runs give no portable CPU estimate.
Native packet limits settled between 1,241 and 1,252 bytes. Large updates crossed in
two pieces. No duplicate reached the receiving application.

Independent losses recovered 15 updates in time. Shared failures
recovered none. The slower independent route recovered the same count
of 15 but all were late. This fixture has a cooperating receiver with
two accepted sources. An ordinary game server need not accept either
a second source address or a duplicate update. No live redundancy mode
was added.
