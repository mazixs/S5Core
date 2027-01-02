# Native UDP watch review, 2026-12-21

## Decision

The older RC6 note refers to optional cleanup items C6 and C7 without
naming their functions in the available history. Use the current code
and a reproducible scheduling bug to choose the scope. Leave unrelated
functions alone.

In the Linux production build, gocyclo in golangci-lint v2.14.0 reported
145 for the original 475-line nativeClient.watch. The function covered
liveness, path size discovery and route changes. It also recomputed four
timer flags after every event. Keep one owner and one timer, and split the
event handlers into methods on private state. Pick a single wake reason
with the same tie order. The dispatcher now scores 11, wait scores 19 and
the largest handler scores 24 (onACK). These figures describe the largest
individual function, not the total number of decisions.

## Regression

In TestOverdueFallbackAfterSlowProbeWrite two unanswered probes start
at 400 and 800 ms. The latter blocks for 300 ms. The notification becomes
due at 1050 ms. Before the fix a timer recalculation discarded the overdue
event and waited until the 1200 ms probe. The client now checks hearing
again as soon as the write returns and signals at 1100 ms. The clock
in this test is virtual. It does not predict the duration of a WAN outage.

The client package passed race detection with test shuffling in an
isolated Linux network namespace. The native, route, liveness and game
tests also passed on Windows.

## Round trip comparison

Compared revision `9aa4cc5` with the timer fix and handler split, using Go
1.27.5 on Linux amd64 under WSL. Both processes used two logical CPUs
and GOMAXPROCS=2. Ran BenchmarkAssociationRoundTrip with 15,000 operations
per case, six paired runs, alternating which binary ran first. Both
paths used loopback in a private network namespace. Values are median
microseconds per round trip with the observed range in parentheses.

| Path | Before | After | Median bytes/op before and after |
| --- | ---: | ---: | ---: |
| Native | 51.98 (46.59-57.97) | 47.95 (46.90-53.20) | 0 / 0 |
| TCP 0x83 | 22.23 (21.67-23.51) | 22.26 (21.01-23.92) | 2 / 2 |

The benchmark rounded allocations per operation to zero in every run.
The ranges overlap. The reason to keep the change is simpler timing
logic and a regression test for the missed deadline. The measured
difference does not establish a throughput improvement.
