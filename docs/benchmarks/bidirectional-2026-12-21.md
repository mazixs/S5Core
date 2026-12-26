# Bidirectional stream checks on 2026-12-21

These are controlled SDK measurements on Linux amd64 with Go 1.27.5.
The peers ran in one process with `GOMAXPROCS=3`, ephemeral credentials
and in-memory connections. The timing runs used the normal build.
No game, external service, mobile network or router was involved.

## Shared versus dedicated paths

One stream made 42 consecutive 8 KiB echo requests. The other three made
96 requests of 240 bytes each, with a 2 ms pause after each reply.
A wrapper delayed each underlying write larger than 900 bytes by 1 ms
in both directions. The shared case used one connection for all four
streams. The isolated case gave each short stream a separate connection.
Every response was checked against its stream and request bytes.

The table reports the median of three runs. Percentiles use the 288 short
requests per run. CPU and cumulative allocated bytes cover both peers
including setup. Allocations do not measure peak resident memory.

| Path layout | p50, us | p95, us | p99, us | Bulk completion, ms | CPU, ms | Allocated, KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Shared | 40 | 2453 | 2581 | 107 | 27.57 | 2379 |
| Dedicated | 26 | 54 | 91 | 110 | 32.63 | 3170 |

Both cases delivered all 864 short and 126 bulk replies across three runs.
Sharing saved allocations. The short streams still waited behind a slow
write on the same connection. Dedicated connections reduced that wait
at a cost of about 791 KiB of extra cumulative allocations in this
workload. An ordinary proxy connection does not acquire a session or
an extra path automatically.

## Unequal paths

Four streams each made 96 consecutive 240-byte requests. The fixture
slept 650 us or 2 ms on every physical write according to the connection,
including control writes. Scheduling and timer resolution affect those
delays. The last case retired the faster path 130 ms into the exchange.

| Paths | p50, us | p95, us | p99, us | Highest observation, us | Replies in three runs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fast alone | 9695 | 10413 | 12094 | 12838 | 1152/1152 |
| Slow alone | 19147 | 23216 | 26747 | 29110 | 1152/1152 |
| Both | 7585 | 10176 | 10414 | 10684 | 1152/1152 |
| Both, then slow only | 18976 | 20084 | 24794 | 45550 | 1152/1152 |

The first three columns are medians of the per-run percentiles.
The largest value spans all three runs. With both paths active, three
streams used the faster one. The fourth used the slower one. Sharing across paths improved the median here. The p95
remained close to the faster single path. Loss of that path increased
the worst response time. No data was intentionally duplicated across
active paths. Application byte sequences matched on each stream.

## Regression checks

Run `go test -race -shuffle=on ./pkg/s5session` with loopback available.
The deterministic checks cover outcomes independently of the timing
observations above.

- A stalled reader filled its 64 KiB window. Other streams continued.
  Unauthorized opens, canceled operations and a 33rd outgoing stream
  were refused. Both peers could open services at the same time.
- The same stream transferred 262,167 bytes during manual renewal and
  again during a cut with outstanding writes. A later echo verified
  the next byte boundary. A virtual clock separately exercised the
  time and volume triggers, stale generations and session expiry.
- On Linux a TCP connection changed source from `127.0.0.1` to
  `127.0.0.2`. A separate instance with the right credentials but
  no session state refused the intermediate migration. The old path
  remained usable. A different peer was refused separately.
- A reverse TCP listener and an authenticated SOCKS listener used
  loopback. Unauthorized users, destinations, names and wildcard binds
  were refused. A revoked grant interrupted a live transfer. Closing the
  chosen exit stopped the connection and further requests failed closed.

These tests do not establish physical uplink independence, Wi-Fi behavior,
MIPS costs or preservation of application state across process restarts.
