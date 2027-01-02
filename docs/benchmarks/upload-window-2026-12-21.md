# Upload stalls and TCP send limits, 2026-12-21

One 8 MiB WSS upload took 7.49 s with zero queue drops and zero TCP
retransmissions in the sender samples. In the last observation of the
active tunnel, the sender reported 7,096 ms limited by the peer's window
out of 7,396 ms busy (95.9%). Its send window was 48,128 bytes and the
receiver's socket buffer stayed at 128 KiB. This reproduces a slow upload
in a virtual network. It does not identify the cause of the historical
WAN slowdown or the separate stall near 255 KiB.

## Setup

Linux 6.18.58.1 under WSL2, Go 1.27.5, with a client, router, peer and
independent HTTPS target in isolated network namespaces. The router added
20 ms in each direction. The client used the normal prewarm setting, WSS
early data on auto, and a single target. Each sample opened a new
connection, verified TLS, posted 8 MiB over HTTP/1.1 and checked the status
and exact byte count returned by the target. A small warm-up preceded each
series. Timing includes connection setup and the reply.

Sample both ends with `ss -HinmtO` at roughly 65 ms intervals. Select
the socket carrying the upload, excluding spare connections. Measure
router drops with `tc -j -s qdisc show` before and after each request.
Client and server were profiling builds. The network profile from
`go tool trace -pprof=net` recorded 10.35 s of client socket write waits
across the four initial transfers and concurrent goroutines.

## What changed the result

The initial unpaced run used a queue limit of 1,000 packets. Four uploads
took 7,492, 3,065, 1,465 and 747 ms. Only the last two had queue drops.
With a limit of 10,000 packets and the same 40 ms nominal round trip,
the following are ranges across four uploads per cell.

| Router rate per direction | Receive setting on the peer | Direct (ms) | obfs (ms) | WSS (ms) |
| --- | --- | ---: | ---: | ---: |
| 480 Mbit/s | Default | 529-536 | 578-622 | 575-670 |
| 120 Mbit/s | Default | - | 941-981 | 947-1,037 |
| Unpaced | 1 MiB initial, automatic growth | - | 537-575 | 542-623 |
| Unpaced | 1 MiB fixed socket request | - | 770-810 | 4,638-4,802 |

At 480 Mbit/s there were no drops and the last sender samples recorded
no retransmissions. Reported receive-window limits stayed below 9% of
busy time. Virtual links without a rate limit delivered bursts which
made automatic receive-buffer growth inconsistent.

In a temporary build, requesting 256 KiB, 1 MiB or 2 MiB on the accepted
socket after a WSS upgrade still left a send window around 77 KiB in the
last sample. Linux [disables automatic growth on a socket with an explicit
receive buffer](https://docs.kernel.org/networking/ip-sysctl.html).
The separate 1 MiB initial setting changed only the isolated peer's
`tcp_rmem` default, leaving its maximum at 32 MiB. No socket setting or
host default was changed in the product.

## How to verify a recurrence

Alternate direct, obfs and WSS transfers of the same body on the affected
path. Capture the sender's [socket counters](../guides/operations.md#event-schema)
and both endpoints' wait profiles during the stall. On Linux the matrix
also saves `main_busy_ms`, `main_rwnd_limited_ms` and
`main_sndbuf_limited_ms` when `ss` reports them for the connection with
the most outgoing data segments on that side. Missing fields are unknown.

As a calibration, a 4 MiB loopback write with the receiver paused for
400 ms produced 400 ms of window limitation on Linux and 399 ms on
Windows using the Go diagnostics reader. Neither sender reported
retransmitted bytes. Retain the application offset and both socket
directions to distinguish a hard stop from slow progress. Keep traces
and endpoint details private.

## Rechecking the 261,120-byte offset

A separate Linux test used OpenSSH 10.2p1 `scp`, a pinned fixture SSH
host key, a test-only identity and the OpenSSH SFTP subsystem. A local
SSH handler allowed that subsystem only. The receiver checked every
file byte. A 64 Hz UDP echo ran during each transfer. Two destination
addresses in one isolated namespace received the 4 and 8 MiB uploads
respectively. The virtual link added 20 ms per direction with an
80 Mbit/s rate limit. Direct traffic crossed the same link. Mihomo
v1.19.35 used a gVisor TUN device with MTU 1400 and S5Core at
`bd5f1ba`. A physical-interface filter admitted only the tunnel ingress
IPs during the TUN cases. Its rejection counter stayed at zero. The
SSH peer recorded the expected direct or exit address for each transfer.

| Route | 4 MiB | 8 MiB | First observed size, both files | Longest pause between observed growths |
| --- | ---: | ---: | ---: | ---: |
| Direct | 1.454 s | 1.862 s | 261,120 B | 85.3 ms |
| TUN through obfs | 1.591 s | 1.822 s | 261,120 B | 83.9 ms |
| TUN through WSS | 1.684 s | 1.833 s | 261,120 B | 87.2 ms |

With the default SFTP transfer size the first three observed offsets
were 261,120, 522,240 and 783,360 bytes on every route. Changing only
`scp -X buffer=65536` moved the first offset to 65,536 bytes on direct
and WSS uploads of 4 MiB. With `-X buffer=131072` both 8 MiB transfers
first reached 131,072 bytes. File sizes were sampled about every 3 ms.
All ten transfers completed byte-for-byte, and neither shaped interface
reported a queue drop.

In this fixture the progress boundary followed the SFTP request size.
The six-minute stall reported in the field did not occur. The exact
historical client, path and logs are unavailable. A repeated pause at
that offset still needs sender and receiver evidence before changing
tunnel buffers or timeouts.
