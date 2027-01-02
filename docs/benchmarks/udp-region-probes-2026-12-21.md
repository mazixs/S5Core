# Short UDP region probes

The integrated server checks eligibility automatically on tunneled UDP associations (0x83 and 0x84). This local decision requires no protocol change.

The ordinary timer waits at least one second without a reply before
replacing the server's outbound UDP socket. A game may have already
sent all five region probes by then. A new
send can use a fresh source port when all these conditions hold.

* The association has never rotated and has received no reply.
* Three to sixteen sends succeeded and the first was at least 650 ms ago.
* The same destination IP and port is still the only target.

The previous datagrams are never replayed. The new socket keeps the
configured exit IP. The early change counts against the existing limit
of four rotations. Subsequent attempts use the ordinary timer. No new
timer or per-user port cache is needed.

The first change keeps reading the previous port for up to one second.
Only replies from the original IP and port are forwarded during that
interval. They cannot pin a silent replacement. In 12 concurrent
sessions with a target answering only the original port after 890 ms,
all four original replies arrived in each session. The fifth probe
used the replacement. No session received another session's reply.
A target that answers after 650 ms may see a changed port before the
first reply arrives. The change cannot help an application that finishes
sending before the threshold. Reusing previously successful ports across
sessions risks accepting delayed replies for the wrong session. A busy
port cannot be claimed exclusively and a new NAT mapping can change the
external port. This implementation keeps the lifetime of a socket inside
one association.

## Earlier opt-in comparison on 2026-12-21

On Linux loopback in an isolated namespace, a test endpoint recorded each
association's source port and echoed its numbered probes. For each of 12
parallel associations per case it ignored the first port, then replied
after 50 ms on a new one. The application collected for at least one
second and until 100 ms after the configured sequence of intervals.
The same Go 1.27.5 server ran with the option off and on. The client
used optimistic setup with the low-latency profile from PR #81.

| Sends and spacing | Replies per association, off | Replies per association, on | Median first reply, on |
| --- | ---: | ---: | ---: |
| 5 at 180 ms | 0 | 1 | 772 ms |
| 20 at 55 ms | 0 | 8 | 712 ms |
| 20 at 75 ms | 3 | 11 | 727 ms |

All 12 associations in each row gave the same reply counts. Controls
with 20, 350 and 600 ms reply delays kept a single port in both modes.
So did a control losing the first packet and delaying the rest by 350 ms.
Complete silence still produced no replies. No test received another
association's identifier. These results test the timing of a new send.
They cannot predict the chance of a working second port on a real link.
