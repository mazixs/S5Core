# Capability negotiation

The first hello and advice can carry connection-local feature bits.
Both travel in the same writes as the first application messages.
An ordinary client sends no new field. A server with no new features
can keep sending its existing advice or omit it entirely.

| Control | TLV | Value in network byte order |
| --- | --- | --- |
| Hello | `0x03` | Requested uint16, required uint16 |
| Advice | `0x08` | Supported uint16 |

Required bits must be a subset of the request. The client API includes
them automatically. Duplicate masks and wrong widths are invalid. The
first control of the correct kind before incoming data is authoritative.
Later controls cannot change the selection. Both ends take the intersection
of requested and supported bits, exposed by `obfs.NegotiatedCapabilitiesOf`
after reading the peer's first message. This state belongs to one tunnel.
It never grants access or substitutes for authentication.

- A v2.4.0 client sends no offer. A new server keeps ordinary behavior.
- A v2.4.0 server skips the unknown field. Its existing WSS early-data
  advertisement (bit 0) keeps its original meaning. An absent mask selects
  nothing. Unknown optional bits have no effect.
- A new server refuses an unsupported required feature before delivering
  the first request. A new client refuses missing required features,
  including a legacy reply with no advice, with `obfs.ErrRequiredCapability`.
  Close the connection on refusal. **When requiring a feature, send only
  the greeting until a reply has confirmed support.** An old server can
  act on pipelined application bytes before the client sees its reply.

## UDP reply queue

Bit 1 (`0x0002`) is optional. Only a client requesting native UDP
(`0x84`) offers it. A listener with
native UDP configured advertises support. A retry as stream-only
(`0x83`) drops the request. Ordinary streams and native datagrams keep
their existing behavior.

The server gives replies queued on the fallback stream 250 ms. After
the first expiry it discards older updates until a reply has waited at
most 80 ms. Writing that reply restores the 250 ms limit. The limit
cannot retract a write in progress or data already buffered by TCP.
The client's outgoing fallback queue uses the same expiry and recovery
limits locally. A backlog clears without shortening an ordinary burst.

## Two-packet native delivery

Bit 2 (`0x0004`) is an independent optional extension for `0x84`.
The client and server check the negotiated bits on this connection
before sending or joining pieces. A peer that omitted the offer or
did not confirm it receives only ordinary native packets.

The one-packet payload limit remains the path limit minus 26. Above that
limit, a SOCKS datagram of at most 1,500 bytes can use two independently
authenticated data packets. Both use the existing native packet format,
counter space, replay checks and route validation. The first 12 bytes
of each inner payload are a big-endian marker `0x5302`, a 64-bit message
number shifted left once with the side in bit 0, and a 16-bit total
size. The marker cannot appear in the reserved bytes of a valid SOCKS
UDP header. Message numbers start at 1 per association and direction.
The left piece contains the first floor(size / 2) bytes. The right
piece contains the remainder.

Join only matching opposite sides with exact lengths. Use the higher
packet counter for delivery. The receiver has 16 slots indexed by message
number modulo 16. A newer number can evict an incomplete message and
a piece older than one second cannot complete it. Duplicates cannot
complete it twice. Other messages proceed independently. A failed
write can fall back to the stream without sending an incomplete message
to the application. Loss of either piece in transit loses that datagram.
The extra packet and the effect on HTTP/3 are measured [here](../benchmarks/automatic-recovery-2026-12-21.md).

## Earlier profile checks on 2026-12-21

On both obfs and WSS, the candidate pair in each game profile and both
mixed pairs with v2.4.0 delivered eight native and twelve fallback
datagrams per case after a one-way native cut. Only two of the eight
cases selected bit 1, both with two current peers and low latency.

In separate Linux network namespaces the same low-latency client received
timestamped replies over the obfs fallback. Each comparison used the
ordinary and negotiated server policy, in that order in the table.
Ages cover application send to application receive in one direction.

| Downlink, RTT and load | Delivered | p95 age in ms |
| --- | --- | --- |
| 100 Mbit/s, 40 ms, three bursts of 900 | 2700 / 2700 | 219.70 / 219.73 |
| 8 Mbit/s, 240 ms, 1125 replies at 2.4 Mbit/s | 1125 / 1125 | 445.89 / 442.22 |
| 2 Mbit/s for 4.5 s, 40 ms, 6000 replies at 9.9 Mbit/s | 1520 / 1496 | 2374.43 / 2184.39 |

A fixed 80 ms reply limit discarded 180 replies in the first case and
43 in the second. Both observations ruled out that policy. During severe
overload only 17 and 18 replies arrived under 100 ms. Catching up in the
application queue can trade deliveries for fresher replies. The remaining
delay warrants testing at the bottleneck before drawing conclusions about
a live game.
