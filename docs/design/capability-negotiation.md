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
(`0x84`) with `GAME_PROFILE=low-latency` offers it. A listener with
native UDP configured advertises support. A retry as stream-only
(`0x83`) drops the request. Ordinary streams and native datagrams keep
their existing behavior.

The server gives replies queued on the fallback stream 250 ms. After
the first expiry it discards older updates until a reply has waited at
most 80 ms. Writing that reply restores the 250 ms limit. The limit
cannot retract a write in progress or data already buffered by TCP.
The client's outgoing fallback queue still uses 80 ms.

## Local checks on 2026-12-21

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
