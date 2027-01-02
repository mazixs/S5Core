# Server contribution and session compatibility

## Decision for the integration branch

Keep v2.4.0 obfs, WSS, native UDP and TCP fallback compatible. Leave the
[proposed replacement opening](server-key-contribution.md) unassigned.
That proposal changes the very first reply, requires confirmation before
CONNECT and affects native registration on both sides. A capability
inside an already established connection cannot select it safely.
Existing process-local replay histories retain their scope, including
the limits across independent workers and restarts.

For the new [bidirectional SDK](../guides/sdk.md#bidirectional-sessions)
use an independent endpoint with mandatory mutual TLS 1.3. Require a
verified certificate chain, the configured leaf on each side and ALPN
`s5veil-session/1` on every new path. Session tickets are disabled.
Use Go's [TLS exporter](https://pkg.go.dev/crypto/tls#ConnectionState.ExportKeyingMaterial)
with the application label `EXPORTER-S5Core-Session-v1`, empty context
and 32 output bytes for that connection's S5Veil PSK. This uses the
standard [TLS 1.3 exporter](https://www.rfc-editor.org/rfc/rfc8446#section-7.5).
The session ID is a lookup value inside the authenticated connection.
It grants no authority on its own.

A fresh TLS exchange, a confirmed [capability](capability-negotiation.md#bidirectional-sdk-sessions)
and a two-round-trip attachment add setup time. Opening another shared
stream then needs a service request and acceptance. Renewing a healthy
path overlaps setup with traffic on the old connection. After a cut the
same work delays recovery. The [controlled measurements](../benchmarks/bidirectional-2026-12-21.md)
cover queueing, interruption, reconnect and source address changes.
They cannot predict a particular WAN setup time.

## Running a reverse port forward

The [two-host example](../../examples/reverse-tcp) keeps one identity and
one service per process. The service owner fixes its local target before
connecting. The other peer binds a loopback port. This keeps session
credentials and listener lifetimes separate from ordinary proxy accounts.
Publishing a public port, routing a subnet and recovering application
sockets across process restarts remain outside this example.

An orderly stream end acknowledges bytes consumed by the local reader.
The bridge may still be writing those bytes to a service. Its context
therefore lasts until the handler returns, the service is revoked or the
session is canceled. A reset aborts both directions. The remaining copy
after a FIN has one deadline covering both read and write.

## Decision for named datagrams and routed packets

The [two-host CLI](../../cmd/s5reverse) needs multiple services, recovery
after a peer restart and optional IP routing. Keep all three above the
existing session records. Each side selects its own addresses. Neither a
request nor a payload can install a route or select a new service target.

- `udp/<name>` uses one ordered stream per local source and a connected
  socket at the service. A two-byte big-endian length precedes each
  payload, including an empty one. The cap is 65,507 bytes.
- `ip/1/<mtu>` identifies the routed packet format and matching device
  MTU. The dialing peer opens one stream. Each IP packet has a two-byte
  big-endian length in the range 1 through the MTU. Both peers validate
  packet headers and their own source and destination prefixes. A bad
  frame length ends the link. A rejected packet leaves framing intact.
- A detached path keeps the session's 20-second recovery window, including
  a pending IP service open. After expiry the CLI creates a new session
  and rebinds the configured services. A restart loses active sockets.

This trades independent delivery for reuse of the ordered transport.
It leaves the native datagram format and regular proxy listeners untouched.
Peers must agree on service names. Older SDK applications using a custom
`udp/` prefix must rename those services before upgrading. To roll back,
stop both processes and remove any operator-created routes and devices.

## Conditions for a change to the original opening

A change on ordinary listeners still needs a versioned specification,
independent review and the full acceptance matrix in the original proposal.
This includes multiple workers, restarts, invalid inputs, compatibility,
obfs and WebSocket setup, both UDP paths, supported cipher configurations,
first-response latency and the original size limits. No probe, timeout or
failed handshake may switch an existing connection to a different format.
The SDK does not implement that proposed wire change. Its tests cannot
be used to certify the older transport or a new native UDP format.
