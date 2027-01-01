# Plan

Use the [development backlog](../backlog.md) for all open work, dependencies
and acceptance criteria. The documents here describe designs and evidence.

This directory contains technical documentation and retained evidence for S5Core.

See [the detailed report and reproduction instructions](details.md). The detailed
document is in Russian; file names, commands and measurement records are preserved.

Measured results describe the stated environment only. Local tests, cross-builds,
physical ARM measurements and WAN or field acceptance are separate checks.

## Proposed S5Veil extensions

Start with bidirectional streams as the shared foundation for Reverse Tunnel
and Reverse SOCKS. These proposals have no assigned release.

Keep the current lightweight path available on MIPS routers. Make stream
multiplexing optional and measure CPU, memory and latency on physical hardware
with each extension enabled and disabled.

### Bidirectional connections

- **Bidirectional Tunnel** - Allow either peer to open a stream within an
  authenticated session when the other peer explicitly permits it.
- **Reverse Tunnel** - Let a client behind NAT initiate a connection to an
  S5Core server. The server can then forward connections from a designated
  port through the tunnel to a configured service on the client side.
- **Reverse SOCKS** - Let authorized SOCKS users select a connected client
  as their exit node, subject to that client's destination restrictions.

### Session continuity and routing

- **Session Resumption** - Restore session state after a brief disconnect
  and define which streams can resume without losing or duplicating data.
- **Connection Migration** - Move an active session to a new network or IP
  address after validating the new path.
- **Multipath** - Use several paths concurrently within one session and
  adapt traffic distribution to path quality.
- **Multi-Hop** - Route traffic through an ordered chain of S5Core nodes
  using S5Veil between hops.

### Latency and packet loss

- **Selective Multiplexing** - Let short TCP streams share a connection
  while keeping latency-sensitive traffic on separate connections.
- **Adaptive FEC** - Adjust forward error correction for native UDP to
  measured packet loss and cap the extra bandwidth it consumes.

### Protocol compatibility and keys

- **Protocol Negotiation** - Agree on supported extensions during session
  setup and define how each peer handles older versions.
- **Dynamic Key Rotation** - Refresh traffic keys during an active session
  without interrupting open streams.

## S5Veil Privacy

The [S5Veil Privacy plan](privacy.md) covers who can see client and destination
addresses, how to prevent traffic leaks and how to assess whether S5Veil
traffic resembles common VPN services. The traffic requirements apply across
all modes and proposed extensions.

## Gaming and DNS resilience

The [gaming profiles and DNS failover plan](gaming-dns.md) covers latency
under load, recovery from packet loss, IP-to-IP tunnel setup and destination
lookups during resolver outages. It includes separate tests for failed DNS,
failed ingress and a combination of both.
