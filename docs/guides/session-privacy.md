# Session boundaries and visibility

The current client uses one S5Core server per connection. The same
operator can observe the incoming connection and the requested
destination. A separate ingress IP, egress IP or WebSocket frontend
does not split that trust. There is no independent relay in this mode.
Double-hop, multi-hop and reverse streams have no acceptance evidence
here. Do not promise unlinkability or anonymity.

The [controlled session checks](../benchmarks/session-workloads-2026-12-21.md)
record workload costs, idle bytes and unused spare connections.

## Who can observe what

| Observer | Visible information in the tested setup |
| --- | --- |
| Application or local proxy | The target the application supplied, local peers, times and traffic volumes. A policy engine can also know the process and DNS answers. Applications sharing the same local authorization still share the listener and upstream identity. |
| Access network | Client address, transport endpoint IPs, ports, timing and sizes. TLS metadata can include the server name and a resumption identity. Native UDP uses its own socket and can take another network path. |
| Optional TLS frontend | Client address and TLS session state, HTTP authority, path, headers and upgrade result. The frontend terminates outer TLS. The inner tunnel continues to the S5Core listener. A separate UDP frontend needs its own policy and logs. |
| S5Core server | The transport peer, client build when supplied, authenticated account where configured, destination address or requested hostname, DNS answers it obtains, data volumes and timing. After a reverse proxy the WebSocket peer can be the proxy. The server sees the source of native datagrams separately. |
| DNS operator | A local lookup identifies the local resolver path. Exit lookups identify the exit resolver path. With the optional DoH forwarder the primary saw the uplink, the backup saw the exit. Either resolver receives the question it answers. |
| Destination | The exit source address and port for proxied traffic. The destination also receives application identifiers such as game accounts and cookies. Application TLS still terminates at the application peer. |

A plain SOCKS listener has no S5Veil protection for its own link.
Use it only inside a suitable trust boundary. A connection sent directly
by a route outside the tunnel exposes its actual source to the destination.
Check DNS and both IP families after any route or firewall change.

## Session ownership

1. Give each user or application trust boundary its own s5client process
   or SDK `Start` instance, local listener and upstream credentials. Enforce
   access to that listener with the host's network isolation. Loopback
   alone lets other local processes use the same credentials.
2. Keep the spare connection pool, ingress decisions, health state and
   WSS dialers inside that instance. Applications sharing a listener
   also share that state. Instantiating two clients with the same account
   still links them at the server. Separate ports alone do not authenticate
   an application.
3. Rebuild the client when changing accounts or trust settings. Independent
   dialers have separate TLS caches even at the same endpoint. The ordered
   fallback in [PR #77](https://github.com/mazixs/S5Core/pull/77) can reuse
   its own authenticated probe for one unsent request.
   Other callers can share the route decision. There is no pool of
   authenticated connections across users.
4. To avoid spare connections and client ticket reuse, set `PREWARM=false`
   and `WS_TLS_SESSION_CACHE=false`. This costs setup time. Parallel
   connections within one ordinary cached dialer can offer the same
   ticket. A resumed TLS session creates a new application tunnel and
   does not restore a game socket.

The session [log ID](../../pkg/veil/logid.go) is a six-byte correlation
value shared by both ends of a tunnel. It is derived per connection,
can collide and must never authorize a request. Accounts and externally
retained logs can outlive a session. The node identifier is local
configuration. See [log controls](log-privacy.md) for the separate
service, journal, diagnostics and account stores. Timing, volumes, shared
administration and the same application identity can link connections
even when the logs omit their IDs.

## Forward secrecy

The [inner protocol](../design/transports.md) does not promise independent
forward secrecy for recorded sessions if the relevant long-term shared
credentials are later exposed. This applies to fresh tunnels, the framed
UDP fallback and native datagrams. Separate datagram keys, periodic
credential changes and replay checks do not establish that guarantee.
There is no application session resumption protocol to audit here.

The built-in [WSS listener](../../pkg/transport/tlsdecoy/listener.go)
requires TLS 1.3. Its protection ends at the TLS terminator. It covers
the WebSocket connection, including framed fallback traffic. Native UDP
does not travel through that TLS socket. WS early frames are sent after
TLS setup, before the HTTP upgrade response. They are distinct from TLS
0-RTT data.

For a separate frontend verify the negotiated version, ephemeral
exchange on fresh and resumed connections, certificate identity, ticket
key handling and the backend network. Keep TLS 0-RTT disabled for
application requests. If resumption policy cannot be verified, disable
the client cache and review the TLS terminator's own policy. See
[RFC 8446 sections 2.2 and 2.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-2.2)
and [RFC 9325 section 3.4](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.4).

## Observations on 2026-12-21

- A Linux TUN fixture recorded only exit IPv4 and IPv6 addresses at the
  TCP and UDP echo peers. An explicit SOCKS hostname caused exit DNS
  queries. IP-only startup caused none. The primary and backup DoH
  fixtures saw different source addresses. The backup remained unreachable
  directly during tunnel loss. These were isolated test endpoints.
- NGINX and HAProxy access logs recorded the loopback client, upgrade
  path, response status and sizes in a separate proxy fixture. The inner
  echo peer received the original test bytes. Operators must review
  frontend logging independently.
- On Go 1.27.5, Windows and Linux, the [same-endpoint dialer test](../../pkg/transport/ws/session_test.go)
  recorded full, resumed, full, resumed and full connections for dialers
  A, A, B, B and C. The standard library reported TLS 1.3 and
  `X25519MLKEM768` on all five. Other TLS stacks, versions and
  deployments need their own checks.
- The [SDK test](../../pkg/s5client/s5client_test.go) checks independent
  instance counts and shutdown. Tests also cover ticket reuse within a
  dialer, new trust settings, certificate pins on resumed connections and
  matching log IDs on the two ends of a connection.
