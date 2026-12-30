# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- [s5reverse](cmd/s5reverse) connects two peers over a dedicated mutual
  TLS session, forwards multiple named TCP and UDP services and restores
  listeners after a peer restart. The optional [Linux TUN link](cmd/s5reverse/tun.md)
  carries IPv4 and IPv6 between explicit networks.
- The [matrix UDP origin](scripts/matrix#one-udp-socket-for-game-ticks-and-voice-handoffs)
  records arrival spacing and reordering. Game and voice reports separate
  late replies from ticks skipped before transmission.

- The optional [s5dns forwarder](cmd/s5dns) tries a pinned HTTPS
  resolver first. On failure it can reach Quad9 through one or two
  local SOCKS relays. Valid negative answers stay with the primary.
- The [client SDK](docs/guides/sdk.md) supports explicit routes through
  two to four authenticated servers, per-application local access
  and a socket control callback for a selected uplink.
- The separate [s5session SDK](docs/guides/sdk.md#bidirectional-sessions)
  provides revocable bidirectional services, loopback TCP forwarding
  and authenticated reverse SOCKS. It supports shared and isolated
  streams, path renewal, migration and short in-memory recovery.
  It requires mutual TLS at dedicated endpoints. The
  [reverse TCP example](examples/reverse-tcp) connects two hosts without
  exposing the forwarded port beyond loopback.
- Live relay diagnostics report RTT, jitter, stalls and UDP path changes.
  Closing records distinguish native input queue drops, fallback queue
  limits and expired frames. CONNECT resets include the direction of
  the failed copy and the socket operation when available.
- Debug logs can show complete early WebSocket frames per connection.
  Optional TCP wait reports and Linux per-socket UDP drop counts help
  distinguish a slow reader from network or queue delays.
- The [voice handoff benchmark](docs/benchmarks/voice-handoff-2026-12-22.md)
  measures missed deadlines and reordering after a UDP socket change.

### Changed

- Compare three independent native UDP paths per candidate during
  [ordered ingress failover](docs/guides/configuration.md). Prefer the
  most replies and keep the configured order on ties. After a backup
  fails, check the primary before lower-priority backups. A server reachable
  only over TCP remains available as a fallback.
- Apply TCP packet size limits, native UDP recovery and bounded fallback
  queues automatically on shared tunnels. Current peers negotiate
  two-packet delivery for oversized UDP payloads. Older peers keep
  stream fallback. No game-specific configuration is required.
- Prepare a separate, server-confirmed native UDP association for
  predictable socket changes during sustained two-way traffic. A TCP
  request can still use the ordinary spare. Ten-second health checks
  alone no longer trigger extra handshakes on standby transports.
- Linux servers request a 4 MiB UDP receive buffer before the first
  burst (8 MiB as reported by Linux). Clients still request 2 MiB.
- Update the Go toolchain and keep the pinned ohmyGO development
  checks outside the runtime module graph.

### Fixed

- Recheck Linux TCP progress before ending a stalled direct CONNECT when
  the kernel acts late on the configured acknowledgment timeout.
- Preserve resets on interrupted uploads after a target half-close and
  distinguish abnormal WebSocket reads from clean completion.
- Reclaim expired UDP fallback entries on admission. Keep the unused
  part of the server's 64-packet native UDP burst reserve available
  when the receiver reads during a burst. The queue stays capped at 128.

- Keep delayed native UDP pieces across bursts of completed pairs. Both
  peers report incomplete messages at close without increasing the
  16-message reassembly buffer limit.
- Drain the last reverse TCP write after FIN, propagate resets, and free
  half-closed forwards and reverse SOCKS connections on revocation.
- Recheck intermediate ingresses after failed setup without replaying a
  pipelined CONNECT. Canceled requests can leave a shared check running.
  A DoH timeout triggers cleanup of idle connections before the next request.
- Keep healthy link summaries out of the abnormal journal. Preserve minute
  counters during simultaneous warnings and detect stalled acknowledgments
  when Windows continues to queue data.
- Bound incomplete SOCKS handshakes and half-closed transfers, preserve
  late UDP replies during an early port retry and retain diagnostic
  evidence of unclean shutdowns.
- Reject short WebSocket upgrade and early frame writes. Preserve
  connection and certificate checks across a change of ingress IP.
- With `INGRESS_FALLBACKS`, reserve half the handshake budget for checks
  and a safe retry when the active IP does not answer. Canceled dials no
  longer trigger ingress probes. Limit silent spares to a 1.25 s greeting,
  share checks across new requests and pass actual SOCKS results to callers
  during recovery. A complete outage can be cached for 500 ms.
- With the default resolver, UDP packets addressed to literal IPs in SOCKS
  domain headers now bypass a congested DNS queue after the rule check.

## [2.4.0]

### Upgrade notes

- Regular SOCKS5 setup still returns the original failure reply. With
  `OPTIMISTIC_CONNECT=true`, the client acknowledges first, so a subsequent
  failure appears as a connection reset or close. The client keeps at most one
  warm spare transport while busy; set `PREWARM=false` to disable the spare.
- If WSS runs behind a reverse proxy or CDN, set `WS_EARLY_DATA=off` on the
  server until the front end has been verified to pass early upgrade frames.
- The server's authenticated replay history now defaults to 100,000 entries
  over a five-hour epoch. If the history fills, the server refuses new openings
  instead of evicting live entries. Review `OBFS_REPLAY_WINDOW` on busy nodes.
- The Go SDK and source builds now require Go 1.27.0 or newer. Official builds
  use Go 1.27.4.

### Added

- Optimistic TCP and UDP setup, one bounded warm spare per client, advertised
  WSS early data and opt-in TCP Fast Open for the obfs transport. See the
  [RC4 setup measurements](docs/benchmarks/connection-setup-2026-10-06.md) for
  local and same-path ARM/WAN results and their limitations.
- Opt-in latency recorder for `s5core` and `s5client`, off unless
  `S5_DIAGNOSTICS_DIR` is set. It keeps two minutes of measurements in memory
  and saves them with the next 90 seconds as an incident when the round trip of
  a socket spikes, its retransmit timer fires, a native UDP path is lost on the
  client, or the operator writes a marker to `trigger.json`.
  `S5_DIAGNOSTICS_RUN_ID` names the run, so that the incidents of a server and a
  client can be matched, and `S5_DIAGNOSTICS_TRACE=1` adds the last 30 seconds
  of the Go execution trace for up to 32 MiB of memory. The directory is
  private (an existing one must be) and holds at most 256 MiB; the oldest
  automatic incidents are removed first. Release binaries grow by about 2.5%
  (`s5client`) and 1.5% (`s5core`). See
  [latency diagnostics](docs/guides/operations.md#latency-diagnostics).
- The recorder follows a CONNECT beyond its outer socket: the destination on
  the server and the application on the client are recorded as flows of their
  own, the queue in front of the socket of a native UDP association is sampled
  beside it, and the client adds the setup time of each accepted CONNECT and
  the verified, lost and restored states of the native UDP path with the round
  trips of its probes.
- The client looks once per native UDP association for a faster route to the
  server. A provider can spread the flows to one server over routes by a hash
  of their ports: on a production path two routes of about 57 and 86 ms were
  seen, and the source port decided which one an association got. Once an
  association is 3 s old and active, the client tries up to
  `UDP_NATIVE_ROUTE_CANDIDATES` (default 3, `0` turns it off) sockets with new
  source ports, measures each route by the server's route challenge, and moves
  to one that is faster by 10 ms or 15%, whichever is more. During the move,
  the client sends datagrams over the TCP fallback (`0x83`) while the server
  switches paths, then searches for the new route's size limit. This uses the
  existing wire protocol and skips servers that do not support route proof.
  A move writes
  one Info line without addresses and a `moved` record of the latency recorder
  (manifest schema 5), and the closing line of the association adds
  `native_route_candidates` and `native_route_moved`. See
  [the specification, 10.6.1](docs/veil-spec.md#1061-поиск-быстрого-маршрута).
- Go runtime metrics on the server's `/metrics`: GC pause and scheduler latency
  histograms, GC cycle and GC CPU counters, live heap size, the GC limiter and
  mutex wait time, eleven `runtime/metrics` sources in all. Recording rules over
  them are in
  [`docs/operations/runtime.rules.yml`](docs/operations/runtime.rules.yml) and
  are checked with `promtool` in CI. See
  [Go runtime and process metrics](docs/guides/operations.md#go-runtime-and-process-metrics).
- Counts of lost and reordered datagrams on the native UDP path, taken by the
  receiver's window of counters without a change on the wire. The client
  writes `native_lost` and `native_late` for the server's datagrams into
  `UDP Tunnel running` and `UDP Tunnel closed`; the server writes them for the
  client's datagrams into `assoc_end` of the session journal and exports
  `s5core_native_udp_lost_total` and `s5core_native_udp_late_total`. A datagram
  is lost once the window has moved past it without it, and at the end of the
  association also when it is still missing below the newest; it is late when
  it comes after one with a higher counter. `scripts/journal_report.py` sums
  both in its native section and shows them in the rows of the associations it
  lists; the benchmark stand keeps them with the client's counts and the
  server's metrics of each cell. See
  [temporary UDP diagnostics](docs/guides/configuration.md#temporary-udp-diagnostics).

### Changed

- The WSS listener of `s5core` writes the messages of its HTTP server to the
  server's logger instead of the standard log, which logged them at INFO. A
  failed TLS handshake (`http: TLS handshake error from <address>: ...`) is now
  a DEBUG record `TLS handshake failed` with the cause in `reason` and no
  address, so a public node no longer fills the INFO log with the addresses of
  every client that rejects its certificate. `http: panic serving` loses the
  address of its client as well and is logged at WARN, like any other message
  of the HTTP server.
- `s5core` serves `/metrics` from a Prometheus registry of its own instead of
  the global default one. Every family that was there keeps its name and type;
  a collector that a dependency registers on `prometheus.DefaultRegisterer` no
  longer shows up on this port. The SDK still registers no Go or process
  collectors, so an application that embeds it exports its own, see
  [runtime telemetry ownership](docs/guides/sdk.md#runtime-telemetry-ownership).
- Update `golang.org/x/crypto` to 0.59.0, `golang.org/x/net` to 0.62.0,
  `golang.org/x/sys` to 0.50.0, `github.com/prometheus/client_golang` to 1.25.0,
  `github.com/caarlos0/env/v11` to 11.4.2 and `go.opentelemetry.io/otel` to
  1.47.0 with its Prometheus exporter 0.69.0 in the main module, and the digest
  of the distroless base image and the pinned GitHub Actions.
- Update `github.com/refraction-networking/utls` from 1.8.2 to a commit of its
  master branch (`v1.8.3-0.20261108164504-a13c59ffe98b`), which carries current
  browser profiles. `TLS_FINGERPRINT=chrome` now imitates Chrome 155 (was 133),
  `firefox` Firefox 148 (was 120) and `safari` Safari 26.3 (was 16.0); `ios` is
  still iOS 14 in uTLS and does not change. The JA3 and JA4 of `chrome`,
  `firefox`, `safari` and `go` change, and the `firefox` and `safari` hellos
  grow by about 1 KB because they now offer `X25519MLKEM768`. Browser presets
  still do not resume TLS sessions. uTLS now pulls
  `github.com/molecule-man/go-brrr` (MIT) in place of
  `github.com/andybalholm/brotli`.

### Deprecated

- `nativeudp.AnswerSize` remains available with its v2.3.0 behavior. Use
  `nativeudp.ParseAnswer` to read the size and the newer answer fields.

### SDK compatibility

- Existing Go import paths, constructors and v2.3.0 struct literals remain
  valid. New server settings are available through `s5server.ServerOptions`
  and `NewServerWithOptions`. For native UDP, use `ParseExtendedProbe` and
  `Hub.ExtendedStats` to read the new fields without changing the legacy types.
- Native UDP route validation remains enabled. A v2.3.0 client can establish its
  first native path from the authenticated TCP peer's IP, but it cannot migrate
  that path after a NAT address or port change. It must fall back to TCP or
  start a new association.

### Fixed

- Bind sessions, traffic accounting and administrative access to the account
  incarnation, and retain updated SDK restrictions across server restarts.
- Synchronize run identifiers, and harden replay and reload accounting
  boundaries.
- Recover native UDP size limits after correlated probe loss. Verify the exact
  server acknowledgement before applying a recovered limit, and keep the TCP
  fallback available for oversized datagrams when the native path is down.
- Let failed CONNECT attempts free a slot for later DNS candidates. Reject
  oversized UDP responses before writing any bytes of their tunnel frame.
- Build with Go 1.27.4 (`go 1.27.0`, `toolchain go1.27.4`) in both Go modules,
  the CI and release containers and the Docker image, and take
  `github.com/andybalholm/brotli` 1.2.7 and `github.com/klauspost/compress`
  1.20.2. This clears four reachable `govulncheck` findings: two in the standard
  library (`crypto/x509`, `net/http`) and one in each of the two packages. The
  SDK module now requires Go 1.27.0 or newer. With the new toolchain the release
  binaries are 7–8% larger for `s5client` and 3–4% for `s5core`.
- Classify Winsock errors on Windows by their codes. Resets, refusals and
  unreachable destinations were counted as `other` in the failure kinds, dial
  outcomes, UDP association ends and UDP drops. `WSAETIMEDOUT`, with which the
  operating system itself ends a dial or a connection, was not recognized as a
  timeout, so the client answered its application with "general failure"
  instead of "TTL expired". A CONNECT to a network without a route is now
  answered with `0x03`, not `0x04`, and the accept loops of the server and the
  client survive `WSAEMFILE` and `WSAENOBUFS` instead of leaving the port down.
- Make the files the process writes private on Windows, as `0600` and `0700`
  already do elsewhere: the session journal (`SESSION_LOG_FILE`), the client's
  `LOG_FILE`, their archives and the directories created for them, and
  `users.json`, which took the access list of its directory at every rewrite.
  They are open only to the process account, `SYSTEM` and `Administrators`. A
  log file that the account cannot make private, because another account owns
  it or it may not change its access, stops the start with an error that names
  the cause. A link put on the log path after the start is no longer followed.
  An existing directory, and a `users.json` that the server only reads, keep
  their access. See [configuration](docs/guides/configuration.md).
- Name the end of a relay after the half that ended first. Under load, the
  session journal's `end` and the client's `closed_by` could name the side that
  answered the first half-close or abort instead of the side that ended the
  connection, and the level, `error` field and `closed_by` counts of the
  client's line followed the wrong half. No value was added and the formats of
  the lines are unchanged.
- Read `TCP_INFO` on Linux without allocating, and treat a missing
  `bytes_acked` as unknown. A kernel older than 4.1 reports no count, which the
  client read as nothing acknowledged: a spare connection that failed after the
  server had received the request could be repeated on a fresh transport.
- Report a refused WebSocket early upgrade as a refusal when it lands as the
  client sets its first handshake deadline. It surfaced as `use of closed
  network connection`, so the client did not repeat the setup as it does for a
  refused early upgrade.
- Write the `UDP Tunnel closed` line of the client after both relays of the
  association stopped, so that its counters include the last datagrams.
- Write the start line of the client's latency diagnostics to `LOG_FILE`. It
  could go to the console instead, because the recorder started before the
  log moved to the file.
- Time the native UDP probes of the client by the answer to its route echo. On
  a server that proves the route first, the search for the limit of a path of
  0.5 s or more could end at 1200 bytes, and the datagrams longer than that
  went by the control connection.

### Documentation

- Anonymize operational node and client identifiers, retain reproducible
  measurements, and exclude local-only configuration from the published tree.
- Extended Discord voice acceptance remains open; setup benchmarks do not
  establish resolution of intermittent outgoing voice loss.
- Add a section on
  [runtime telemetry ownership](docs/guides/sdk.md#runtime-telemetry-ownership)
  to the SDK guide: how an embedding application registers the Go and process
  collectors and serves them with the S5Core metrics, and how servers sharing
  one telemetry report their gauges.
- Name `169.254.169.254` as the cloud metadata address in the configuration
  guide and in the code comment on private destinations; the text gave an
  address of the documentation range.

## [2.4.0-rc2] - 2026-10-04

- Recover native UDP limits after correlated size-probe loss using up to three
  bounded searches, optional authenticated generations and exact server
  acknowledgements. Wide healthy paths keep their existing probe budget and
  liveness cadence. Older peers retain one-shot limit negotiation.
- Reject stale, conflicting and out-of-range limit proposals. The client keeps
  its previous limit until the exact recovery proposal is acknowledged.
- Make README navigation English while preserving detailed Russian technical
  reports separately, and replace the remaining absolute local report link.
- Local validation: 943 tests passed, 7 skipped, all 12 build targets and binary
  smoke passed. Correlated-loss recovery passed 100 race-enabled model repeats.
  Windows runtime and prolonged Discord acceptance remain separate checks.

## [2.4.0-rc1] - 2026-10-04

### Fixed

- Use working TCP fallback for oversized UDP datagrams while the native path
  is unavailable or no longer heard. Retain the existing native size policy
  on a verified, healthy path.
- Reconfirm missing size probes before lowering the native UDP limit, so loss
  of the initial probe round does not immediately become a permanent size cap.
- Allow fast failed CONNECT attempts to release a slot for later DNS
  candidates, with at most 32 candidates, six attempts in flight and five
  additional backup sockets per CONNECT.
- Drop UDP responses that cannot fit the complete 16-bit SOCKS5 tunnel frame
  before writing any part, preserving the following frame.
- Compile the SIGTERM regression only on Unix; compile all Windows test
  packages in the quality pipeline.

### Added

- Passive UDP relay stage counters and fixed drop reasons, including native
  data/probe-ACK queue losses, DNS overload/failure and target socket write
  errors. Successful writes confirm local kernel acceptance, not remote delivery.
- Opt-in `UDP_DIAGNOSTICS_INTERVAL=5s` reports for incident recording, correlated
  between client and server by the existing connection ID. The default is `0`;
  native routing and liveness probe intervals are unchanged. See
  [temporary UDP diagnostics](docs/guides/configuration.md#temporary-udp-diagnostics).

### Validation scope

- The local quality gate passed 934 tests, race checks, Windows test compilation,
  12 release build targets, binary smoke and budgets
  ([evidence](docs/reports/data-udp-observability-2026-10-04/validation.json)).
- This candidate starts field acceptance. Intermittent outgoing Discord voice
  loss remains unexplained; an hour without a failure is not acceptance.
  Windows execution, ARM runtime and extended same-path WAN checks remain open.

## [2.3.0] - 2026-10-02

### Upgrade notes

- `s5core` now refuses destinations on the server's own machine and network:
  loopback, link-local (including a cloud's metadata service at
  `169.254.169.254`), private, carrier-grade NAT, multicast and unspecified
  addresses, the IPv4 address inside an IPv4-mapped or NAT64 (`64:ff9b::/96`)
  one, and the addresses of the server's own interfaces, for `CONNECT` and
  for UDP datagrams. The check is made on the address the
  destination resolves to, so a name pointing at `127.0.0.1` is refused too.
  A deployment whose clients reach an inner network on purpose must set
  `ALLOW_PRIVATE_DEST=true`
  ([configuration](docs/guides/configuration.md#private-destinations)). The
  SDK keeps its behaviour: `s5server.Config.DenyPrivateDest` is false unless
  the application sets it.

### Added

- Opt-in native UDP for SOCKS5 UDP associations: set `UDP_PORT` on a server
  with an obfs or ws listener and `UDP_NATIVE=true` on selected clients. The
  client verifies the UDP path
  with probes before using it and keeps probing it: after three unanswered
  probes, about 2 s, it moves the association to `0x83`. The server picks the
  way of its answers by what the client says, not by the way of its last
  datagram: a native datagram or a probe from a client that hears it moves
  them to native, the client's notice by TCP moves them back, and a datagram
  by `0x83` moves nothing. The client hears the server while the path is
  verified and either a packet of the server came within a second or fewer
  than two probes in a row are unanswered, so one lost probe, a jump of the
  round trip or the first datagram after a pause keeps the data native. It
  sends the notice as soon as it stops hearing the server, and it says it
  hears the server again with its first probe once the path answers, so an
  application that only listens gets its answers by the working way in both
  directions. The notice and the probes are placed by the client's datagram
  counter rather than by arrival: TCP and UDP deliver in either order, and a
  late notice no longer overrules a newer native datagram. The TCP stream of
  a native association has one writer on each side, with a queue of 1024
  datagrams and the notice ahead of it (a queue of 64 lost a quarter of a
  burst of game answers that went by TCP on a node with one vCPU,
  [burst stand](docs/benchmarks/udp-burst-2026-09-28.md#откат-на-tcp)), so a write that waits for the send
  buffer holds neither the probes nor the datagrams that go native; a
  datagram that waited longer than 250 ms is dropped, as UDP would drop it.
  It repeats the notice with every retry probe until the path is back: a
  native datagram sent just before the loss can reach the server after it and
  move the answers back to the dead path. The notice and the server's reply
  carry the counters of both sides, so more than 512 datagrams lost in a row,
  a second of a broken path above 512 Hz, no longer leave the association on
  `0x83` until it ends. The server answers probes through a queue, so a write
  that waits does not stop the reception of other sessions. An answer the server fails to send
  by native goes by TCP and leaves native in place; only an association
  whose native side is gone moves the answers. ICMP errors on the native
  socket do not end the probes. A path that is never verified is logged once,
  at Info, with the address the probes go to: behind a front on another
  host, as with WSS, that is the front's address. A 2.3 node without
  `UDP_PORT` answers with port 0 and carries the association by `0x83` on the
  same connection; only a server that predates the command, which refuses
  it, costs a second connection, by the same transport. The client remembers
  a server without native UDP for 10 minutes, by transport and address, and
  asks it for `0x83` directly: `WS_URL` and `SERVER_ADDR` may reach different
  nodes. A server whose
  rules refuse UDP answers as a 2.2 one does, so it is remembered only when
  the retry by `0x83` is accepted. The server moves its answers to
  a new client address only after two verified datagrams in a row from it,
  each the newest it has seen, so a copied or held-back datagram sent from
  elsewhere does not take them. On Linux a server with a
  wildcard `PROXY_LISTEN_IP` answers from the address the client wrote to,
  which moves by the same rule; on other systems set a specific one.
  `UDP_PORT=0` is a configuration error rather than a random port. The wire format and current test scope
  are in [the specification](docs/veil-spec.md#106-native-udp-команда-0x84).
- Native UDP keeps within the limit of the path. At the start of each
  association the client finds how long a datagram the path carries both
  ways, with 7-15 probes of chosen sizes (about 8 KB each way on a 1500-byte
  path), and tells the server; both ends then keep every native datagram,
  padding included, within that limit. On Linux the native sockets set DF and
  ignore the PMTU cache, so a datagram longer than the path is lost rather
  than fragmented, and a forged PTB does not lower the limit. A datagram
  longer than the limit is dropped both ways rather than sent by `0x83`, so a
  QUIC stack that searches for its packet size settles below the limit: on
  the narrow link bench quic-go sends 99.7-100% of its packets natively and
  uploads at 38-45 MB/s, against 1.1-1.6 MB/s when long packets went by
  `0x83`. The eighth long datagram dropped in one direction moves long
  datagrams to `0x83` for the rest of the association, with one Info line,
  so an application that keeps sending them still gets them through. On a
  1500-byte path the limit falls in 1392-1400 bytes on the wire rather than
  a constant 1400, so an application with a constant packet of 1357-1364
  bytes to an IPv4 address (1345-1352 to IPv6) goes by `0x83` after its
  eighth. A path under 1248 bytes on the wire does not carry the smallest
  QUIC packet to an IPv6 address, and the client says so in one Info line.
  A 2.3.0-rc1 server does not search, and the client keeps the limit of 1400
  bytes with it; a 2.3.0-rc1 client behind a narrow link loses server
  answers longer than the path, which used to arrive fragmented
  ([bench](docs/benchmarks/mtu-native-2026-09-26.md#после-м-2),
  [specification](docs/veil-spec.md#107-предел-размера-native)).
- Native UDP server metrics count accepted packets, drops by tag, replay and
  authentication, read errors of the shared socket, after which it keeps
  reading, and active associations with fixed label sets. The path of every
  datagram of a native association is counted as well, by direction and by
  why it went by TCP (too big for native, the answers on TCP, a failed
  native write), with the moves of the answers between the two and the
  datagrams the TCP stream dropped
  ([labels](docs/design/observability-policy.md)); the client logs its half
  of the same numbers when the association ends. The
  [local game-loss curve](docs/benchmarks/nativeudp-game-loss-2026-09-25.md)
  and UDP blackout checks passed. The isolated [one-hour WAN/ARM field runs](docs/benchmarks/data-2026-09-25/nativeudp-wan-hour-2026-09-25.json)
  had no disconnects; the final candidate's p99 exceeded its direct-path
  acceptance limit by 0.085 ms. This is not production deployment evidence.
- The end of every UDP association is visible on both sides. The server
  counts it in `s5core_udp_associations_ended_total{kind, reason}`: `kind` is
  `associate`, `tunnel` or `native`, `reason` is `client`, `reset`,
  `timeout`, `account`, `shutdown` or `error`, and all 18 series exist from
  the start ([labels](docs/design/observability-policy.md)). The client's
  closing `UDP Tunnel closed` line names who ended the association
  (`closed_by`: `application`, `tunnel` or `local`) with the datagrams and
  bytes it carried each way, and is written at Warn unless the application
  ended it or when one direction carried less than a hundredth of the other
  (`quiet`), so a client logging at Warn shows a game that lost its
  association. While an association carries traffic, the client also writes
  `UDP Tunnel running` once a minute with its totals so far: a client that is
  killed, as the Windows full tunnel stops it, used to lose the only line of
  its longest associations.
- Experimental `s5client` builds for MIPS routers (MT7621, MT7628 and
  similar): `s5client-linux-mipsle-softfloat` and
  `s5client-linux-mips-softfloat`. They have no FPU and no AES instructions,
  so the client takes ChaCha20-Poly1305 by itself and runs it in pure Go. The
  builds pass the client's tests under emulation and talk to an amd64 server,
  but speed, latency and CPU load have not been measured on MIPS hardware and
  are not guaranteed. No server setting is needed. How to pick the binary:
  [router guide](docs/guides/testing.md#s5client-on-a-router).
- `UDP_TUNNEL_TCP_TUNING` on the server and the client, on by default: the TCP
  socket of a `0x83` or `0x84` UDP tunnel, and no other, gets thin-stream linear
  timeouts and, on Linux 6.15 and later, a 20 ms floor for its retransmission
  timer. The cap of the timer is left to the kernel on purpose: Linux derives
  from it when a connection that keeps retransmitting is closed, and a lower
  cap closed tunnels during short outages. Each end tunes the direction it
  sends. An option the
  kernel does not have is skipped with one debug line, so an older kernel,
  as on most routers, keeps its UDP with the linear timeouts alone. `false`
  keeps the kernel's timer
  ([what it buys and what it costs](docs/benchmarks/game-tuning.md)).
- A session journal on the server, off by default: `SESSION_LOG=abnormal`
  writes one JSON line for each connection that ended badly, `all` for every
  one, to `SESSION_LOG_FILE` only, never to stdout. A line carries the
  account, the network of the target (/24 or /48 and the port, never a
  name; `SESSION_LOG_DST=none` leaves it out), the bytes, the duration, who
  ended it and the dial attempts, and never the address of the client. The
  file is rotated by size and age by the server itself, mode 0600
  ([policy](docs/design/observability-policy.md#журнал-сессий)). New
  metrics: `s5core_connections_ended_total`, `s5core_dial_outcomes_total`,
  `s5core_udp_egress_rotations_total`, `s5core_log_lines_total` and
  `s5core_log_dropped_total`, all with closed labels. A symbolic link, a
  directory or any other file that is not a regular one at the path of
  `SESSION_LOG_FILE` stops the server at startup: the file is opened with
  `O_NOFOLLOW` (on Windows, which has none, a check before opening refuses
  a link), so the journal is never appended to a file someone else chose
  and rotation never moves a directory into the archive. Connections and
  associations name how they ended in the same field, `end`, from one closed
  set; a UDP association also carries what each of its paths did (`native_up`,
  `native_down`, `path_moves`, `tunnel_drops`), and a connection that ended
  for silence (`server_timeout`, `reset`, `timeout`) carries five numbers of
  the kernel's state of its socket (`tcp_rtt_ms`, `tcp_unacked`,
  `tcp_retransmits`, `tcp_since_data_ms`, `tcp_since_ack_ms`, Linux), which
  tell a dead path of the client from an idle application. A minute counts its
  silent ends, and a burst of them across accounts is one rate-limited
  `silent_burst` warning in the service log. A minute in which the kernel
  dropped UDP datagrams for want of receive buffer writes `udp_rcvbuf_drops`
  with the count. `scripts/journal_report.py` turns the journal into a
  Markdown report and joins it with the log of the client by `conn`.
- `LOG_FILE` on the client: JSON in the file, `LOG_CONSOLE_LEVEL` (warn) on
  the console, a file of its own for each run with the last `LOG_KEEP` (40)
  in `archive/` next to it, and a note when the last run ended without its
  closing line. Every relayed TCP connection ends in one `TCP Tunnel closed`
  line with its bytes, duration and who ended it, and a busy minute in one
  summary line. The client and the server name a connection by the same
  `conn` id, derived from the session secret under its own HKDF label,
  `log-id` ([specification](docs/veil-spec.md)), so a line on one side finds
  its line on the other; nothing on the wire changes. `LOG_FILE` is opened
  under the same rule as `SESSION_LOG_FILE`: a path that is not a regular
  file is an error at startup.

### Changed

- OpenTelemetry SDK 1.46.0 (was 1.40.0), which fixes GO-2026-6505, the leak of
  an exporter endpoint into the logs; `govulncheck` reported it for the code
  of `s5core`. The names of the exported metrics are the same. Since 1.44 the
  SDK caps one instrument at 2000 series and folds the rest into
  `otel.metric.overflow`; every label of ours comes from a closed set, far
  below that. Only `cmd/s5core` imports the SDK, so an application that embeds
  `pkg/s5server` keeps the SDK and its limit of its own choosing.
- A CONNECT to one address no longer spends the whole `DIAL_TIMEOUT` on one
  socket. While every attempt is unanswered, the server opens another socket
  to the same address at 0.5, 1.5, 3, 5 and 7 s and keeps whichever connects
  first. A retransmission keeps the source port, so on a path that spreads
  flows over parallel links by their ports, a flow hashed onto a link that
  drops everything never connected. Measured on such a path from a node to
  the servers of a game, at the same time as a direct control from the same
  host: 62% of direct connects got through and 240 of 240 through this
  build, and a connect that met the hole waited 1.1 s on average and never
  7 s ([numbers](docs/field/nodes.md)). A destination that answers still
  gets one socket. A refusal of the first socket is reported at once. A
  refusal of a backup may come from a firewall or a balancer on that
  socket's own path, so it takes a second one, from another port, to end
  the dial: a closed port behind such a hole answers with a refusal from
  1.5 s, not with a timeout after `DIAL_TIMEOUT`. Any other failure of a
  backup, such as a local bind error, leaves the answer to the first
  socket. No socket is opened once the budget is spent or the server
  stops, and a connection that arrives after that is closed.
  The share of connects a backup saved shows in the dial phase of
  `s5core_connection_phase_seconds`: on the node with the hole, a build
  with backups at 1, 3 and 7 s saved 215 of the 1277 connects of a client in
  an evening, and 4 did not connect.
- The first backup socket of a dial is timed by the history of the
  destination's network instead of always at 0.5 s. The server remembers, per
  /24 (per /48 for IPv6), how long a first attempt took to connect on its own
  and under 0.5 s, and opens the first backup to that network at one and a
  half times that average, never before 100 ms (the minimum connection attempt
  delay of RFC 8305) and never after the default. A dial that a backup
  rescued, or a first attempt that connected on a retransmitted SYN, is not
  recorded: that is the hole's time, not the path's. Each address of a name
  is timed by the history of its own network. The table holds 1024 networks. On the node with
  the hole, dials longer than 0.5 s went from 8.4% (66 of 782) in a morning
  on rc4 to 1.1% (32 of 2896) in a day on this build, and the player's entry
  into a match from 13-14 s to 6-7 s ([numbers](docs/field/nodes.md)).
- A UDP association (`0x83`, `0x84`) whose socket to the targets has never
  heard an answer changes that socket: once at least two datagrams went out,
  the socket has been open for a second and nothing came back, the server
  opens a new socket, on a new port, and closes the old one, at most four
  times, checked every 250 ms. On the same path the port a socket draws can
  put every flow of the association on the link that drops everything, and a
  new socket is a new draw. After the first answer the socket is never
  changed: a new draw would move the flows that work into the hole. The
  first answer after a change is one Info line with the number of changes,
  each change a Debug line. In a day on that node 32 associations answered
  after one change, 23 of them in an evening of play. A probe that sends
  everything within its first second gets nothing from this, as nothing more
  goes out on the new socket: 40% of a game's region-list probes through
  that node stay unanswered with or without it.

- Cleanup of the server's logs and types. A server without `USERS_FILE`
  no longer writes `User store reloaded successfully` or
  `Failed to reload users` on `SIGHUP`: it has no file to re-read, and the
  failure line marked every reload of such a server as failed. The service
  lines of the server carry their time in UTC, as the session journal does,
  so lines of servers in different zones compare without conversion. The
  `Server stopped cleanly` line is gone: `Server stopped`
  (`event=process_stop`) takes its place with the uptime, the connections
  served and those still open. `veil.Role` is a `uint8` instead of an `int`, and
  `obfs.Role` is an alias of it; code that embeds the SDK and names the
  roles by `RoleClient` and `RoleServer` does not change.

- The client closes the tunnel of a `CONNECT` stream when nothing it sent on
  it has been acknowledged for `TUNNEL_DEAD_TIMEOUT` (default 45 s, `0` leaves
  the kernel's rule): `TCP_USER_TIMEOUT` on Linux, `TCP_MAXRTMS` on Windows
  (not measured there yet). A path that loses its state - a home router's NAT,
  a provider - swallows the segments of streams already open, the server
  closes them after `READ_TIMEOUT` and the client's kernel went on
  retransmitting for up to a quarter of an hour, so applications waited on
  sockets that could not deliver. The stream now ends with `closed_by=timeout`
  at WARN and the application reconnects. Raise it together with the server's
  `READ_TIMEOUT` if that was raised.

### Performance

- The server's `0x83` path no longer allocates per datagram, as the client's
  already did not: 4 allocations and 240 bytes per round trip went to 0 for an
  IP destination, 5 to 0 for a name. The datagram is read and sent through
  `netip`, the header is parsed into one address per association, and the
  rules are asked with one request per association
  ([measurements](docs/benchmarks/udp-over-tcp.md)).

### Fixed

- The client lost the successful reply to `CONNECT` when the end of the
  stream arrived together with it: a target that answers and closes at once
  sends the reply, its bytes and the FIN in one batch, and one `Read` of that
  batch is data and `io.EOF` together. The reply is now read by its format and
  nothing past it, and the application gets its bytes.
- A UDP association was recorded as a failed session (`outcome="fail"` of the
  `session` phase of `s5core_connection_phase_seconds`), because it ends with
  the client closing its connection, which for a connection is an error. An
  association the client closed is now `ok`; one that ended any other way is
  still `fail`.
- The JSON log wrote durations as a number of nanoseconds; it writes them as
  text (`1.5s`).
- Bursts of UDP answers overflowed the receive buffer of the server's
  sockets. The kernel gives a UDP socket `net.core.rmem_default`, 212 992
  bytes on every node measured, which holds about 90 game datagrams, and a
  game server sends a wave of some 450 within 5-10 ms: a server late to read
  by a few milliseconds lost 250-440 of every burst, 5% of a match on a clean
  path. On a stand with the same burst, a node with one vCPU lost 17-22% of
  every burst before and none after
  ([burst stand](docs/benchmarks/udp-burst-2026-09-28.md)).
  Every relay UDP socket of the server and the client now asks for 2 MiB, and
  both log at startup what the kernel gave, at Warn when `net.core.rmem_max`
  caps it. Without `CAP_NET_ADMIN`, as in the Docker image, the ceiling is a
  host setting, and compose `sysctls` cannot set it
  ([Docker guide](docs/guides/docker.md#game-udp-loses-answers-in-bursts)).
  The datagrams the kernel drops on a full buffer are counted in
  `s5core_udp_receive_buffer_drops_total`, from the server's network
  namespace: the host's counter does not see a container's drops.
- A CONNECT to a name with several addresses, none of which connected, was
  answered by whichever address failed first, and at the end of
  `DIAL_TIMEOUT` by the address started last, whatever the others had met:
  a refusal of the first address could turn into a timeout, and the same
  destination could get a different reply code from one attempt to the
  next. The first address in the resolver's order now names the failure, as
  in `net.Dialer`, unless it only says this host has no route for its
  family, and an address still unanswered at the end of the budget is
  reported as a timeout. A dial ended by the server's stop or by the
  context of an embedding application is reported as cancelled, not as the
  refusal an address met before it.
- The client's test servers accepted AES only. On a processor without AES
  instructions the client picks ChaCha, so three tests failed or hung there
  while passing in CI. They now accept both ciphers like a real server, and a
  new test connects with each one, so the gap shows up on AES hardware too.
- A relay half that ended cleanly after the other half had failed tried to
  move the session from `closed` to `half_closed`. The state table refused the
  move and counted it in `s5core_session_transitions_total{illegal="true"}`.
  A benchmark hour caught one such refusal among idle connections cut by
  `READ_TIMEOUT`. Nothing changed on the wire, because the connection was
  already closed, but the counter reported a driver bug that was real.
- A UDP datagram whose SOCKS5 header named a zero-length name was sent to the
  unspecified address, which the kernel delivers to the server itself. It is
  now dropped. Under `ALLOWED_DEST_FQDN` the rules already refused it.
- A WebSocket frame band narrower than two 64-byte pieces (`WS_MAX_FRAME`
  under 128, or the same band pushed in `TRANSPORT_ADVICE`) passed the
  configuration checks and panicked the shaper on the first write over 128
  bytes: the pieces were held to 64 bytes regardless, and the last one came
  out negative. On the server the panic took the whole process down. Such a
  band now cuts to pieces of at least half its maximum; the default band
  shapes exactly as before. Found by `FuzzShaperPlan`.
- JA4 in `internal/stealth` now follows its specification for an ALPN whose
  first or last byte is not a letter or a digit: the first and last character
  of the value's hex (`0xAB 0xCD` is `ad`), where it took the high nibble of
  both ends and let any printable byte through, so an ALPN such as `_x` put a
  `_` into JA4_a. Browser profiles, whose ALPN is `h2`, are unaffected.
- `LOG_LEVEL_FILE` is read with a 4 KiB bound, as `TRANSPORT_ADVICE_FILE`
  already was: the reload runs on the signal goroutine, and a path that never
  ends, such as `/dev/zero`, stopped every later `SIGHUP` from being handled.
- `scripts/s5vpn-win.ps1` passed tun2socks its flags with one dash.
  tun2socks 2.7.0 parses them with pflag, reads `-interface` as a bundle of
  short flags and exits with its usage, so the script waited 12 s and said
  only that no adapter appeared. The flags now have two dashes, which the
  earlier versions accept too, and `s5client` or tun2socks exiting right
  after start is reported at once, with the end of its log.
- The Linux amd64 binaries attached to a release were linked dynamically and
  needed glibc 2.34 or newer, in 2.2.0 and in the 2.3.0 release candidates:
  the release job builds that one target natively, where cgo is on by
  default. The other targets, the Docker image and the builds tested in the
  field were static already. The job now builds every target with
  `CGO_ENABLED=0` and `-trimpath` and fails if a binary comes out with cgo,
  and `scripts/pre-commit.sh` builds the targets the same way.

### Tooling

- Release builds use Go 1.26.8 and the check job golangci-lint v2.14.0.
  `scripts/pre-commit.sh` fails when the Go version differs between `go.mod`,
  the two workflows, the Dockerfile and the script itself.
- `scripts/smoke` starts the real `s5core` and `s5client` built by
  `scripts/pre-commit.sh` with the release flags, moves a 4 MiB download and
  a 1 MiB upload through them over SOCKS5 and echoes UDP datagrams through an
  association that must go native. It then reads the server's metrics and the
  logs of both processes: the stamped version, the client counted by build, no
  rejected handshake besides the ordinary disconnect bucket, no WARN or ERROR,
  and both processes exit on SIGTERM.
- `scripts/metrics` turns the test run, the cover profile and the release
  binaries into `summary.md` (shown on the job page in CI) and
  `metrics.json`, and checks them against `scripts/budgets.txt`: a floor of
  coverage in total and for the packages the protocol lives in, and a size
  ceiling for each of the 12 release binaries. A broken budget fails CI.
- CI builds the multi-arch image on every pull request without pushing it,
  cancels superseded runs of a pull request and gives its jobs a time limit.
  Workflows are read-only unless a job asks for more. The release workflow has
  a dry run (`workflow_dispatch`: the same checks, the image and the binaries,
  nothing pushed or published) and publishes `SHA256SUMS` with the binaries.
  Dependabot proposes updates of the actions monthly.
- `scripts/pre-commit.sh` builds every target listed in the release workflow,
  reading them from `.github/workflows/release.yml`, so a build that breaks on
  one of them fails before a tag instead of in the release job.
- `scripts/matrix` has a game session scenario, `game/64hz-200b`: one hour of
  64 Hz UDP with a direct stream running at the same time as control. It runs
  only when named. Plain SOCKS5 now runs in WAN mode too (real UDP through
  `0x03`, behind the stand's IP filter), and the report names each illegal
  session transition instead of only counting them.
- Under netem, plain SOCKS5 is shaped on the generator's address, so UDP
  ASSOCIATE datagrams cross the lossy leg as well as TCP; before, only the
  control connection did. Plans can ask for bursty loss: `loss_outage_ms`
  drops everything for spells in time, `loss_burst` is netem's per-packet
  Gilbert-Elliott model, fit only for a constant-rate stream (a TCP sender
  backing off sends little and stretches its burst to seconds). netem series
  with the same `group` run as one unpinned batch per round, and
  `plans/game-loss.toml` measures a game session under 0-5% loss and outages
  for native UDP against `0x83` ([results](docs/benchmarks/game-loss.md)).
- Coverage-guided fuzz targets on every parser of untrusted input, each with
  an invariant beyond "does not panic": SOCKS5 addresses and UDP headers, the
  `0x83` frames and the client's reading of the reply, hello and advice, the
  obfs opening and frames (delivered whole under any split of the stream,
  tampering never delivers more than a prefix), `veil` schemes, PHC strings,
  the accounts file, `TRANSPORT_ADVICE`, the version label fence, the wss cut
  plan and the `ClientHello` parser. `scripts/fuzz.sh` runs them in parallel
  with a time budget per target; a failing input stays in `testdata/fuzz/`
  and becomes a regression test for plain `go test`.
- `scripts/matrix` networks take `delay_jitter_ms` and delay spikes
  (`delay_spike_ms`, `delay_spike_len_ms`, `delay_spike_pct`), outages and
  spikes follow one schedule per network and round so that every variant of
  a round meets the same ones, and `run.json` carries the tunnel's `TCP_INFO`
  from both ends (retransmissions, DSACK, segments in flight, the RTO of the
  connection that carried the traffic). `cmd/udpshape` measures which UDP
  datagram shapes cross a path, each direction on its own
  ([results](docs/field/udp-shapes.md)).
- `scripts/matrix/mtu_stand.py` with its helper `mtuprobe` is a narrow link
  stand without root: four network namespaces in `unshare -Urnm`, the narrow
  link between two routers so that a large packet always meets one that can
  answer PTB, and PTB either passing or dropped by nft. It measures native
  UDP against direct UDP by size, with the fragments, reassemblies and PTB of
  every namespace, quic-go through native, and bulk TCP through a black hole
  at `tcp_mtu_probing` 0, 1 and 2
  ([results](docs/benchmarks/mtu-native-2026-09-26.md)).
- `scripts/matrix` networks take a narrow uplink with its queue
  (`uplink_mbit`, `queue_kb`, `queue` of `fifo` or `fq_codel`) and a wake-up
  delay for the first packets after a pause (`wake_delay_ms`), with game
  scenarios for each: `game/64hz-200b-upload` runs a bulk upload through the
  same client next to the game, `game/64hz-200b-wake` pauses the flow for
  15 s. A cell can poll the server's metrics and count the packets of every
  tunnel connection and of native UDP on its leg
  ([results](docs/benchmarks/degradation-2026-09-26.md)).
- `scripts/matrix` has game scenarios with datagrams near the native UDP
  limit, `game/64hz-1001b`, `-1300b`, `-1364b` and `-1400b`
  ([field results](docs/field/nodes.md)). The WAN stand dates its
  certificate an hour back, so a client clock a few seconds behind the server
  no longer fails the first connections of a wss cell.
- `scripts/udp_burst_stand.py` replays the burst of a game server (a wave of
  450 datagrams within 5 ms, then a tail) through native UDP, `0x83` or plain
  `0x03` in a network namespace, and names the socket that dropped each lost
  datagram. `--server-user` runs the server without capabilities, as in the
  Docker image, and `--cut-native` cuts the native path in the middle of the
  run, so the answers go by the TCP queue
  ([results](docs/benchmarks/udp-burst-2026-09-28.md)).
- The em dash check of `scripts/pre-commit.sh` skips files that git ignores,
  which CI does not have.
- Three timing tests no longer fail under the load of a full `-race` run in
  the CI container: the test of the hub's resync limit took the time between
  two resyncs to be under the limit, the test of the constant-time member
  lookup measured the two sizes while the load of other packages changed
  between them, and the test of a stream longer than `READ_TIMEOUT` gave the
  33 s stream 40 s, which a CPU quota stretched past.
- The client tests that start a tunnel server no longer fail when a port
  found free is taken before the server listens on it, or when a CPU quota
  stretches the start past 2 s: the helper waits for each listener of the
  server, reports the error of a start that ended early, and starts the
  server again on new ports after `EADDRINUSE`.
- Every client test that runs a UDP association handler ends it with the
  test. A handler still running after its test wrote its closing line into
  the logs the next test captured, and a test that counts closing lines
  failed on it in the release checks of v2.3.0-rc4. The test of a quiet
  direction reads each answer before it writes the next: the 300 written at
  once overflowed the application's socket under `GOMAXPROCS=1`.

## [2.2.0] - 2026-09-24

### Upgrade notes

- The wire format does not change for a fleet already on 2.x: a 2.2 client
  talks to 2.0 and 2.1 servers, and a 2.2 server accepts 2.0 and 2.1 clients,
  including those configured with `OBFS_PROLOGUE=raw`.
- A client configuration with `OBFS_FORMAT=legacy` or `OBFS_PROLOGUE=raw`
  now fails at startup with a message naming the fix: remove the variable.
  `OBFS_FORMAT_REPROBE` is ignored.
- A 2.2 client cannot reach a 1.x server. Move such a fleet through 2.1
  first ([migration](docs/field/migration.md), 4.2).
- SDK: the `pkg/obfs/legacy` package is gone.

### Removed

- The previous obfuscation format (`pkg/obfs/legacy`) and the client's
  `OBFS_FORMAT=legacy` and `OBFS_FORMAT_REPROBE`. No 2.x server accepts that
  format. `OBFS_FORMAT=auto` and `v1` keep working and mean the same thing;
  `legacy` is now a startup error that says what to set instead. A fleet
  still on 1.x moves through 2.1 ([migration](docs/field/migration.md), 4.2).
- The client's `OBFS_PROLOGUE=raw`: every 2.x server reads the printable
  opening, and a filtering path blocks the raw one. Servers still accept
  both encodings from 2.0 and 2.1 clients.

### Performance

- Bound the obfs relay's scheduling point by time: at most one
  `runtime.Gosched()` per 100 microseconds per direction, and only after a
  batch longer than one frame. Removing the yield entirely raised mixed-load
  p99 by 4.7-66 times in the process benchmark. Against yielding after every
  batch, the bound takes 13-21% off bulk CPU per GiB and leaves mixed-load p99
  where it was; against no yield at all it costs 7-27% of bulk CPU per GiB
  ([measurements](docs/benchmarks/yield.md)). On the ARM router one batch
  takes longer than the interval, so there the bound behaves like yielding
  after every batch: the same CPU, and 16-31% lower mixed-load p99 than no
  yield.
- Size the WebSocket write buffer on both ends to the shaper's
  `WS_MAX_FRAME` (never below 4096). With `WS_MAX_FRAME` above 4096, every
  larger frame used to leave as a full 4096-byte buffer plus a remainder,
  which gave the stream one constant-length record.
- Take the client's relay buffers from a pool instead of allocating
  32 KiB per direction per tunnel.
- Compute each obfs frame's length mask once. A coalescing read unmasked
  every buffered frame twice, once to see that it is whole and once to
  parse it.
- Dial a single resolved address inline, without a goroutine, channel or
  timer. A derived dial deadline no longer parks one goroutine per attempt.
- Encode SOCKS5 addresses with one function (`socks5.AppendAddr`) for
  replies, UDP headers and the client's UDP associate reply.

### Fixed

- The client's UDP associate no longer lets a datagram without a SOCKS5 UDP
  header decide where answers go. The answer port follows the application's
  last datagram, and a late reply from a UDP reflector to a reused port used
  to take it: the association's answers went to the reflector, the server
  logged `invalid udp-tcpmux header`, and the application saw a timeout
  ([matrix run](docs/benchmarks/matrix-2026-09-22/README.md)).
- The client no longer logs a warning per answer still in the tunnel when a
  UDP association closes, and a connection that closes before the SOCKS5
  greeting (a port check) is logged at debug level instead of as an error.
- When one address family fails with "network unreachable" and the other
  meets a real error, the client now gets the real error.
- `isTimeout` in the UDP associate path now recognises wrapped timeouts.
- A failed reply write after a rule rejection is classified as a
  connection failure, like other reply writes.

### Documentation

- TLS session resumption: browser fingerprints never resume, so the session
  cache only affects clients without `TLS_FINGERPRINT`. Those clients present
  the same PSK identity on parallel connections, so a passive observer can
  link the connections. Tests record this behaviour
  (`pkg/transport/ws/session_cache_test.go`).
- WAN comparison of 2.2 against 2.1.0 on a third node (RTT 51 ms, router
  client): connection setup matches to the millisecond, zero errors in all
  cells, equal CPU and RSS, and the one upload flag from three rounds did not
  hold on eight (19.0 against 19.0 MB/s). Every number has a control without
  the tunnel ([field notes](docs/field/nodes.md)).
- Measurements behind the relay's scheduling bound
  ([yield](docs/benchmarks/yield.md)), the protocol matrix of 2026-09-22 and
  the version comparison of 2026-09-23 (`docs/benchmarks/`).

### Tooling

- `scripts/matrix`: one benchmark pipeline for comparing builds from git refs
  and the working tree against a run without the proxy. A TOML plan covers
  TCP, HTTP, HTTPS, HTTP/2, HTTP/3, UDP and soak over loopback, netem or a
  real WAN path. Each cell runs in its own unprivileged network namespace
  under three timeout levels (operation, scenario, cell), and hung, stalled
  and crashed cells are recorded as such instead of stopping the run. Runs
  resume after a failure, and the HTML report gives a paired verdict per
  round. The WAN mode runs the server as transient systemd units behind an IP
  filter and cleans up after itself
  ([README](scripts/matrix/README.md)).

## [2.1.0] - 2026-09-22

### Docker and installation

- Simplify server/client env templates and add `scripts/init-env.sh HOST:PORT`
  to generate matching credentials with owner-only file permissions, without
  overwriting an existing configuration.
- Change Docker defaults to SOCKS5 `28173`, obfs `28479` and metrics `8789`.
  Plain SOCKS5 and metrics remain published on host loopback. Explicit env
  values override these defaults. Standalone binary defaults are unchanged.
- Enable obfs in the quick-start template; remove shared example credentials.
- Add log rotation, a read-only container root, reduced privileges and a
  30-second shutdown grace period. Keep pull-based updates using `latest`.
- Cache Go dependencies and compilation, and cross-compile amd64/arm64 images
  without QEMU in the build stage.
- Shorten the README and move configuration, SDK, transport and operational
  details into focused guides. Document inherited components in Credits and
  third-party notices.

**Existing Docker installations:** if your `.env` previously omitted port
settings, add the values below before updating to preserve the old endpoints:

```dotenv
PROXY_PORT=1080
OBFS_PORT=1443
METRICS_PORT=8080
```

Otherwise update the firewall, client destination and monitoring configuration
for the new ports. Keep existing credentials; do not rerun initialization over
a working configuration. See the [Docker guide](docs/guides/docker.md).

### Performance

- Drain complete, already-buffered obfs frames in one read without waiting for
  more network data. Yield outside read/write locks after large batches to
  preserve interactive latency during bulk transfers. The wire format, cipher,
  padding and shaping are unchanged.
- Give the WebSocket upgrader an explicit 4096-byte payload buffer, reducing
  allocations on a representative 22752-byte batch from 8 to 6. The measured
  cost is about 768 additional retained heap bytes per idle WS pair and
  4.80 KiB additional allocation when creating a pair, without TLS/obfs.
- Compile domain routes once into exact and label-boundary suffix maps.
  With 10000 rules, lookup decreased from about 728 microseconds to 77
  nanoseconds; a separate process test confirmed lower CONNECT latency.
- Add explicit `PROXY_AUTH_MODE=member-only` and `password-fallback` modes.
  Member-only saves one greeting RTT for applicable new tunnels, keeps
  authentication required, and fails closed on incompatible configuration.
- Reuse bounded TLS session caches per immutable client configuration, with
  separate Go TLS and uTLS caches and preserved certificate/pin validation.
  `WS_TLS_SESSION_CACHE=false` disables reuse. Browser fingerprints without
  a resumption extension retain full handshakes.

Desktop process A/B measurements of complete 8 MiB HTTPS responses showed
obfs throughput gains of 145-206% across download/upload and new/reused
connections, and WSS gains of 26-28%. Obfs download CPU/GiB decreased by
37-40%; WSS download CPU/GiB increased by 3-13%. These are laboratory
results, not WAN guarantees. Real ARM execution and a 10200-request-per-case
obfs tail-latency comparison passed the specified latency threshold.
The [implementation report](docs/reports/performance-implementation-2026-09-22.md)
records samples, tradeoffs, rejected experiments and remaining release gates.
DNS caching and PGO were evaluated but not enabled without demonstrated benefit.

### Fixed

- Keep active HTTPS downloads alive by refreshing the pending stream read
  deadline on successful outbound writes. Blocked writes and incomplete obfs
  frames retain independent, bounded deadlines.
- Schedule suppressed keepalives from the latest activity instead of adding a
  second full interval; stop service frames on write half-close.
- Try validated DNS address candidates within one shared budget, with at most
  two concurrent attempts and a two-second minimum per-attempt allowance
  capped by the remaining time. Preserve custom resolver and rewriter policy.
- Bound WSS DNS/TCP/TLS/HTTP Upgrade by the caller's context, interrupt canceled
  upgrades, and include transport dialing in the tunnel handshake budget.
- Preserve data returned with a transport error and keep terminal obfs read
  failures sticky. Validate the SOCKS greeting response version.

The [HTTPS remediation report](docs/reports/socks5-https-remediation-2026-09-21.md)
documents H01-H05 and the subsequent R01 address-budget correction.

### Diagnostics and validation

- Add `httpsprobe` with actual HTTP response timing, complete-body verification,
  upload support and new/reused HTTP/1.1/2 connections; expose DNS as a separate
  server phase instead of conflating TCP first-byte timing with HTTP TTFB.
- Add opt-in process ABBA benchmarks, CPU/RSS accounting, isolated netem,
  mixed traffic and long-stream checks. Diagnostic builds write local profiles
  without publishing a pprof HTTP endpoint.
- Validate old/new client-server combinations, authentication modes, uTLS
  profiles, 4/16/64 request concurrency, UDP under simulated loss, full race
  checks and both release binaries across all five supported platform targets.

See the [validation guide](docs/benchmarks/performance-validation.md) for reproduction.
Publication of these changes is not a production deployment: representative
WAN/VPS acceptance, peak-load budgets and a limited canary remain outstanding.

## [2.0.0] - 2026-09-21

A major release: the obfuscated wire format changed and the pre-2.0 one is no
longer accepted by the server. Configuration and metrics did not break - every
environment variable and every metric of 1.4.x still exists and still means the
same thing - but **a 1.4.x client cannot connect to a 2.0 server**.

### Upgrade order - clients first

1. **Clients.** A 2.0 client with `OBFS_FORMAT=auto` (the default) speaks to
   both a 1.4.x server and a 2.0 server, falling back on its own.
2. **Servers.** Once a server is upgraded, clients on `auto` stop falling back:
   their next probe of the current format succeeds, at the latest after
   `OBFS_FORMAT_REPROBE`.
3. **Pin the format.** Set `OBFS_FORMAT=v1` on clients, or wait for the release
   that drops the old one.

Watch `s5core_client_connections_total{client_version}` to see when the last
1.4.x client is gone. The reverse order - servers first - leaves 1.4.x clients
with no connectivity, and no server setting fixes that.

Details and the removal schedule: `docs/field/migration.md`.

### Breaking

- **Wire format.** Frames are now `[MaskedLen 2B][AEAD(kind|len|payload|pad)]`
  behind a 32-byte prologue, with per-session, per-direction keys derived with
  HKDF-SHA256 and a frame counter as the nonce. The 1.4.x format (4-byte length,
  random nonce, AES-GCM straight on the PSK) survives only in the client, under
  `OBFS_FORMAT=legacy`; the server refuses it. Specification:
  `docs/veil-spec.md`.
- **A non-zero `FRAG` in a SOCKS5 UDP header is refused** instead of being
  forwarded. There is no fragment reassembly, and forwarding a piece of a
  datagram hands the target part of a message as if it were the whole one.
  Clients that put garbage in that byte now see their datagrams dropped, which
  surfaces as a timeout in the application rather than a corrupted answer.
- **`users.json` is validated strictly at load.** A password hash that cannot be
  parsed, or a role that is not `user`, `operator` or `admin`, rejects the whole
  file - at startup or on the `SIGHUP` that brought it. Argon2id panics on some
  parameter sets rather than returning an error, and a negative memory cost used
  to turn into a terabyte-sized allocation.
- **Accounts without `tunnel_key` are migrated on load**: each gets 32 random
  bytes and the file is rewritten, with a warning naming the accounts but never
  the keys. `SIGHUP` migrates in memory only and does not touch the file.

### Added

- **`pkg/veil`** - first-frame authentication and key derivation as a
  replaceable scheme. `Symmetric` (bare random salt), `Clocked` (salt plus an
  HMAC over the hour epoch, the default, tolerating about two hours of clock
  skew) and `Roster` (eight of the random bytes carry a member identity, so two
  members sharing a PSK cannot read each other's traffic). A member lookup is
  one map read: 1240 ns with 8 members, 1231 ns with 262 144.
- **Cipher agility.** The client picks AES-256-GCM where the CPU has hardware
  AES and ChaCha20-Poly1305 where it does not; the server accepts both and
  learns the choice from the prologue MAC. Key, nonce and tag sizes match, so
  the frame shape does not change.
- **Printable prologue** (`OBFS_PROLOGUE=printable`, the default). The opening
  goes on the wire base64-encoded with a padding length derived from the session
  secret, so it is printable and its boundary is not at a fixed offset. On a
  filtering path this took first-packet refusals from 45 out of 48 to 0 out of
  78.
- **WebSocket/TLS transport** (`pkg/transport/ws`) with frame shaping: every
  write is split into at least two frames at variable cut points, so an
  obfuscated frame length does not reach the wire as a TLS record length.
- **TLS decoy listener** (`pkg/transport/tlsdecoy`). One socket serves the
  tunnel on `WS_PATH` and a decoy everywhere else - a built-in static page, or,
  with `WS_DECOY_UPSTREAM`, a reverse proxy to a real site. An unauthenticated
  request gets the upstream's status, headers and body, including its 404.
- **Half-close as a frame** (`kindFIN`), identical on TCP and WebSocket, plus
  keepalive frames whose padding tracks recent data frames and whose interval is
  redrawn from `[KEEPALIVE_MIN, KEEPALIVE_MAX]`.
- **Replay protection** (`OBFS_REPLAY_WINDOW`): a ring of recent prologues,
  shared by all obfuscated listeners. The refusal is issued after the first
  frame is decrypted, not when the prologue is parsed, so a replay is not faster
  to refuse than a wrong PSK.
- **Refusals cost the same as noise.** A refused obfuscated connection is not
  reset: the server reads and discards bytes until the handshake budget expires,
  so a wrong PSK, a replay and plain garbage all take the same time to close.
- **Explicit connection state** (`internal/session`): three orthogonal regions
  (protocol, frames, account) with their own transition tables. Deadlines are
  asked of the session rather than set by a mode, and a quota that runs out
  half-closes the connection in flight instead of at the next one.
- **Roles and tunnel keys.** `role` in `users.json` (`user`/`operator`/`admin`)
  with a closed permission table; `tunnel_key` identifies an account before the
  SOCKS5 handshake, in constant time and without a password. In the SDK,
  permissions are checked on `Server.As(username)`, not on `*Server`.
- **Transport advice** (`TRANSPORT_ADVICE`, `TRANSPORT_ADVICE_FILE`): the server
  recommends a transport inside the tunnel and the client applies it to the next
  connection - no binary replacement, no extra round trip. The file wins over
  the variable and is re-read on `SIGHUP`, because the environment of a running
  process cannot be changed from outside.
- **TLS fingerprint control** (`TLS_FINGERPRINT`, uTLS) and **certificate
  pinning** (`WS_PIN_SHA256`).
- **Observability**: `s5core_session_transitions_total`, `s5core_sessions`,
  `s5core_client_connections_total{client_version,transport}`,
  `s5core_obfs_handshake_failures_total`, `s5core_obfs_clock_skew_total`,
  `s5core_connection_phase_seconds`, `s5core_connections_rejected_total`,
  `s5core_auth_verifications_total`, `s5core_build_info` and others. No 1.4.x
  metric was removed or renamed. Label sets are closed in code, with one
  documented exception (`client_version`), fenced to 32 named builds.
- **Measurement tools**: `cmd/fpprobe` (what the path does to a first packet,
  judged by `bytes_acked` from `TCP_INFO`), `cmd/fpcollect` (JA3/JA4 receiver),
  `cmd/connlat` (round trips per connection setup), `cmd/idleprobe`,
  `cmd/udpprobe`, `cmd/wirebench`, `cmd/stealthcheck`, `scripts/leak_matrix.py`.
- **Documentation** reorganised by the question each document answers:
  `docs/veil-spec.md` (the wire format, the single source of truth, read from
  disk by tests), `docs/design/`, `docs/benchmarks/`, `docs/field/`,
  `docs/gates/`. New in this release: `docs/field/mihomo.md`, a guide to running
  the client as the exit node of a proxy core that knows nothing about s5core.

### Changed

- **One authentication mechanism.** `PROXY_USER`/`PROXY_PASSWORD` no longer live
  in a separate password map: the user store is always created when
  authentication is required, just without a file. Argon2id, quotas, expiry and
  roles now apply to every deployment, not only to the ones with `USERS_FILE`.
- **Passwords are Argon2id** (`internal/passwordhash`); plaintext is accepted
  only to be migrated on the first successful login, and the migration hashes
  with the lock released.
- **UDP Associate holds two sockets per association**: the one announced to the
  client talks only to the client, and a second one talks to targets.
- **DNS resolution fits inside a single datagram's budget** on UDP paths, and
  shares one deadline with the dial on the CONNECT path.
- **`Server.Stop` ordering**: cancel, close listeners, wait, and only then flush
  traffic counters - the relay hands over its last batch when a half finishes.
- **CI and release** run the same script (`scripts/pre-commit.sh`) in the same
  container, so a local run and CI give one verdict. Nothing is published before
  the checks pass.

### Fixed

Thirty-four confirmed defects, each closed with a regression test that was
verified by reverting the fix. The full list lived in `docs/fix-plan.md`; the
audit that found nineteen of them is `docs/reports/code-quality-audit-2026-09-20.md`.

Highlights:

- Removing an account did not revoke its tunnel key (F01).
- An allowed address in a UDP request opened access to denied destinations (F02).
- UDP traffic bypassed quotas, expiry and accounting (F03).
- An active `0x83` tunnel could block shutdown (F04).
- An unauthenticated WebSocket message was not bounded in memory (F05).
- A cold Argon2id path allowed unbounded distinct verifications (F06).
- An admin handle kept its rights after the role was lowered or the account
  removed (F07); `operator` could read every account's keys (F08).
- The release workflow could not build the Windows binaries, and published the
  image before the build failed (F09).
- A bad initial `ALLOWED_IPS` disabled access control instead of failing (F10).
- The client accepted a truncated reply to the UDP tunnel command and then read
  the rest of it as frame lengths (F14).
- Incomplete PHC validation could panic or exhaust memory (F15).
- A `WS_PATH` the validator accepted could crash startup (F16).
- A partial startup failure left already-started listeners running (F17).
- `SIGHUP` re-read the transport advice from a source that cannot change (F19).
- A certificate pin was not checked on a resumed TLS session, because
  `VerifyPeerCertificate` is not called there; pinning moved to
  `VerifyConnection` and is chained onto the caller's own check (gosec G123).
- Three unchecked type assertions on the UDP paths turned a caller that is not a
  socket into a panic mid-association instead of a refusal at its start.

### Security

- Timing of refusals is uniform across wrong PSK, replay and garbage.
- Tunnel keys are never written to logs.
- Metrics bind to localhost by default.
- `govulncheck` and `golangci-lint` run in CI on every commit.

## [1.4.4] - 2026-03-05

Last release of the 1.x line. See the field report in
`docs/reports/v1.4.4-field-run.md`.

[Unreleased]: https://github.com/mazixs/S5Core/compare/v2.4.0...HEAD
[2.4.0]: https://github.com/mazixs/S5Core/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/mazixs/S5Core/releases/tag/v2.3.0
[2.2.0]: https://github.com/mazixs/S5Core/releases/tag/v2.2.0
[2.1.0]: https://github.com/mazixs/S5Core/releases/tag/v2.1.0
[2.0.0]: https://github.com/mazixs/S5Core/releases/tag/v2.0.0
[1.4.4]: https://github.com/mazixs/S5Core/releases/tag/v1.4.4
