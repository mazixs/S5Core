# Architecture

S5Core provides a server and a Go SDK. It also ships an optional local SOCKS5
adapter for applications that do not implement obfs/WSS themselves:

| Binary | Role | Description |
|--------|------|-------------|
| `s5core` | **Server** | SOCKS5 proxy with optional obfuscation layer. Deployed on the remote server. |
| `s5client` | **Optional adapter** | Local SOCKS5 proxy that wraps traffic in an obfuscation tunnel. Runs on the user's machine. |

### Without Obfuscation (Standard Mode)
```
TCP: App → s5core:1080 (plain SOCKS5) → Internet
UDP: App → s5core:1080 (UDP Associate) → s5core (UDP relay) → Internet
```

> **The UDP relay uses two sockets per association.** The port `s5core` hands
> back in its `UDP ASSOCIATE` reply speaks to the client and to nobody else:
> a datagram arriving there from any other address is dropped, not forwarded.
> Targets are reached from a second socket on its own port. With one socket
> for both sides the relay had to guess from
> the source address whether a datagram was a command or a reply, so any host
> that found the advertised port could have its datagrams delivered to the
> client, and a client asking for a service on its own address got the replies
> parsed as commands.

Both UDP modes resolve domain destinations outside the packet reader. Each
association coalesces pending requests for the same name, keeps at most four
lookups and 64 queued domain packets, and reuses up to 256 successful results
for 30 seconds. The resolver interface supplies no DNS TTL; this is a local
reuse interval. A full DNS queue drops domain packets. IP packets keep their
direct send path and do not compete for that queue. Closing the association
cancels its lookups; destination rules are checked before resolution.

> **A fragmented datagram is dropped, on both UDP paths.** `FRAG` other than
> zero says the datagram is one piece of a larger one, and nothing here puts
> the pieces back together, so RFC 1928 section 7 says to drop it. This used
> to forward the piece instead, on the grounds that some clients write
> something other than zero there - which handed the target part of a message
> as though it were all of it. A DNS query cut in two is not a shorter query.
> If an application really does set `FRAG`, its datagrams now time out at the
> application instead of being answered wrongly by the destination.

### With Obfuscation (Dual-Port Mode)

Example using the optional `s5client` adapter. A compatible client can implement
the encrypted transport directly, without a local SOCKS5 listener.

```
TCP: App → s5client:1080 → [encrypted tunnel] → s5core:OBFS_PORT → Internet
UDP: App → s5client:1080 → [UDP-over-TCP mux] → s5core:OBFS_PORT → Internet   ← no UDP leaks!
```

> **Important:** When obfuscation is enabled, the server listens on **two ports simultaneously**:
> - `PROXY_PORT` (default `1080`) - plain SOCKS5 for direct/local connections
> - `OBFS_PORT` (default `1443`) - obfuscated connections from compatible clients, including `s5client`
>
> **Pick `OBFS_PORT` yourself, outside the 443 family.** On 443, 8443 and 1443
> a middlebox expects a TLS ClientHello: a version byte, a length, a session
> id, a server name. This transport sends 32-bit length prefixes and
> high-entropy bytes from the first one, so the very port that is supposed to
> look ordinary is where the traffic stands out most. An unremarkable high
> port (say `27015`) draws no such expectation. If you want the tunnel on 443,
> use the WebSocket transport (`WS_ENABLED`), which speaks real TLS and serves
> a decoy site to everyone else.

### Packages

| Package | What it owns |
|---|---|
| `pkg/s5server` | The SDK: lifecycle, listeners, configuration, telemetry. What an embedder imports. |
| `pkg/s5client` | The Go SDK for the local SOCKS5 adapter, with lifecycle control and connection counts. |
| `pkg/s5session` | [Bidirectional streams](#bidirectional-sessions), private service forwarding and recovery between two SDK peers. |
| `internal/s5client` | Client protocol, transport selection, ingress carousel, and UDP relay, shared by the SDK and CLI. |
| `pkg/obfs` | The obfuscation format - frames, keys, keepalive, replay history. |
| `pkg/veil` | The prologue scheme and key derivation the format is parameterised by. |
| `pkg/transport/ws`, `pkg/transport/tlsdecoy` | Delivering bytes: WebSocket with frame shaping, and the TLS listener that shares a socket between the tunnel and a decoy site. |
| `internal/socks5` | The SOCKS5 message codec (a much-extended fork of `armon/go-socks5`). |
| `internal/relay` | Copying and metering bytes, and passing on the end of a stream. |
| `internal/session` | The connection state machine - three orthogonal regions; see [Connection states](operations.md#connection-states). |
| `internal/identity` | The access decision: credentials, and the lockout that keys on the client rather than on the account. |
| `internal/userstore` | The accounts file, quotas and validity dates. |

The boundaries between them are not a convention: `internal/arch/arch_test.go`
asks `go list` what each package actually reaches and fails by name when one
reaches somewhere it should not - the codec into telemetry, a transport into
the payload cryptography, the relay into either. Each rule carries its reason
in one line, which is what a failure prints.

---

## Embed the client in a Go application

Import `github.com/mazixs/S5Core/pkg/s5client`. Supply the upstream address and
key at runtime, using configuration owned by the application. Start with
`DefaultConfig()` for the CLI defaults and use Go duration values for timeouts.

```go
func openProxy(ctx context.Context, serverAddr, psk string) (*s5client.Client, error) {
    cfg := s5client.DefaultConfig()
    cfg.ListenAddr = "127.0.0.1:0"
    cfg.ServerAddr = serverAddr
    cfg.PSK = psk
    return s5client.Start(ctx, cfg)
}
```

`Start` returns after binding the listener. Route TCP and UDP traffic through
SOCKS5 at `client.Addr()`. Set `WSUrl` for WSS, `UDPNative` to negotiate native
UDP, or `IngressRotation` and `IngressIPs` for the carousel. The client
negotiates the upstream tunnel when an application makes a SOCKS5 request.

`Status` reports open local connections and active tunnels accepted by the
upstream. Cancel the start context or call `Close` to shut down. `Wait` returns
the terminal serving error. Each client owns its transport, ingress, and
prewarm state.

### Explicit routes through multiple servers

Use `StartChain` with two to four configurations in entry-to-exit order.
The last configuration owns the only local SOCKS5 listener, its local
authentication and its destination rules. The first can supply
`TunnelControl`. All intermediate CONNECTs run in memory.

```go
func via(ctx context.Context, entry, relay, exit s5client.Config) (*s5client.Client, error) {
    exit.ListenAddr = "127.0.0.1:0"
    return s5client.StartChain(ctx, []s5client.Config{entry, relay, exit})
}
```

Use literal IPs for every server and WS URL, preserving each WSS
certificate name with `ServerName`. Each hop requires an independent PSK
and any account secrets must be distinct. Give each operator its own
account name to limit linkage. Restrict each relay to its intended
successor using the server's destination policy or firewall.
Pass domain names to SOCKS5 to resolve them at the exit. A lookup
performed by the application before dialing remains local.

Each hop sees its immediate peer and the next endpoint. The exit sees
the final TCP and UDP targets. Nested authenticated streams carry UDP
over the existing stream command even if `UDPNative` was set, and remove
the client's UDP bind address from the request. Each hop owns its
own transport policy and TLS cache. If a link fails, new connections
use the configured chain again. There is no direct retry, no transparent
continuation of an interrupted stream, and no anonymity guarantee against
colluding operators, timing correlation or application identifiers.
Each extra hop adds a handshake and shares the preceding TCP flow's
retransmission delays. Ordinary `Start` stays single-hop.

| CLI settings | Client SDK fields |
|---|---|
| `CLIENT_LISTEN_ADDR`, `SERVER_ADDR` | `ListenAddr`, `ServerAddr` |
| `OBFS_PSK`, `OBFS_NODE_ID` | `PSK`, `NodeID` |
| `PROXY_USER`, `PROXY_PASS`, `PROXY_AUTH_MODE` | `ProxyUser`, `ProxyPass`, `AuthMode` |
| `OBFS_MEMBER_ID`, `OBFS_MEMBER_KEY` | `MemberID`, `MemberKey` |
| `TRANSPORT`, `WS_URL`, `SERVER_NAME`, `WS_HOST` | `Transport`, `WSUrl`, `ServerName`, `WSHost` |
| `WS_CA_FILE`, `WS_PIN_SHA256` | `WSCAFile`, `WSPins` (slice of pins) |
| `INGRESS_CAROUSEL`, `INGRESS_IPS`, `INGRESS_FALLBACKS` | `IngressRotation`, `IngressIPs`, `IngressFallbacks` |
| `UDP_NATIVE`, `SHUTDOWN_TIMEOUT` | `UDPNative`, `ShutdownTimeout` |

Use the [configuration reference](configuration.md#match-settings-across-peers)
for the settings that must agree with the server. An SDK status showing a
running local listener says the socket is ready. Verify upstream auth and
relay by making a request through it.

The SDK uses caller-supplied settings. Its defaults contain no upstream,
credentials, or profile. Keep the listener on loopback for local applications.
Local authentication is off by default.

### Isolate local applications

Set `cfg.LocalAuth` to a concurrency-safe `func(username, password string) bool`
before calling `Start` to require username/password authentication. Use an
explicit loopback address, a separate client for each account or app, and
short-lived credentials independent of `ProxyUser` and `ProxyPass`. Check
them locally, return promptly and never log the arguments. There is no
fallback to anonymous access on a protected listener. The SDK rejects a
non-loopback bind with this option because [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929.html)
transmits local credentials in cleartext.

For authenticated UDP, bind the application's UDP socket first. Send
its numeric IP or an unspecified IP, and its actual nonzero port, in
[UDP ASSOCIATE](https://www.rfc-editor.org/rfc/rfc1928.html#section-7).
Only datagrams from the TCP peer IP and that UDP port are accepted.
The local address and port are removed from the upstream request.
Clients that always request port zero cannot use this option for UDP.
In an isolated test Mihomo v1.19.35 authenticated TCP successfully
but requested `0.0.0.0:0` for UDP. Keep such a game listener separate,
restrict access at the host and leave local authentication unset on it.
Do not silently rebind a protected association to the first sender.
Keep the socket bound for the lifetime of the control connection. Close
the association before releasing the port and authenticate again after
a change. The default unprotected listener still permits a port change.

This authenticates credentials at connection setup. It cannot identify
an operating-system process, prevent privileged local access or revoke an
existing stream by changing the callback. Stop the client and wait for
shutdown to finish before reusing a listener for a different account.

The standalone command supports one credential pair per process with
`CLIENT_AUTH_USER` and `CLIENT_AUTH_PASS`. Supply both through a private
environment or unset both. Never reuse the server's credentials here.
Either variable on its own or an empty value prevents startup. The SDK
reads neither variable and uses only the supplied callback.

### Choose the uplink for tunnel sockets

The optional Go-only `Config.TunnelControl` hook runs after creating each
upstream socket and before connecting it. Its signature matches
`net.Dialer.Control`. It covers TCP, Fast Open, WS, WSS, ingress retries,
prewarmed connections and native UDP route changes. A failure prevents
that socket from connecting. Another candidate may be tried under the
same policy. If native UDP is unavailable, the association can still use
the controlled TCP tunnel.

Use numeric IPs in `ServerAddr` and the active `WSUrl`. Use `ServerName`
and `WSHost` for their normal TLS and HTTP identities. DNS resolution by
a dialer would occur before control of its descriptor. The hook does not
apply to local listeners, OS resolvers or a separately launched DNS proxy.

```go
// protect is supplied by the embedding application.
func controlUplink(protect func(uintptr) error) func(string, string, syscall.RawConn) error {
    return func(_, _ string, raw syscall.RawConn) error {
        var protectErr error
        if err := raw.Control(func(fd uintptr) { protectErr = protect(fd) }); err != nil {
            return err
        }
        return protectErr
    }
}
```

Set `cfg.TunnelControl = controlUplink(protect)` before `Start`. The
callback may run concurrently. Return promptly, propagate a failed OS
operation and never retain or close the descriptor. See the [Android
integration scope](../design/android-client.md) for VPN-specific limits.

## Bidirectional sessions

Use `github.com/mazixs/S5Core/pkg/s5session` when two applications need
to accept requests from each other or resume a stream across a short
disconnect. Ordinary SOCKS connections keep their existing transport and
cost. This SDK extension requires a dedicated endpoint at both ends.
It adds no listeners to the server or client CLI.

For two hosts, build [s5reverse](../../cmd/s5reverse). One host dials
the other. Each can publish multiple loopback TCP and UDP services
over the same session. Only the dedicated TCP session port needs to be
reachable between hosts. See the [single-service example](../../examples/reverse-tcp)
for a small SDK integration and the [Linux TUN guide](../../cmd/s5reverse/tun.md)
for IP routing.

Prepare a fresh session per account, peer and routing policy. Configure
the initiator's `tls.Config` with its certificate, RootCAs and ServerName.
Configure the acceptor's with its certificate and ClientCAs. Provision the
expected peer leaf certificate separately and pass `s5session.Identity(leaf)`.
Both ends check the chain and the exact leaf on every connection. A new
identity or a policy change needs a new session. Keep the TLS configurations
and their callbacks immutable. A parent context ends the session.

On the accepting side, call `s5session.NewServer(ctx, cfg, peer)` once
and pass each new connection for that peer to `server.Accept(ctx, conn)`.
The application owns the listener, connection limits and routing to that
instance. Session state stays in memory. Give a new process or a different
account a separate instance. Do not mix these connections with the proxy
ports. On the initiating side, supply a route that returns a fresh byte
stream and respects cancellation. For example, a SOCKS dialer can use an
existing S5Core client to reach a private endpoint.

```go
// Both the target and the route are application policy. The peer can
// request "status" without choosing an address on the private network.
func publishStatus(ctx context.Context, cfg *tls.Config, peer s5session.Peer,
    route s5session.Route, target netip.AddrPort) (*s5session.Session, error) {
    client, err := s5session.NewClient(ctx, cfg, peer)
    if err != nil {
        return nil, err
    }
    if _, err = client.PublishTCP("status", target); err == nil {
        _, err = client.Connect(ctx, route)
    }
    if err != nil {
        return nil, errors.Join(err, client.Close())
    }
    return client, nil
}
```

On the server, `server.DialTCP(ctx, "status")` connects to that one service.
To offer a local port, use
`server.ForwardTCP(ctx, netip.MustParseAddrPort("127.0.0.1:0"), "status")`
and read the actual bind address from the returned forward. Close it when
done. Any local user who can reach that port can use the permitted service.
The function returned by `PublishTCP` revokes the grant and interrupts
current streams. For application protocols use `Publish` and `Open` on
either peer. Grant nothing by default. Keep handlers responsive to context
cancellation.

The TCP forward gives the remaining direction 30 seconds to drain after
a half-close, including time blocked on the final socket write. A target
reset interrupts the stream. Treat a partial response followed by an error
as incomplete. Revoking a grant also interrupts a pending drain.

Use `PublishUDP(name, target)` and `ForwardUDP(ctx, bind, name)` for a
fixed loopback UDP service. The SDK reserves the `tcp/` and `udp/`
prefixes. The caller supplies the name without its prefix. A local
source address and port use one of the initiating peer's 32 shared
stream slots. A minute without traffic releases it. Each source can
queue 16 datagrams, each 0 to 65,507 bytes long. Extra datagrams can
be dropped. Only the connected target socket can supply replies.
Revocation interrupts current streams and blocks future opens.
TCP retransmissions can delay these ordered datagrams. The existing
native UDP relay remains a separate transport.

For per-user reverse SOCKS, call `client.AllowExit(target)` for each
permitted numeric TCP endpoint. Run `s5session.ListenSOCKS` on loopback
with a credential verifier and an exit selector. The selector receives
the authenticated username and requested endpoint. Return the corresponding
server session or nil to deny. Both callbacks must return promptly and be
safe for concurrent requests. The exit enforces its own list. Domain names,
UDP and BIND are refused. No request can fall back to a direct connection.
The SOCKS success reply uses `0.0.0.0:0` because the remote bind address
is unavailable. This keeps the session socket address private.
Treat ordinary TCP service names under `exit/` as reserved for this API.

### Stream continuity

- `Connect` adds a path, up to four total. Provide independent routes
  explicitly. There is no automatic interface discovery. A shared stream
  prefers the lowest measured RTT times one plus the active stream count.
  Frames are scheduled round robin in pieces of at most 8 KiB. Up to 32
  streams can originate on each peer.
- `OpenIsolated` on the initiator dials an extra connection for one stream.
  It consumes a path slot and stays separate on failure. See the
  [queue and path measurements](../benchmarks/bidirectional-2026-12-21.md).
- `path.Migrate(ctx, route)` checks the new connection before replacing
  the current one. `path.Rotate(ctx)` renews it along the same route.
  Automatic renewal begins at 30 minutes or 1 GiB of counted payload,
  checked once a second. A connection expires after 35 minutes or when
  its verified peer chain expires, whichever comes first.
- A lost shared path moves its streams to another live shared path.
  The initiator can retry the last successful route. A path setup has an
  eight-second budget. A session without paths expires after 20 seconds.
  Applications may set earlier stream deadlines. Closing a path retires
  its automatic dialer. Closing the session revokes all services.
- Delivery state covers only these logical streams. A restarted process,
  an unrelated peer, a lost destination socket and a change of exit are
  outside that guarantee. An application that needs confirmation of an
  operation must obtain a response from its peer. `CloseWrite` ends one
  direction, `Close` allows buffered output to drain and `Reset` discards it.

See the [capability and record format](../design/capability-negotiation.md#bidirectional-sdk-sessions)
and the [review of the existing transport](../design/session-compatibility.md).

## Embed the server in a Go application

The module requires Go 1.27.0 or newer, and its `go.mod` sets `toolchain go1.27.5`.
That directive is not a strict compiler pin, so check the actual `go version`
when reproducing measurements or verifying an SDK build.

S5Core is built to be the networking engine for your custom proxy managers or Web-UIs. You can import it and control the proxy programmatically.

```go
package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/mazixs/S5Core/pkg/s5server"
)

func main() {
	cfg := s5server.DefaultConfig()
	cfg.Port = "1080"
	cfg.RequireAuth = true
	// Enable modern user store
	cfg.UsersFile = "users.json"
	cfg.TrafficFlushInterval = 30 * time.Second

	// Enable obfuscation
	cfg.ObfsEnabled = true
	cfg.ObfsPort = "27015"
	cfg.ObfsPSK = "AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH" // 32 bytes
	cfg.ObfsMaxPadding = 256
	cfg.ObfsMTU = 1400

	// Initialize the server
	srv, err := s5server.NewServer(cfg)
	if err != nil {
		panic(err)
	}

	// Update whitelisted IPs on the fly
	srv.UpdateWhitelist([]string{"192.168.1.100"})

	// Start the server (blocks until context is canceled)
	slog.Info("Starting S5Core SDK...")
	if err := srv.Start(context.Background()); err != nil {
		panic(err)
	}
}
```

`NewServer` validates the configuration before anything is listening. To pass
optional settings such as TCP Fast Open, WSS early data or periodic UDP
reports, use `s5server.NewServerWithOptions(cfg, opts)` with a
`s5server.ServerOptions` value. To pin the server's outbound source IP, pass
`ServerOptions.EgressIP`. `Config.ListenIP` controls the server listeners.
See [ingress and egress addresses](configuration.md#selecting-ingress-and-egress-addresses).

Use `s5server.InitTelemetry` to populate `Config.Telemetry` with all available
OpenTelemetry instruments. If you supply your own, a missing required
instrument is reported by name at startup; instruments added in 2.4 are
optional. A nil `Config.Telemetry` disables metrics.

`Start` returns when the context is canceled; call `Stop` afterwards to flush
the traffic counters and wait for the live sessions (see [Shutdown](operations.md#shutdown)).

### Runtime telemetry ownership

`InitTelemetry` creates the S5Core instruments on the OTel meter provider it is
given, or on the global one when it gets nil. Neither it nor the server
registers Prometheus Go or process collectors, and an OTel meter provider alone
exports no runtime metrics. The embedding application owns its registry,
exporter, meter provider, HTTP service and their shutdown.

Register one Go collector and one process collector per metrics endpoint, even
when the application embeds several S5Core servers: runtime measurements always
describe the whole process.

Servers may share one `Telemetry`. They then write to the same instruments, and
no label names the server. Counters and up-down counters such as
`s5core_connections_active` add up across them. A gauge that each server
reports at scrape time, such as `s5core_sessions`, shows the values of one of
the servers, not their sum.

The setup below gives the endpoint the collectors of the standalone `s5core`:
the Go collector with its default families and the eleven `runtime/metrics`
sources listed in [Go runtime and process metrics](operations.md#go-runtime-and-process-metrics),
the process collector, and the handler's own `promhttp_metric_handler_*`
counters. It uses a registry of its own and leaves the global default registry
alone. Call it once at process startup, then pass the returned telemetry to each
`Config.Telemetry`.

```go
package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/mazixs/S5Core/pkg/s5server"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// runtimeMetricNames are the runtime/metrics sources exported on top of the
// Go collector's defaults, the same eleven as in the standalone s5core.
var runtimeMetricNames = []string{
	"/sched/pauses/total/gc:seconds",
	"/sched/latencies:seconds",
	"/gc/cycles/total:gc-cycles",
	"/gc/cycles/forced:gc-cycles",
	"/cpu/classes/gc/total:cpu-seconds",
	"/cpu/classes/gc/mark/assist:cpu-seconds",
	"/cpu/classes/gc/mark/idle:cpu-seconds",
	"/cpu/classes/total:cpu-seconds",
	"/gc/heap/live:bytes",
	"/gc/limiter/last-enabled:gc-cycle",
	"/sync/mutex/wait/total:seconds",
}

// newProcessTelemetry builds the registry, the telemetry for Config.Telemetry
// and the handler for /metrics. Call it once per process.
func newProcessTelemetry(ctx context.Context) (
	*s5server.Telemetry, *sdkmetric.MeterProvider, http.Handler, error,
) {
	quoted := make([]string, len(runtimeMetricNames))
	for i, name := range runtimeMetricNames {
		quoted[i] = regexp.QuoteMeta(name)
	}
	registry := prometheus.NewRegistry()
	for _, c := range []prometheus.Collector{
		collectors.NewGoCollector(collectors.WithGoCollectorRuntimeMetrics(
			collectors.GoRuntimeMetricsRule{
				Matcher: regexp.MustCompile("^(?:" + strings.Join(quoted, "|") + ")$"),
			},
		)),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	} {
		if err := registry.Register(c); err != nil {
			return nil, nil, nil, err
		}
	}
	exporter, err := otelprom.New(otelprom.WithRegisterer(registry))
	if err != nil {
		return nil, nil, nil, err
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter))
	telemetry, err := s5server.InitTelemetry(provider)
	if err != nil {
		return nil, nil, nil, errors.Join(err, provider.Shutdown(ctx))
	}
	handler := promhttp.InstrumentMetricHandler(registry,
		promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	return telemetry, provider, handler, nil
}
```

Mount the returned handler on `/metrics` in the application's own HTTP mux, with
explicit read, write and idle timeouts as in the standalone service.
`promhttp.Handler()` serves the default registry and would omit this setup's
metrics. The process collector exports the families the host platform supports.
Do not register a second base Go collector in this registry, which fails, or
merge the default gatherer into it, which makes the scrape fail on duplicate
families. The exporter takes the registry through
[`WithRegisterer`](https://pkg.go.dev/go.opentelemetry.io/otel/exporters/prometheus@v0.69.0#WithRegisterer).

The setup starts no listener and no background goroutine: the metrics are read
when the handler is scraped. Stop each server and shut down the metrics HTTP
service before calling `provider.Shutdown` with a bounded context.

### Acting on behalf of an account

`Server.AddUser`, `RemoveUser`, `SetRole` and `UpdateWhitelist` are the process
owner's API: they perform no role check, because a caller holding a `*Server`
can also call `Stop`. That is the right answer for a program that embeds the
server and the wrong one for what usually sits in front of it - a control
panel or an HTTP API, where a request arrives on behalf of an account and the
account is not the process.

`Server.As(username)` returns the same actions bound to an account, each
checked against that account's [role](accounts.md#roles) first:

```go
admin, err := srv.As(requestUser) // fails for a name that is not an account
if err != nil {
	return err
}
if err := admin.AddUser("bob", password); err != nil {
	// *s5server.ErrNotAllowed when the role may not; 403 belongs here
	return err
}
accounts, err := admin.Accounts() // names, roles and quotas - no hashes, no keys
key, err := admin.TunnelKey("bob") // admin only: this is OBFS_MEMBER_KEY
if admin.Can(s5server.ManageAccountsAction) {
	err = admin.SetRole("bob", s5server.RoleOperator)
}
```

The account model - `Role`, `Action`, `Account`, `Policy`, `ErrNotAllowed` and
the role and action constants - is named in this package. The types themselves
live in `internal/identity`, where the connection path uses them, and these are
aliases rather than copies, so a value passed in is the value the server
checks. They exist because an external module cannot import `internal/...`: a
method taking `identity.Action` would be callable from this repository's tests
and from nowhere else.

`Admin.Can(action)` answers the same question without performing it, for a
panel deciding what to show. `Admin.Actor()` is the account itself, without its
key, and `Admin.Role()` is what it may do.

A handle pins the account incarnation that existed at `As`, rather than the
current owner of a reusable name. Every call reads that incarnation's current
role and policy. Demotion, expiry, disabling, removal or replacement reaches
existing handles. Removing an account and recreating the same name and ID does
not revive an old handle. Ordinary reloads retaining the same ID preserve its
binding; changing the name revokes handles issued under the old name.
Issuing a handle is not authentication - the embedding application still has to
establish who the request is from.

The tunnel key never travels with the account list. It is what an account is on
the wire, so a listing that carried one would let anyone with
`view accounts` raise a tunnel as any member; handing a key out is
`manage accounts`, which only `admin` has.

### Runtime controls and run IDs

Use port `"0"` for a kernel-assigned TCP port. After launching `Start`,
read `server.ListenerAddr(s5server.TransportPlain)` or use
`TransportObfs` or `TransportWS` for the other listeners.
`server.WSAddr()` returns the WebSocket address as well. A listener
returns an empty address before binding and after shutdown. Bound your
startup wait and also check the return value of `Start`. The first
listener can bind before a later one reports a startup error.

`UpdateWhitelist`, `UpdateTimeouts`, `UpdateHandshakeTimeout` and
`UpdateSessionTimeouts` retain their latest values on the `Server`, including
calls before the first `Start` or while stopped. Each new listener inherits
those values after `Stop` followed by `Start`. Timeout updates apply to the
next accepted connection; established sessions keep their original budgets.
Invalid whitelist updates do not replace the last valid restriction.

`Boot()` is safe during concurrent startup. Each accepted `Start` creates a
new eight-digit hexadecimal run ID used in the service log and session journal.
Before the first run it returns a provisional ID created by `NewServer`;
`Stop` retains the last run ID. Rejected overlapping `Start` calls do not
change it.

Authenticated TCP and UDP sessions pin the same account incarnation for access
checks and traffic counters. Replacement or removal/recreation revokes old
sessions at their existing policy-check boundaries; neither their traffic nor
permissions are reassigned to the new owner of the name. This does not change
native UDP probe cadence or the wire format.

[Documentation index](../README.md) · [Project home](../../README.md)
