# s5reverse

Use one dedicated [s5session](../../docs/guides/sdk.md#bidirectional-sessions)
connection between two hosts. B dials A, so only A needs an inbound TCP
port. Applications on either host can then reach the services the other
host publishes.

| Connection | Host A | Host B |
| --- | --- | --- |
| Session | Listens on `192.0.2.10:7443` | Dials A |
| `web` | Connect to `127.0.0.1:18080` | Runs on `127.0.0.1:8080` |
| `api` | Connect to `127.0.0.1:19000` | Runs on `127.0.0.1:9000` |
| `status` | Runs on `127.0.0.1:8081` | Connect to `127.0.0.1:18081` |

Use a separate session port from any SOCKS5, obfs or WSS listeners. Restrict
access to B's address at the firewall where possible. Application forwards
bind only to loopback. Any local process with access to a forward can use
the corresponding service, so keep its own authentication enabled.

## Build and prepare identities

Build from the checkout root and place the binary on each host.

```sh
go build -o s5reverse ./cmd/s5reverse
```

In a new private directory on **A**, create a server identity with OpenSSL 3
or newer.
Replace the example address with the IP that B will dial. If A is behind
NAT, its certificate covers the reachable IP and `-listen` binds to the
local IP on A.

```sh
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -days 30 -subj /CN=reverse-a -addext "subjectAltName=IP:192.0.2.10" \
  -addext "extendedKeyUsage=serverAuth" -keyout self.key -out self.crt
```

In a new private directory on **B**, create a distinct client identity.

```sh
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -days 30 -subj /CN=reverse-b -addext "extendedKeyUsage=clientAuth" \
  -keyout self.key -out self.crt
```

Exchange only the public `self.crt` files through an authenticated channel.
On each host, save the other host's public certificate as `peer.crt`.
Keep each private key on its own host. Run from that directory or supply
the paths with `-cert`, `-key` and `-peer-cert`. Each connection uses mutual
TLS 1.3 and verifies the exact peer certificate. Both processes read their
files at startup. Rotate the two sets of files and restart both peers
before the certificates expire.

## Forward multiple services

Start the listener on **A**.

```sh
./s5reverse -listen 192.0.2.10:7443 \
  -forward web=127.0.0.1:18080 -forward api=127.0.0.1:19000 \
  -target status=127.0.0.1:8081
```

Start the connector on **B**.

```sh
./s5reverse -connect 192.0.2.10:7443 \
  -target web=127.0.0.1:8080 -target api=127.0.0.1:9000 \
  -forward status=127.0.0.1:18081
```

The host running the service chooses its destination with `-target`.
The other host requests that exact name with `-forward`. Names are
case-sensitive and accept 1 to 128 ASCII letters, digits, dots, underscores
or hyphens. Use numeric loopback endpoints with nonzero ports, such as
`127.0.0.1:8080` or `[::1]:8080`. Each forward needs its own free socket.

With HTTP services running on those ports, check the response bodies on A.

```sh
curl --noproxy '*' -fsS http://127.0.0.1:18080/
curl --noproxy '*' -fsS http://127.0.0.1:19000/
```

Check the reverse direction on B.

```sh
curl --noproxy '*' -fsS http://127.0.0.1:18081/
```

## UDP and routed traffic

For a UDP service on B, add `-udp-target dns=127.0.0.1:1053` on B and
`-udp-forward dns=127.0.0.1:15353` on A. Repeat these flags for other
services. TCP and UDP have independent service names. UDP can also run
alone. Each local UDP source uses an ordered stream over the TCP session.
An idle minute releases the stream. Excess datagrams may be dropped, and
TCP retransmissions can delay subsequent datagrams.

For IP traffic between explicitly configured networks, see the
[Linux TUN setup](tun.md). Named forwards require no route changes or
TUN device. The CLI leaves routing, firewall rules and DNS to the operator.

## Recovery and shutdown

The connector retries an unavailable peer with a delay starting at 250 ms
and increasing to five seconds. A failed handshake cannot replace an
authenticated peer. A listening local port alone does not confirm that a
service is reachable.

The SDK can resume a stream during a path outage of up to 20 seconds while
both processes retain the same session state. Application deadlines still
apply. A process restart loses that state. The remaining peer waits for the
old session to expire, then starts a fresh one and recreates its services.
Clients must open new connections. A name mismatch, an unavailable target
or an untrusted peer cannot trigger a direct dial to another destination.

Use Ctrl+C or SIGTERM to stop. If a local bind fails, the process releases
the other forwards and reports an error. For deployment, use your service
manager to restart the binary after a reboot or process failure.
