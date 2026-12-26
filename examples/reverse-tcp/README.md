# One TCP service between two hosts

Use this standalone [s5session](../../docs/guides/sdk.md#bidirectional-sessions)
example when host B can dial host A and an application on A needs to reach a
service on B. Both hosts run the same binary with different flags.

For multiple TCP or UDP services and automatic reconnection after a
restart, see [s5reverse](../../cmd/s5reverse/README.md).

```text
session setup    B  --------------------->  A 192.0.2.10:7443
service request  A  127.0.0.1:18080  ---->  B 127.0.0.1:8080
```

Only the dedicated session listener on A accepts a connection from another
host. Restrict its firewall rule to B where possible. Both application ports
must be on loopback. Any local user on A can reach the forward, so keep the
service's own access controls. This example carries a single named TCP
service. It does not configure routes, IP forwarding, DNS or UDP.

## Prepare the peers

Build from the checkout root and place the binary on each host. The
ordinary `s5core` and `s5client` listeners use a different handshake.

```sh
go build -o reverse-tcp ./examples/reverse-tcp
```

In a new private directory on **A**, create a dedicated identity with
OpenSSL 3. Replace the documentation address `192.0.2.10` with A's actual
address as reached by B. If A is behind NAT, the certificate needs the
address B dials and `-listen` needs the local bind address.

```sh
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -days 30 -subj /CN=reverse-a -addext "subjectAltName=IP:192.0.2.10" \
  -addext "extendedKeyUsage=serverAuth" -keyout self.key -out self.crt
```

In a new private directory on **B**, generate a different identity.

```sh
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -noenc -days 30 -subj /CN=reverse-b -addext "extendedKeyUsage=clientAuth" \
  -keyout self.key -out self.crt
```

Exchange only the two public `self.crt` files through an authenticated
channel. Save the **other** host's public certificate as `peer.crt` beside
the local `self.crt` and `self.key`. Keep each private key on its own host.
The example uses the peer's self-signed leaf as its trust anchor and pins
that exact certificate. Replace the files and restart both peers before
the certificates expire.

## Run and verify

Run the binary from each identity directory or pass explicit `-cert`,
`-key` and `-peer-cert` paths. Start A first.

```sh
# A
./reverse-tcp -listen 192.0.2.10:7443 -forward 127.0.0.1:18080
```

```sh
# B
./reverse-tcp -connect 192.0.2.10:7443 -target 127.0.0.1:8080
```

With an HTTP service on B's loopback port 8080, run
`curl --noproxy '*' -fsS http://127.0.0.1:18080/` on A. Check the
response from B. A listening local socket alone does not establish that
the peer or the service is available.

The SDK can restore a shared path during its 20-second in-memory recovery
window. Application deadlines still apply. The example runs one session per
process. A failed initial dial or an expired session exits with an error.
Restart the pair after a process restart or a prolonged outage. New sessions
cannot recover the old application's sockets. No system service or restart
policy is installed.

In a local Linux check with two network namespaces and a veth pair, the
forward echoed three 256 KiB blocks on one application connection. Closing
the inter-host TCP socket after the first block caused a new connection
from a different port. The application received all three blocks intact and
a final reply after its write-side FIN. Neither loopback service was
reachable on the veth addresses. WAN recovery time needs separate measurement.
