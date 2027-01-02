# Testing the proxy

Start the server using the [quick start](../../README.md#quick-start).
A successful `/health` check confirms the server's metrics HTTP service.
Use a request through the proxy to verify the client transport, authentication
and TCP relay. Then test UDP separately if the application needs it.

If you use the optional `s5client` adapter described below, make a request in a
second terminal with destination DNS resolved through the proxy:

```bash
curl --fail --proxy socks5h://127.0.0.1:1080 https://example.com
```

For the Docker server's local plain SOCKS5 listener (default port 28173), use its credentials:

```bash
curl --fail --proxy socks5h://127.0.0.1:28173 --proxy-user USER:PASSWORD https://example.com
```

For UDP, run the project's echo probe on a controlled reachable destination.
Successful replies verify the relay. To confirm the native path when enabled,
check the nonzero `native_sent` and `native_received` counters in the client's
`UDP Tunnel closed` log. Replies can also succeed over the TCP fallback:

```bash
# Destination machine, allowing UDP 9999 from the proxy server:
go run ./cmd/udpprobe -echo :9999
# Client machine, with s5client already running:
go run ./cmd/udpprobe -target ECHO_HOST:9999 -socks 127.0.0.1:1080 -n 100
```

Application proxy settings do not guarantee that WebRTC, UDP or system DNS use
the tunnel. Verify those paths separately using the
[leak matrix](../../scripts/leak_matrix.py) and your target application.

## Connect via s5client

This optional adapter exposes a local SOCKS5 endpoint and carries its traffic
over obfs or WSS. It is useful for applications or router setups that cannot
speak the encrypted transport directly. Other integrations do not need this
local listener.

Use an `s5client` build with `--profile` support. For this checkout, run
`go build -o s5client ./cmd/s5client` (use `s5client.exe` on Windows).
The v2.4.0 and v2.5.0-rc.1 binaries predate profile import. Copy only the
generated `.env.client` from the server over a private channel. Anyone with
this file can use the account. Keep the server's `.env` on the server.

On Linux or macOS run

```bash
chmod 600 .env.client
chmod +x ./s5client
./s5client --profile .env.client
```

On Windows run

```powershell
.\s5client.exe --profile .env.client
```

For an offline check use `--check-profile .env.client` instead. It validates
the configuration and exits before opening a listener or contacting the server.
The portable profile uses the default obfs setup. It supports the six generated
fields, optional `UDP_NATIVE`, `INGRESS_IPS` and `INGRESS_CAROUSEL`. The listener
must be on loopback. Diagnostics and local SOCKS credentials stay local.
Use the existing environment-based launch without flags for custom WSS trust,
member keys, routing policy and other advanced settings.

For several IPs of **one server**, put one line in the file. List every
address you want to use, including the primary. Replace the documentation IPs
below with real IPs of that server. Use a literal IP in `SERVER_ADDR`.

```dotenv
INGRESS_IPS=192.0.2.10,192.0.2.11
```

The list enables rotation in profile mode. Rotation and pre-established UDP
handoff cannot run together in this build. For a voice profile that relies on
handoff, leave the list unset. Native UDP also requires the server's
`docker-compose.udp.yml` overlay and a reachable UDP port.

In another terminal, test it and then configure your application to use
`127.0.0.1:1080` as SOCKS5 with remote DNS:

```bash
curl --fail --proxy socks5h://127.0.0.1:1080 https://example.com
```

The Docker server uses port 28173 for plain SOCKS5, so it does not conflict with
the client's default local port 1080. If another service occupies 1080, set
`CLIENT_LISTEN_ADDR=127.0.0.1:1081` in the profile and use port 1081 in the client test.
Windows and system-wide routing: [client/VPN guide](#windows-full-tunnel-s5vpn-winps1).

### s5client on a router

Pick the binary by the package architecture, not by `uname -m`: a MIPS kernel
reports `mips` for both byte orders. On Keenetic (Entware) and OpenWrt run
`opkg print-architecture`:

| Architecture it lists | Binary | Status |
|---|---|---|
| `aarch64-*` | `s5client-linux-arm64` | Measured: [ARM router](../benchmarks/arm-router.md) |
| `mipsel*` (`mipselsf-k3.4`, `mipsel_24kc`) | `s5client-linux-mipsle-softfloat` | Experimental |
| `mips*` without `el` (`mipssf-k3.4`, `mips_24kc`) | `s5client-linux-mips-softfloat` | Experimental |

The MIPS builds exist for compatibility with routers such as MT7621 and MT7628
models, which have neither an FPU nor AES instructions; `softfloat` is what
keeps the client off the kernel's floating-point emulation. They pass the
client's tests under emulation and interoperate with an amd64 server, but they
**have not been measured on MIPS hardware**, and nothing about their
throughput, latency or CPU load is guaranteed. Plan for the worst case: tens
of Mbit/s rather than hundreds, and the tunnel competing with the router's own
work for the CPU. Go has no assembly for either cipher on MIPS, so the client
runs ChaCha20-Poly1305 in pure Go - it picks it by itself, as it does on any
processor without AES instructions, and the server needs no setting for it.
Whether a lighter cipher is worth adding is an open question until there are
numbers from real hardware ([work plan](../plan/mips.md)).

On a router with 128 MB of RAM or less, cap the Go heap so the client gives
memory back before the router runs short: `GOMEMLIMIT=32MiB GOGC=50` cost
nothing measurable on the ARM router with 200 connections (22-25 MB RSS), and
on MIPS it has not been measured either.

MSS clamping on the router does not cover the client's own tunnel
connection: clamping rewrites the SYNs the router forwards, and the client's
socket takes its MSS from the outgoing interface (1452 on PPPoE). A narrower
link further on is left to path MTU discovery, so where its ICMP is filtered
the tunnel connects and large uploads stall. Set `net.ipv4.tcp_mtu_probing=1`
on the router at boot (`sysctl -w`, or write `1` to
`/proc/sys/net/ipv4/tcp_mtu_probing`), and the same on a Linux machine
running the client: `1` probes smaller segments only after a black hole is
detected. It covers what the client sends; downloads are the server's side
([Docker guide](docker.md#tunnel-up-bulk-transfer-stalls), where the two
causes of a stalled transfer are told apart). `OBFS_MTU` is not the knob for
this: it sizes frames inside the TCP stream, not packets.

### Timing tests run on a fake clock

Read and write timeouts default to 30 seconds, so checking them the obvious way
costs 30 seconds of wall clock per assertion - which is why, for a long time,
nothing checked them. `pkg/s5server/timeouts_synctest_test.go` runs them inside
a `testing/synctest` bubble, where the clock is virtual: about 490 seconds and
one full day of simulated silence pass in roughly a millisecond, and every
assertion can be exact ("at 30s", not "somewhere after 29s").

```bash
go test -race -count=100 -run 'Timeout|Deadline' ./pkg/s5server/   # 100 repeats in ~1.4s
```

| Behaviour | Simulated wait | What it pins down |
|---|---|---|
| Read times out on a silent peer | 30 s | The idle timeout fires at the deadline, not near it |
| Write times out on a peer that stopped reading | 10 s | A stalled reader cannot pin a writer forever |
| The read deadline slides with every byte | 430 s | `ReadTimeout` is an idle timeout, not a cap on connection lifetime - a long download is safe, a long silence is not |
| Zero timeouts never expire | 24 h | `ReadTimeout=0` really means no deadline, and a late byte still arrives |
| `UpdateTimeouts` applies from the next accept | 30 s | "On the fly" means the next connection; running ones keep the values they were accepted with |

The third row is why keepalive matters: a tunnel that is legitimately quiet for
31 seconds is indistinguishable, to this layer, from a dead one.

The rule for new timing tests: `net.Pipe`, never a real socket. Pipe deadlines
are built on `time.AfterFunc` and follow the bubble clock, while a kernel
socket's timers know nothing about it.

### Checks before a commit

`scripts/hooks/pre-commit` is a fast hook: enable it once per clone with
`git config core.hooksPath scripts/hooks`. For the Go files in the commit it
runs `gofmt -s -l` and `go vet` on their packages, per module (`scripts/matrix`
has its own). It is offline (modules must be cached) and changes nothing. Both
tools read the working tree, so a file staged with `git add -p` is checked as it
is on disk. The full gate that CI runs is `./scripts/pre-commit.sh`. The
`windows-tests` job also runs `go vet ./...` and `go test ./...` on a Windows
runner, without `-race`, so the `*_windows` code and tests run on every pull
request.

### Go audit

Run `sh scripts/ohmygo.sh` for the pinned [ohmyGO](https://github.com/boracomet/ohmyGO)
audit. Its default run checks both source trees, including directories
named after ignored binaries, and skips local archives under `bench/`.
Arguments go directly to the upstream tool. Review warnings separately
from blocking findings. The three
file-specific exceptions are documented in `.ohmygo/project.json`.

The root `go test ./...` and `golangci-lint run ./...` stop at module
boundaries. Run the measurement module checks from its own directory as well.

```sh
(cd scripts/matrix && go test -race ./... && golangci-lint run --max-same-issues 0 ./...)
```
Run `sh scripts/ohmygo.sh doctor` to check the local Go tools. Use
`sh scripts/ohmygo.sh gate` in a clean checkout for the upstream checks.
The gate scans the entire directory, including any local benchmark copies.
The repository CI script also checks the matrix module and non-Go tooling.

To install the corresponding agent skill for this checkout, run
`sh scripts/ohmygo.sh install --project .` once. The skill stays local.

### Helper Scripts

We provide practical helper scripts in the `scripts/` directory to help you test and manage the proxy:

- **`check_proxy.sh`**: A comprehensive health-check script that automatically tests TCP connectivity, proxy authentication, retrieves IP Geo-information, checks Prometheus endpoints, and validates DNS resolution behavior.
- **`vpn_test.sh`**: Creates a **full transparent VPN** using `tun2socks`. It intercepts all L3 traffic (TCP and UDP) on your system using a `tun0` interface, routes it to the local `s5client`, and encrypts it through the obfs tunnel to the server. Verify DNS, WebRTC and IPv6 routing on the target machine before relying on leak protection. Ensure you edit the config variables at the top of the scripts before running them!
- **`s5vpn-win.ps1`**: Windows 11 full-tunnel wrapper around `tun2socks` and local `s5client`. It builds `s5client`, creates a Wintun adapter, routes all IPv4 traffic through the local SOCKS endpoint, keeps the obfuscated hop between `s5client` and `s5core:28479`, disables physical IPv6 during the session, and restores the original routes on `stop`.
- **`journal_report.py`**: A Markdown report from the session journal of the server (`SESSION_LOG_FILE`, rotated `.gz` files included): hours and accounts, clusters of silent ends, slow dials, long streams, UDP paths, and the join with the client log by the `conn` id (`--client-log`). It reads files only and prints no address. Its tests (`python3 -m unittest discover -s scripts/tests`, and `scripts/matrix/tests` for the benchmark pipeline) run in the Python step of `scripts/pre-commit.sh`, so CI runs them too; `SKIP_SLOW=1` skips that step.

### Windows Full-Tunnel (`s5vpn-win.ps1`)

Use this when you want all Windows traffic to go through:

`apps -> Wintun -> tun2socks -> 127.0.0.1:1080 -> obfs -> s5core:28479`

This mode is intended for anti-leak operation: DNS, WebRTC/UDP, and regular TCP traffic are forced into the local tunnel instead of relying on per-app proxy settings.

#### Requirements

1. Install `tun2socks` on Windows, for example with `winget`:
   ```powershell
   winget install xjasonlyu.tun2socks
   ```
2. Make sure `wintun.dll` is present next to `tun2socks.exe`, or set `WintunDll` manually in the script.
3. Run PowerShell as Administrator.

#### Configure the Script

Set `ServerPort` to the actual server port (28479 for the Docker quick start).
Edit the config block at the top of [`scripts/s5vpn-win.ps1`](../../scripts/s5vpn-win.ps1):

```powershell
$Config = [ordered]@{
    ServerHost        = "YOUR_SERVER_IP"
    ServerPort        = 28479
    ObfsPsk           = "YOUR_32_BYTE_PSK_REPLACE_ME_1234"
    ObfsMaxPadding    = 256
    ObfsMtu           = 1400
    ProxyUser         = "YOUR_PROXY_USERNAME"
    ProxyPass         = "YOUR_PROXY_PASSWORD"
    ClientListenAddr  = "127.0.0.1:1080"
    TunName           = "wintun"
    TunIp             = "198.18.0.1"
    TunPrefixLength   = 15
    DnsServers        = @("1.1.1.1", "1.0.0.1")
    DisableIPv6       = $true
    RouteLanRanges    = $true
    AutoBuildS5Client = $true
    S5ClientExe       = (Join-Path $RepoRoot "build\s5client.exe")
    Tun2SocksExe      = ""
    WintunDll         = ""
}
```

Notes:
- Leave `Tun2SocksExe` empty to let the script auto-detect a `winget` installation.
- Leave `WintunDll` empty if `wintun.dll` is already next to `tun2socks.exe`.
- The `ObfsPsk` placeholder above is exactly 32 bytes long; replace it with your real PSK.
- `DnsServers` defaults to [Cloudflare's public IPv4 resolvers](https://developers.cloudflare.com/1.1.1.1/ip-addresses/). Change these addresses if your setup uses a different resolver.

For WSS, set `$env:WS_URL` in the shell that starts the helper, for example
`wss://vpn.example.com/ws`. Include the HTTPS port in the URL if it differs
from 443. Keep `ServerHost` and `ServerPort` pointed at the obfs listener
for automatic fallback. To use WSS exclusively, set `$env:TRANSPORT = "ws"`.
The certificate must cover the WSS hostname and chain to a trusted CA.
Use `WS_CA_FILE` for a private CA.

Before changing the routes, the helper selects an IPv4 address for each
endpoint and pins it to the physical uplink. The WSS client keeps that
address on reconnects and uses the original hostname for the TLS certificate
and HTTP request. Explicit `WS_HOST` and `SERVER_NAME` settings take
precedence. Restart the helper to pick up a DNS address change.

#### Commands

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\s5vpn-win.ps1 start
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\s5vpn-win.ps1 status
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\s5vpn-win.ps1 test
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\s5vpn-win.ps1 stop
```

What the script does:
- builds `s5client` from local source if needed;
- starts local SOCKS on `127.0.0.1:1080`;
- starts `tun2socks` on a Wintun adapter;
- pins the route to your server outside the tunnel;
- installs split default routes (`0.0.0.0/1` and `128.0.0.0/1`) so all other IPv4 traffic goes into the tunnel;
- removes the ordinary default route during the session and restores it on `stop`.

At startup and on `status`, the helper checks which route Windows would
select for each remote ingress, including backups and preexisting routes.
`uplink` counts matches with the saved interface and gateway. `other`
can indicate an intentional second VPN or an unexpected route. `unknown`
means the check could not establish a path. A confirmed `own-tunnel`
route points back into this same adapter and rolls back startup. A later
status check only reports the problem. The counts describe local routing,
not the reachability of the remote service.

#### Measuring full-tunnel latency

An ICMP echo routed into tun2socks can get a local reply even when the
destination is unreachable. This was observed on Linux with v2.7.0. In an
[isolated Windows test](../benchmarks/windows-client-2026-12-22.md#which-stack-answers-ping),
the same version's network stack answered all nine IPv4 and three IPv6
requests without a network uplink. The standard CLI has no switch to
suppress these replies. Check the route first. A local reply cannot
distinguish a nearby region from a distant one.

- For an HTTPS endpoint you control, use a small known response. In
  PowerShell, `curl.exe -fsS -w '\n%{time_starttransfer}\n' https://host/`
  prints the body and time to first byte in seconds. Check the body.
  The local stack can complete the TCP handshake before the remote host
  responds. Time to first byte also includes server processing.
- In the [server journal](../design/observability-policy.md), compare
  `dial_ms` for the server-to-target connection with `first_byte_ms` for
  the first reply.
- A ping to an ingress pinned outside the tunnel measures only that leg.
  For UDP, use a timestamped application echo through the same route as
  the game and count missed deadlines as well as loss.

For intermittent failures see [collecting a network incident](network-incidents.md).

[Documentation index](../README.md) · [Project home](../../README.md)
