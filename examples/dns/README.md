# DNS failover through S5Core

Applications that resolve locally need an upstream that stays reachable
during an outage. Choose one of these optional loopback forwarders.
Neither changes system DNS, firewall rules or the S5Core client.

## Stateful failover with s5dns

Build the standalone command from the repository root. Start the S5Core
SOCKS listener first. Use a literal ingress IP and configure backups as
shown [below](#setup). Replace both primary values with your resolver's
HTTPS URL and actual IP and port. The documentation address cannot work.

```sh
go build -o s5dns ./cmd/s5dns
./s5dns -primary https://dns.example.net/dns-query -primary-addr 192.0.2.53:443 \
  -socks 127.0.0.1:1080 -listen 127.0.0.1:5354 -private-zones office.example
```

Send only public lookups to this listener. Keep private zones on the
router's resolver. List all their suffixes in `-private-zones` as a
second safeguard. Single labels and the suffixes localhost, local,
localdomain, lan, internal, home, arpa and onion receive REFUSED.
The primary IP must have a working route that does not depend on these
lookups. Keep the S5Core SOCKS port out of recursive interception.

- Both UDP and TCP are loopback-only. The forwarder accepts one IN
  question per request, removes client EDNS options including ECS, keeps
  the DNSSEC OK bit and leaves DNSSEC validation to the upstream.
- The primary gets 1.5 seconds. Its HTTPS name is verified independently
  of the dial address. On SERVFAIL, retry just that lookup. A transport
  failure or timeout sends subsequent misses straight to the backup.
  Valid NXDOMAIN, NODATA and REFUSED responses are final.
- The backup is Quad9 Secure at `9.9.9.9:443` over the SOCKS connection,
  with TLS verified for `dns.quad9.net`. There is no direct backup.
  If two independent S5Core nodes are already running, pass their
  loopback listeners in order with `-socks 127.0.0.1:1080,127.0.0.1:1081`.
  Only a failed exchange through the first node uses the second. The first
  attempt gets at most 2.5 seconds and half the remaining lookup budget.
  The next fallback starts on the last working route. Both reach the same
  resolver, so an actual DNS SERVFAIL from Quad9 ends the lookup.
  A failed backup transport returns SERVFAIL and pauses retries for one
  second. No system resolver is used to bootstrap either connection.
- During an outage, check `example.org` A on the primary every five
  seconds. Two consecutive positive answers restore it. Existing tunnels
  stay open and cached entries expire normally.
- Concurrent identical misses share one lookup. Up to 512 simple positive
  address answers are cached in memory until the shortest TTL, at most
  one hour. The forwarder deducts HTTP `Age` and respects shorter
  `max-age` and `s-maxage` limits. `no-store`, `no-cache` and `private`
  yield zero-TTL records because this shared forwarder cannot revalidate
  them. See [DoH freshness](https://www.rfc-editor.org/rfc/rfc8484.html#section-5.1)
  and [HTTP cache directives](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2).
  Other record types pass through without local caching.
- The default `-timeout 17s` includes the primary wait and a cold ingress
  switch. Shorter application deadlines can expire first. Adjust the
  client dial timeout only after measuring TCP and WSS setup on the link.

Use the [path checks](#check-the-paths) below and compare with the
[isolated network results](../../docs/benchmarks/dns-ingress-2026-12-21.md). After restoring the
primary, wait for the recovery log before testing a new name. To roll
back, restore the previous public DNS upstream and stop the process.

## Per-query failover with mosdns

This example runs [mosdns v5.3.4](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4)
beside an existing S5Core client. It adds no DNS listener to S5Core itself.

On a cache miss the primary receives the public query over direct DNS over TLS.
If the transport fails, the primary returns SERVFAIL or 1500 ms elapse without
an answer, mosdns can try [Quad9 Secure](https://docs.quad9.net/services/)
over HTTPS through the local SOCKS5 listener. The backup uses the non-ECS
service at `9.9.9.9`. No ECS forwarding plugin is enabled. A timely NXDOMAIN,
NODATA or REFUSED response is final.

## Setup

1. Configure [ingress failover](../../docs/guides/configuration.md#ingress-failover-and-carousel)
   using IPs of the same S5Core deployment. For example, add these values
   to an otherwise working client profile, substituting your own IPs and port.

   ```dotenv
   SERVER_ADDR=192.0.2.10:28479
   INGRESS_FALLBACKS=192.0.2.11,192.0.2.12
   CLIENT_LISTEN_ADDR=127.0.0.1:1080
   ```

   Disable carousel mode. For WSS, use the primary IP in `WS_URL` and keep
   the required certificate name and HTTP Host. The exit must allow TCP
   to `9.9.9.9:443`. Do not point the proxy at a listener that needs this
   DNS forwarder to locate its upstream.
2. Copy [mosdns.yaml](mosdns.yaml). Replace `dns.example.net` with your
   primary resolver's TLS identity and `192.0.2.53:853` with its socket
   address. Both upstreams dial fixed IPs and still verify the TLS names.
   Adjust the local SOCKS5 port if needed.
3. Keep private zones on your router's local resolver. Add all site-specific
   split DNS suffixes to the rejection rule before using the example.
   It refuses single-label names, listed local suffixes and all reverse
   lookups. Only public queries should reach this forwarder.
4. Run `mosdns start -c mosdns.yaml` on the same host as the client.
   Test the loopback listeners before directing your router's public DNS
   upstream to `127.0.0.1:5354`. Keep the old upstream settings for rollback.
   Exclude the forwarder's upstream sockets from recursive DNS interception.
   If the primary must use the physical uplink, route its IP accordingly.

## Check the paths

Use a staging instance and an uncached name for each check. For example,
run `dig @127.0.0.1 -p 5354 example.org A` and repeat with `+tcp`.
Observe the primary, the local SOCKS listener and the exit separately.

| Condition | Expected result |
| --- | --- |
| Healthy primary or a timely negative answer | No backup query. |
| Primary unreachable or SERVFAIL | The exit connects to `9.9.9.9:443`. |
| Both ingress and primary DNS down | The client can try backup ingress IPs without resolving a name. The first DNS request may expire during the switch. |
| Primary and tunnel both unavailable | No direct Quad9 connection. Expect a failure or timeout. |
| Primary restored | s5dns returns after two successful probes. mosdns tries the primary on the next miss. |
| Query for `printer.lan` | REFUSED without an upstream query. |

The mosdns example uses per-query failover. A late primary may finish after the
backup starts. Each cache miss retries the primary during an outage.
The example does not coordinate outage state between requests or enforce
system-wide routing for applications with their own DNS settings.
