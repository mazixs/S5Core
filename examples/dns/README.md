# DNS failover through S5Core

Use this example for applications that look up names locally before
connecting. It runs [mosdns v5.3.4](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4)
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
| Primary restored | The next uncached query tries the primary first. |
| Query for `printer.lan` | REFUSED without an upstream query. |

This is per-query failover. A late primary may still finish after the
backup starts. Each cache miss retries the primary during an outage.
The example does not coordinate outage state between requests or enforce
system-wide routing for applications with their own DNS settings.
