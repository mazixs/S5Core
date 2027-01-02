# Fail closed when TUN disappears

A proxy group has no control over a connection the operating system
routes around it. A Linux client can keep a separate output filter in
place before a TUN device exists, while it runs and after it exits.

[locked-client.nft](locked-client.nft) is the exact fixture for one
dedicated Linux network namespace. The addresses and port numbers
differ from the two-host example. **Loading it on a live host can
disconnect remote management and block unrelated applications.** Use
a disposable namespace with local console access for testing.

## Scope

- The TUN interface is `s5lab`. Applications use its IPv4 and IPv6
  defaults. Loopback connects local applications, Mihomo, s5client and
  the DNS forwarder.
- The static IPv4 uplink is `physical`. More specific physical routes
  pin the three server IPs and the primary DoH endpoint outside TUN.
  Only the listed TCP listeners, native UDP port and pinned primary
  HTTPS endpoint are allowed on that uplink.
- The backup DoH endpoint has no physical exception. It uses the local
  SOCKS client. No external plaintext DNS is allowed.
- Replace interface names, every allowed address and ports together
  with the routes. For multiple hosts account for every alternate,
  WebSocket listener and advertised native UDP port. The policy covers
  local output only. A router needs a separate forwarding policy.
- No DHCP, direct LAN access, IPv6 uplink or remote management is
  included. Any local process can reach the listed sockets. The filter
  cannot verify the process, server identity or application protocol.

## Check the policy

In the isolated client namespace, inspect the existing rules, confirm the
test table name is unused and check the file with
`nft -c -f locked-client.nft`. Load it with `nft -f locked-client.nft`
before launching applications. Inspect `nft list table inet s5core_client`
and counters on the peer. Keep the table in place during restarts.
After stopping test applications, remove this test table alone with
`nft delete table inet s5core_client`. Removing it restores the prior
routing exposure. No host configuration or persistence is installed by
the example.

In two local runs on 2026-12-21, both physical default routes stayed
available. Before loading the table a peer counted seven control packets
in each run, covering IPv4 and IPv6 TCP and UDP, direct backup HTTPS,
plain DNS to the primary and a non-allowed ingress port. The peer
discarded those controls inside the lab. Repeating them before TUN
startup and after TUN disappeared added zero packets to the peer.

Mihomo v1.19.35 carried dual-stack TCP and UDP echoes through the exit
with WSS and with obfs. After s5client stopped, new echoes and a fresh
system DNS lookup failed. After Mihomo exited, both address families
selected the physical defaults and the policy blocked direct delivery.
The WSS run used normal shutdown and the obfs run terminated both
processes abruptly. Restart restored both families and the tunneled
backup resolver in each run. These checks cover Linux local output in
the tested topology. They give no assurance about a Windows firewall
or a router forwarding traffic from other clients.
