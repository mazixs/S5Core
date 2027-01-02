# Collecting a network incident

Use [netwatch](../../scripts/netwatch.py) on a Linux server for a bounded
observation. It reads host counters, inspects the named Docker container,
and reads the local metrics endpoint. It never restarts the server or
changes routes. Use the actual native UDP and metrics ports. The native
port identifies the shared socket in the per-process queue samples.

```sh
python3 scripts/netwatch.py --once --container s5core --native-port 41443 --metrics-port 8080
```

By default there are **no external checks**. An empty `external` array
means no observations. To use one or two controls supply literal IPs of
resolvers approved for direct checks on this network. Each check sends an
`example.com` IN A query over UDP 53 and opens TCP 443 without sending TLS.
Do not enable these probes on a client that requires all DNS through a
tunnel. The addresses are visible locally in command arguments. They are
recorded in the output as `resolver_a` and `resolver_b` in argument order.

```sh
python3 scripts/netwatch.py --network-only --resolver "$CONTROL_IP"
python3 scripts/netwatch.py --container s5core --native-port 41443 --metrics-port 8080 \
  --resolver "$CONTROL_IP" --resolver "$SECOND_CONTROL_IP" \
  --interval 10 --duration 1800 --output "$HOME/s5-incident-$(date -u +%Y%m%dT%H%M%SZ)"
```

Use a new private directory. The rotating log holds up to eight files
with an 8 MiB target per file. Keep raw records private. Container network
checks require access to its network namespace. A shared namespace uses
the host results. A failed inspect, namespace check or metrics scrape leaves
that observation unknown. Check the first sample before relying on a run.
Confirm that each control ordinarily answers both probes. The fixed DNS
check accepts the literal question owner or a pointer to that question
and one or more complete A records. It does not validate DNSSEC or test
an application's resolver, DoH, TLS or UDP delivery to a game.

## Checking for an extra hop

A computer can route a server IP to its physical gateway while that
gateway sends the connection through a different exit. To check for
this, set `KNOWN_EXIT_IPS=198.51.100.11,2001:db8::11` on the **receiving**
server, substituting the actual egress addresses of your other nodes.
The SDK setting is `ServerOptions.KnownExitIPs`. Leave it empty to disable
the diagnostic. It sends no probes and adds no protocol fields.

The first match on each leg produces a warning once per server instance.
Track subsequent matches in `s5core_known_exit_matches_total` on the
metrics endpoint or in netwatch's `local_metrics`. The two series use a
single label. No peer or account identifiers are added.

- `leg="tcp"` counts each TCP peer once after the configured authentication
  and request parsing. This includes the TCP control socket for UDP.
  Destination policy and actual application delivery may still fail.
- `leg="native"` counts a native association at most once. The server
  checks the current return address when the client reports hearing a
  native reply. Brief paths between notifications can be missed.

Compare deltas during an isolated test. A match can also mean shared
NAT or a planned proxy. A TLS frontend can hide the original TCP peer.
Zero matches cannot rule out an unknown exit. Inspect the router's
forwarding policy for **each** ingress IP, TCP port and native UDP port
before changing routes. The diagnostic never switches a route itself.

On 2026-12-21 five isolated Linux networks hosted a client, a forwarding
router, two servers and an echo endpoint. Mihomo v1.19.35 ran on the
client and router. The client always selected its physical gateway for
the receiving server. The router selectively sent forwarded packets to
a second S5Core client and exit. Each run carried two TCP streams and
one native association with 50 exchanges each.

| Forwarded through other exit | TCP matches | Native matches | Echoes per transport |
| --- | ---: | ---: | ---: |
| Neither | 0 | 0 | 150/150 |
| TCP only | 3 | 0 | 150/150 |
| UDP only | 0 | 1 | 150/150 |
| Both | 3 | 1 | 150/150 |

Both obfs and WSS gave the same counts. Minimal logging retained one
warning for each matching leg without the addresses or credentials.
An obfs run through both hops with the setting empty produced no series
and no warning. This checks the mechanism on a software router only.

## Checking the UDP reply address

On a Linux host with several IPs, compare the IP that received the probe
with the source of the reply. A connected UDP client can drop a reply from
another IP. On isolated loopback a socket listening on all addresses received
a probe on `127.0.0.2`, the default route picked `127.0.0.1` for the reply
and the connected sender timed out. Preserving the destination as the source
restored the echo.

On a wildcard listener, `Native UDP cannot read destination addresses`
means the server could not enable packet information at startup.
`Native UDP destination address missing` means an authenticated datagram
lacked that information. The second warning is limited to once per listener.
Check the socket options, network namespace and return route. If only one
ingress is intended, binding to that specific IP also removes the ambiguity.
A warning alone does not establish that the reply used the wrong address.

## What to preserve when it recurs

The [earlier incident report](../reports/node-d-connection-incidents-2026-10-05.md)
has disjoint windows of queue drops, setup timeouts and path changes.
There were still external UDP replies during one window. The available
aggregates cannot locate a fault on a particular route or source port.
Use the following triggers to capture the missing controls.

1. Establish a quiet five-minute baseline. Record the UTC clock offset,
   client and server revisions, selected ingress and exit aliases,
   transport, relay mode and whether the client uplink or gateway changed.
2. Mark the first user-visible stall, a new process start, a pair of
   consecutive failed controls, an increase in receive or queue drops, or
   a native-to-TCP switch. Keep at least two minutes on each side including
   the first successful exchange. A 10 s poll can miss a shorter outage.
3. At the same time compare an existing exchange, a new tunnel, and an
   approved independent control to the same test endpoint. Record first
   application byte, TCP RTT and retransmission deltas, game tick gaps
   and late ticks. If allowed, use two independent test source sockets
   and label them A and B. Keep their association with each path stable.
   Record changes of WAN lease, NAT mapping or selected route locally.
4. Subtract counters only within one container start and one socket inode.
   A smaller counter or changed identity starts a new interval. Kernel
   receive drops are namespace-wide. A native socket drop, a relay queue
   drop and a gap in the application stream are distinct observations.

| Simultaneous evidence | Next comparison |
| --- | --- |
| DNS fails while TCP 443 works | Test the configured resolver through its actual transport. Compare a fresh name with a known IP and check the response status. |
| Host controls work, container controls fail | Check namespace routes and DNS policy. Inspect resource and receive queue deltas before moving the endpoint. |
| Host and container controls work, one ingress fails | Compare the other configured ingress and an independent path. For a common provider outage require independent provider or console evidence. |
| Only one stable test socket fails | Repeat with another socket to the same destination. Check NAT state and path changes before blaming the server or a remote port. |
| TCP works but the game stalls during uploads | Compare TCP RTT, queue delay, first byte and late ticks under idle and loaded conditions. Check the link where the upload queue forms. |
| TCP setup succeeds but an established stream is silent | Check bytes awaiting acknowledgement, timeout events, half-close and a fresh application request. An idle socket alone does not establish failure. |

Share a short UTC timeline, revisions, alias mapping by role, deltas and
the checks that were unavailable. Exclude credentials, public addresses,
packet contents, labels identifying accounts and unrelated destinations.

## Recovery reference from 2026-12-21

The local candidate through PR #89 ran in three isolated Linux network
namespaces on WSL2. Client to server delay was 25 ms each way. A separate
destination returned known bytes. The local SOCKS caller used numeric
targets, authenticated upstream sessions and verified WSS certificates.
Prewarming was off. Read timeout was 30 s, tunnel dead timeout was 45 s.

For each transport, send 524,399 bytes after a one-byte selector, half-close
the application socket and check the full reversed response after a 150 ms
delay. Then reverse the shutdown order. Read 123,459 bytes through EOF and
write 262,213 more. The destination checked the full final write. Both
cases passed on both transports with zero active connections and no
half-close errors. A separate target reset after 300 ms raised the
half-close failure counter by one on each transport.

Select one established TCP flow by its test source port. Drop only that
flow in the server namespace and send 1,000 more bytes. Keep an independent
TCP and UDP exchange running to the same target. Time until local EOF or
reset, restore the route and measure a fresh TCP connect through first echo.

| Transport and direction blocked | Local close | Successful parallel TCP + UDP pairs | New first echo |
| --- | ---: | ---: | ---: |
| obfs client to server | 29.744 s | 118 | 203 ms |
| WSS client to server | 29.744 s | 118 | 256 ms |
| obfs both ways | 45.781 s | 182 | 203 ms |
| WSS both ways | 45.431 s | 180 | 255 ms |

With both directions blocked, the two packet counters advanced by 9 and
2 for obfs, 10 and 3 for WSS. Both clients recorded `closed_by=timeout`.
All parallel exchanges succeeded. Active connections returned to zero
after closing the controls. In a separate abrupt server process kill,
TCP and the UDP control channel closed within 35 ms. After restarting the
server, new sessions delivered ten TCP and ten UDP echoes per transport.
Each batch including setup took less than one second.

These are individual local runs. A reset on process death, prolonged
silence and an application reconnect have different timelines. Time an
actual WAN incident separately, including the application's own retry delay.
