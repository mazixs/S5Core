# A routed link between two Linux hosts

Use this option when both peers explicitly agree to carry IP packets.
For a few ports, the [named TCP and UDP forwards](README.md) require less
host configuration. Both modes can share one authenticated session.
The connector still makes the only outbound session dial. Once connected,
either side can initiate traffic in the permitted networks.

## Before starting

Prepare identities as described in the [CLI guide](README.md). Use a
dedicated single-queue [Linux TUN interface](https://docs.kernel.org/networking/tuntap.html)
on each host. The administrator owns interface setup, routes and firewall
policy. The application opens the existing interface and never configures
the host. Run it as the interface owner, with access to `/dev/net/tun`.

Choose disjoint networks and keep the session IP reachable over the
original uplink. Confirm that your management connection and the peer's
public endpoint are outside the new routes. Use explicit firewall rules
for local services and forwarded traffic. The packet filter checks IP
addresses only. Trust the other peer to originate any host in its ranges.

## Host addresses

These examples assume a dedicated user named `s5link`, an unused device
name and a free address pair. Replace `192.0.2.10` with the listener address.
Run the network setup as administrator on **both** hosts.

```sh
ip tuntap add dev s5link mode tun user s5link
ip link set dev s5link mtu 1300 up
```

Add the local address and one route on **A**.

```sh
ip address add 10.255.0.1/32 dev s5link
ip route add 10.255.0.2/32 dev s5link src 10.255.0.1
```

Reverse the addresses on **B**.

```sh
ip address add 10.255.0.2/32 dev s5link
ip route add 10.255.0.1/32 dev s5link src 10.255.0.2
ip route get 192.0.2.10
```

The last command must show the original uplink. Start **A** as the device
owner from the directory containing its own credentials.

```sh
./s5reverse -listen 192.0.2.10:7443 -tun s5link \
  -local-net 10.255.0.1/32 -peer-net 10.255.0.2/32
```

Start **B** with its own credentials.

```sh
./s5reverse -connect 192.0.2.10:7443 -tun s5link \
  -local-net 10.255.0.2/32 -peer-net 10.255.0.1/32
```

Check `ping -c 3 10.255.0.2` from A, then test a service on that address.
A successful session handshake alone does not test the routed link.
Use the same MTU on both devices, at least 1280 for IPv6. A different MTU
or a missing service causes the connector to report a failed link open.

## Subnets and limits

For LANs behind the two gateways, configure IP forwarding and allow only
the intended traffic at both firewalls. Add the remote routes to the
gateways, return routes on the LANs and matching flags on both peers.
For example, keep the host pair above and add these networks.

| Site | Gateway route | Extra flags |
| --- | --- | --- |
| A | `ip route add 10.80.2.0/24 dev s5link` | `-local-net 10.80.1.0/24 -peer-net 10.80.2.0/24` |
| B | `ip route add 10.80.1.0/24 dev s5link` | `-local-net 10.80.2.0/24 -peer-net 10.80.1.0/24` |

For IPv6, add both endpoint prefixes, for example `fd80:1::/64` and
`fd80:2::/64`, with corresponding `ip -6 route` entries. Use a matching
route MTU on LAN hosts or allow path MTU discovery. The CLI carries
unicast IPv4 packets without IP options and IPv6 TCP, UDP and ICMPv6
with at most one Fragment header. It checks both source and destination
in both directions. Other traffic, including multicast, is discarded.
There is no Ethernet bridging, route exchange, automatic NAT or DNS setup.

Packets share one ordered stream over TCP. A lost segment can delay later
traffic in both UDP forwards and the routed link. Measure the application's
deadlines before choosing this mode for voice or games. A process restart
creates a fresh session after expiry. Packets sent during downtime can be
lost. Routes persist after exit. For this example stop both processes,
remove the routes you added and delete only the dedicated interface with
`ip tuntap del dev s5link mode tun` on each host.

## Reproduce the integration check

From the repository root on Linux, with Bash, iproute2, iputils, util-linux,
sysctl, Python 3.8+, OpenSSL 3+, TUN and unprivileged user and network
namespaces available, run the following.

```sh
go build -o /tmp/s5reverse-check ./cmd/s5reverse
bash scripts/reverse-netns.sh /tmp/s5reverse-check
```

The [test](../../scripts/reverse-netns.sh) creates two gateways and two LAN
hosts in disposable namespaces. It checks full-MTU IPv4 and IPv6 pings,
routed TCP and fragmented UDP, simultaneous named services, path loss and
a process restart on each side. All interfaces and forwarding changes are
confined to the test namespaces.
