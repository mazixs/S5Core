# Windows TCP timeouts and local ICMP replies

Two local tests on Windows amd64 separated a missing TCP acknowledgement
from a fast ICMP reply. Neither required a remote VPN, a running game or
changes to system routes.

## TCP with unacknowledged data

A Windows client used `tcptune.ForStream` on an established IPv4 loopback
connection to a WSL peer. The client read back `TCP_MAXRTMS`. After a short
handshake, the peer installed a receive filter on that accepted socket only
and sent a ready marker. The client then wrote 1,024 bytes. Samples every
100 ms showed all 1,024 bytes outstanding and one timeout episode in each
run. The read ended with a Winsock timeout before the Go deadline.

| Socket setting | Go deadline | Elapsed since write | Retransmitted bytes |
| ---: | ---: | ---: | ---: |
| 5,000 ms | 18 s | 5.041 s | 4,096 |
| 45,000 ms | 98 s | 45.037 s | 7,168 |

These are single observations with a silent receiver and outstanding data.
They give no bound on a completely idle socket or on the time a proxy needs
to reconnect an application.

## Which stack answers ping

The installed tun2socks v2.7.0 binary reported Go 1.26.3 and revision
[`8dda19e`](https://github.com/xjasonlyu/tun2socks/tree/8dda19e8e4613e014f0b12f3e624fdff5e5f23b3).
A separate Go 1.27.5 test used that source revision and the same gVisor
revision (`69c2d17aea96`). It passed an in-memory device to the
[Windows I/O endpoint](https://github.com/xjasonlyu/tun2socks/blob/v2.7.0/core/device/tun/tun_wireguard.go)
with MTU 1,500 and called `core.CreateStack`. No physical network or
Wintun driver participated.

The test sent ICMP echo requests to documentation addresses. Each reply
had to reverse the addresses and preserve the identifier, sequence and
payload with valid checksums. The two configurations used separate stacks.

| Configuration | IPv4 replies | IPv6 replies | TCP or UDP calls during ping | Separate UDP control |
| --- | ---: | ---: | ---: | ---: |
| Default | 9/9 | 3/3 | 0 | 1/1 |
| Test handler consumed offered ICMP packets | 0/9 | 3/3 | 0 | 1/1 |

The [packet handler](https://github.com/xjasonlyu/tun2socks/blob/v2.7.0/core/icmp.go)
received only the nine IPv4 requests in the second run. The installed
[`v2.7.0` CLI](https://github.com/xjasonlyu/tun2socks/blob/v2.7.0/main.go)
has no option for this handler. Check the actual route before interpreting
a ping. A routed TCP or UDP response with a known payload is stronger
evidence of delivery to the far end. These tests say nothing about how a
particular game ranks regions.
