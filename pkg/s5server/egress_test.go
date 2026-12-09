package s5server

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
)

func TestValidateEgressIP(t *testing.T) {
	for _, invalid := range []string{"host.example", "127.0.0.1:42", "192.0.2.0/24", "0.0.0.0", "::", "ff02::1"} {
		err := ValidateConfigWithOptions(Config{}, ServerOptions{EgressIP: invalid})
		if err == nil || !strings.Contains(err.Error(), "PROXY_EGRESS_IP") {
			t.Errorf("EgressIP %q: got %v, want validation error", invalid, err)
		}
	}
}

func TestFixedEgressIP(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		testFixedEgressIP(t, secondLoopbackIP(t), net.IPv4(127, 0, 0, 1))
	})
	t.Run("IPv6", func(t *testing.T) {
		probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		_ = probe.Close()
		testFixedEgressIP(t, net.IPv6loopback, net.IPv6loopback)
	})
}

func testFixedEgressIP(t *testing.T, egress, targetIP net.IP) {
	t.Helper()
	cfg := Config{Port: anyPort, ListenIP: "127.0.0.1"}
	srv := startServerWithOptions(t, cfg, ServerOptions{EgressIP: egress.String()})
	proxy := net.JoinHostPort("127.0.0.1", plainPortOf(t, srv))
	dialProxy := func(t *testing.T) net.Conn {
		t.Helper()
		stream, err := net.DialTimeout("tcp4", proxy, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
		return stream
	}

	t.Run("TCP CONNECT", func(t *testing.T) {
		target, err := net.ListenTCP("tcp", &net.TCPAddr{IP: targetIP})
		if err != nil {
			t.Fatal(err)
		}
		defer target.Close()
		_ = target.SetDeadline(time.Now().Add(5 * time.Second))
		addr := target.Addr().(*net.TCPAddr)
		dest := &socks5.AddrSpec{IP: addr.IP, Port: addr.Port}
		if code := socksOver(t, dialProxy(t), socks5.ConnectCommand, socks5.AppendUDPHeader(nil, dest)[3:]); code != 0 {
			t.Fatalf("CONNECT reply code %d", code)
		}
		peer, err := target.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		if got := peer.RemoteAddr().(*net.TCPAddr).IP; !got.Equal(egress) {
			t.Fatalf("target sees TCP peer %s, want %s", got, egress)
		}
	})

	for _, tc := range []struct {
		name string
		cmd  byte
	}{{"UDP ASSOCIATE", socks5.AssociateCommand}, {"UDP over TCP", socks5.UDPTunnelCommand}} {
		t.Run(tc.name, func(t *testing.T) {
			target, err := net.ListenUDP("udp", &net.UDPAddr{IP: targetIP})
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			_ = target.SetReadDeadline(time.Now().Add(5 * time.Second))
			stream := dialProxy(t)
			if _, err := stream.Write([]byte{5, 1, 0, 5, tc.cmd, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
				t.Fatal(err)
			}
			var reply [12]byte
			if _, err := io.ReadFull(stream, reply[:]); err != nil || reply[3] != 0 {
				t.Fatalf("UDP setup reply %x: %v", reply, err)
			}
			addr := target.LocalAddr().(*net.UDPAddr)
			datagram := socksDatagram(&socks5.AddrSpec{IP: addr.IP, Port: addr.Port}, []byte("hello"))
			if tc.cmd == socks5.AssociateCommand {
				relayIP := net.IP(reply[6:10])
				if !relayIP.Equal(net.IPv4(127, 0, 0, 1)) {
					t.Fatalf("advertised IP %s, want the ingress IP", relayIP)
				}
				relay := &net.UDPAddr{IP: relayIP, Port: int(binary.BigEndian.Uint16(reply[10:]))}
				client, err := net.DialUDP("udp4", nil, relay)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				if _, err := client.Write(datagram); err != nil {
					t.Fatal(err)
				}
			} else {
				frame := binary.BigEndian.AppendUint16(nil, uint16(len(datagram)))
				if _, err := stream.Write(append(frame, datagram...)); err != nil {
					t.Fatal(err)
				}
			}
			var buf [64]byte
			n, peer, err := target.ReadFromUDP(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) != "hello" || !peer.IP.Equal(egress) {
				t.Fatalf("target received %q from %s, want hello from %s", buf[:n], peer, egress)
			}
		})
	}
}

func secondLoopbackIP(t *testing.T) net.IP {
	t.Helper()
	ip := net.IPv4(127, 0, 0, 2)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Skipf("second loopback address unavailable: %v", err)
	}
	_ = socket.Close()
	return ip
}
