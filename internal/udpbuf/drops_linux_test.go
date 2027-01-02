package udpbuf

import (
	"net"
	"strings"
	"testing"
)

func TestSocketDropsIncludeOverflowWithoutAnotherDatagram(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			tx, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if err != nil {
				if host == "::1" {
					t.Skipf("no IPv6 loopback: %v", err)
				}
				t.Fatal(err)
			}
			defer tx.Close()
			rx, err := net.DialUDP("udp", nil, tx.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer rx.Close()
			if err := rx.SetReadBuffer(1024); err != nil {
				t.Fatal(err)
			}
			if drops, ok := procSocketDrops(rx); !ok || drops != 0 {
				t.Fatalf("new socket: %d %v", drops, ok)
			}
			var packet [1200]byte
			for range 64 {
				if _, err := tx.WriteToUDP(packet[:], rx.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
			}
			// No reads or further writes to rx. The last datagrams overflowed.
			drops, ok := SocketDrops(rx, true)
			if !ok || drops == 0 || drops >= 64 {
				t.Fatalf("overflow: %d %v", drops, ok)
			}
			if proc, ok := procSocketDrops(rx); !ok || proc != drops {
				t.Fatalf("procfs %d %v, want %d", proc, ok, drops)
			}
			if other, ok := SocketDrops(tx, true); !ok || other != 0 {
				t.Fatalf("unrelated socket: %d %v", other, ok)
			}
			if err := rx.Close(); err != nil {
				t.Fatal(err)
			}
			if _, ok := SocketDrops(rx, true); ok {
				t.Fatal("measured a closed socket")
			}
		})
	}
}

func TestSocketDropsRequireMatchingInodeAndCompleteRow(t *testing.T) {
	const prefix = "1169: 0100007F:A123 0100007F:0035 01 00000000:00000000 00:00000000 00000000 123 0 "
	const row = prefix + "123 2 0000000000000000 71\n"
	other := prefix + "1230 2 0000000000000000 3\n"
	if d, ok := parseSocketDrops(strings.NewReader(other+row), 123); !ok || d != 71 {
		t.Fatalf("drops %d %v", d, ok)
	}
	for _, input := range []string{
		other, strings.TrimSuffix(row, "\n"), prefix + "123 2 0\n", prefix + "123 2 0 -1\n",
		prefix + "123 2 0 4294967296\n", strings.Repeat(other, 1024) + row,
	} {
		if d, ok := parseSocketDrops(strings.NewReader(input), 123); ok {
			t.Fatalf("incomplete or missing row yielded %d", d)
		}
	}
}
