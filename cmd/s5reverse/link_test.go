package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

func TestDatagramAndRouteConfiguration(t *testing.T) {
	const base = "-connect 192.0.2.10:7443 "
	for _, args := range []string{
		"-udp-forward x=0.0.0.0:123",
		"-udp-target x=192.0.2.2:456",
		"-udp-target x=127.0.0.1:42 -udp-forward y=127.0.0.1:42",
		"-udp-forward x=127.0.0.1:42 -udp-forward x=127.0.0.1:43",
		"-udp-target x=127.0.0.1:53 -peer-net 10.1.0.0/16",
		"-tun lab -peer-net 10.1.0.0/16",
		"-local-net 10.2.0.0/16 -peer-net 10.1.0.0/16",
		"-tun dev%d -local-net 10.2.0.0/16 -peer-net 10.1.0.0/16",
		"-tun lab -local-net 10.2.0.0/16 -peer-net 10.2.1.0/24",
		"-tun lab -local-net 10.2.0.0/16 -peer-net 192.0.2.0/24",
		"-tun lab -local-net 10.2.0.0/16 -peer-net fd00::/64",
		"-tun lab -local-net 10.2.0.0/16 -peer-net 10.1.0.0/16 -peer-net 10.1.1.0/24",
	} {
		if _, err := parseConfig(strings.Fields(base+args), io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	cliConfig(t, strings.Fields(base+"-udp-forward x=127.0.0.1:42")...)
	cliConfig(t, strings.Fields(base+"-forward x=127.0.0.1:42 -udp-forward x=127.0.0.1:42")...)
	_, err := parseConfig(strings.Fields(base+"-tun lab -local-net 10.1.0.1/32 -peer-net 10.2.0.1/32 -local-net fd01::1/128 -peer-net fd02::1/128"), io.Discard)
	if (err == nil) != (runtime.GOOS == "linux") {
		t.Fatalf("platform TUN config: %v", err)
	}
	for _, network := range []string{"0.0.0.0/0", "::/0", "127.0.0.1/32", "fe80::/64", "10.1.1.3/24", "::ffff:10.1.1.1/128", "224.0.0.0/4", "10.1.2.3"} {
		var nets networks
		if nets.add(network) == nil {
			t.Errorf("accepted %q", network)
		}
	}
}

func packetLANs() (networks, networks) {
	return networks{netip.MustParsePrefix("10.1.1.0/24"), netip.MustParsePrefix("fd01::/64")},
		networks{netip.MustParsePrefix("10.1.2.0/24"), netip.MustParsePrefix("fd02::/64")}
}

func ipPacket(from, to string) []byte {
	src, dst := netip.MustParseAddr(from), netip.MustParseAddr(to)
	if src.Is4() {
		b := make([]byte, 28)
		b[0], b[3], b[9] = 0x45, 28, 17
		copy(b[12:], src.AsSlice())
		copy(b[16:], dst.AsSlice())
		b[25] = 8
		return b
	}
	b := make([]byte, 56)
	b[0], b[5], b[6] = 0x60, 16, 17
	copy(b[8:], src.AsSlice())
	copy(b[24:], dst.AsSlice())
	return b
}

func TestIPFilterChecksBothEndsAndHeaderBoundaries(t *testing.T) {
	a, b := packetLANs()
	v4, v6 := ipPacket("10.1.1.1", "10.1.2.1"), ipPacket("fd01::1", "fd02::1")
	frag := bytes.Clone(v6)
	frag[6], frag[40] = 44, 17
	for _, valid := range [][]byte{v4, v6, frag} {
		if !permitIP(valid, a, b) || permitIP(valid, b, a) {
			t.Fatalf("wrong direction %x", valid)
		}
		for n := range len(valid) {
			if permitIP(valid[:n], a, b) {
				t.Fatalf("accepted truncation at byte %d", n)
			}
		}
	}
	opts := bytes.Clone(v4)
	opts[0] = 0x46
	route := bytes.Clone(v6)
	route[6] = 43
	frag[40] = 43
	for _, invalid := range [][]byte{
		opts, route, frag, append(bytes.Clone(v4), 0),
		ipPacket("10.1.1.0", "10.1.2.1"), ipPacket("10.1.1.1", "10.1.2.255"),
		ipPacket("10.1.3.1", "10.1.2.1"), ipPacket("10.1.1.1", "10.1.3.1"),
		ipPacket("::ffff:10.1.1.1", "fd02::1"), ipPacket("fd01::1", "fd03::1"),
	} {
		if permitIP(invalid, a, b) {
			t.Errorf("accepted %x", invalid)
		}
	}
}

type shortDevice struct{}

func (shortDevice) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestTUNFramesAreBoundedAndIndependent(t *testing.T) {
	a, b := packetLANs()
	valid := ipPacket("10.1.1.1", "10.1.2.1")
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(valid)))
	frame = append(frame, valid...)
	var wire, dev bytes.Buffer
	var stats packetCounts
	if err := copyIP(bytes.NewReader(valid), &wire, len(valid), a, b, true, &stats); !errors.Is(err, io.EOF) || !bytes.Equal(wire.Bytes(), frame) || stats.packets != 1 {
		t.Fatalf("send: %x %+v %v", wire.Bytes(), stats, err)
	}
	spoofed := bytes.Clone(frame)
	spoofed[14] = 11
	stream := io.MultiReader(bytes.NewReader(spoofed), &wire, bytes.NewReader(frame))
	stats = packetCounts{}
	if err := copyIP(iotest.OneByteReader(stream), &dev, len(valid), a, b, false, &stats); !errors.Is(err, io.EOF) || !bytes.Equal(dev.Bytes(), bytes.Repeat(valid, 2)) || stats != (packetCounts{2, 1}) {
		t.Fatalf("receive: %x %+v %v", dev.Bytes(), stats, err)
	}
	for _, bad := range [][]byte{{0}, {0, 0}, {0, 29}, {255, 255}, frame[:len(frame)-1]} {
		stats = packetCounts{}
		dev.Reset()
		if err := copyIP(bytes.NewReader(bad), &dev, len(valid), a, b, false, &stats); err == nil || errors.Is(err, io.EOF) || dev.Len() != 0 {
			t.Errorf("invalid framing %x: %v", bad, err)
		}
	}
	if err := copyIP(bytes.NewReader(frame), shortDevice{}, len(valid), a, b, false, &stats); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
}

func TestTUNRelayStopsOnCancellationOrInvalidFrame(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			dev, app := net.Pipe()
			conn, remote := net.Pipe()
			done := make(chan error, 1)
			a, b := packetLANs()
			go func() {
				done <- (l3Config{local: a, peer: b}).relay(ctx, dev, func() { closeEndpoint(dev) }, conn, 1300)
			}()
			// Make both readers block before triggering either shutdown path.
			synctest.Wait()
			if cancelFirst {
				cancel()
			} else {
				_ = remote.SetWriteDeadline(time.Now().Add(2 * time.Second))
				if _, err := remote.Write([]byte{0xff, 0xff}); err != nil {
					cancel()
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if err == nil {
					t.Error("expected terminal read error")
				}
			case <-time.After(2 * time.Second):
				t.Error("blocked packet reader survived link closure")
			}
			cancel()
			closeEndpoint(app)
			closeEndpoint(remote)
		})
	}
}
