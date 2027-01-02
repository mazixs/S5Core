package nativeudp

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"
)

// Run with -benchtime=12x. One association pauses through a 128-packet
// wave or reads four packets after every 16 arrivals. A second association
// on the same socket keeps receiving throughout. Latency is measured from
// sealing to dequeue on loopback, not a game RTT. Drops are reported apart
// from latency percentiles of delivered packets.
func BenchmarkHubIngress(b *testing.B) {
	for _, tc := range []struct {
		name string
		wave int
		read bool
	}{
		{"128", 128, false},
		{"128-interleaved", 128, true},
		{"1024", 1024, true},
		{"8192", 8192, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			wave := tc.wave
			h, sender, data, socket := benchHub(b)
			peer, server := pairOf(b, 11)
			control := h.RegisterPeer(server.keys, netip.MustParseAddr("127.0.0.1"))
			defer h.Remove(control)
			write := func(wire []byte) error { _, err := socket.Write(wire); return err }
			var body [928]byte
			wait := make([]time.Duration, 0, wave*b.N)
			other := make([]time.Duration, 0, wave*b.N/16)
			var peak, late int
			start := time.Now()
			receive := func() {
				p := <-data.Packets()
				elapsed := time.Since(start) - time.Duration(binary.LittleEndian.Uint64(p.Data))
				p.Release()
				wait = append(wait, elapsed)
				if elapsed > time.Second/64 {
					late++
				}
			}
			b.ResetTimer()
			for w := range b.N {
				for i := range wave {
					binary.LittleEndian.PutUint64(body[:], uint64(time.Since(start)))
					if err := sender.SealWrite(KindData, body[:], write); err != nil {
						b.Fatal(err)
					}
					if (i+1)%16 != 0 {
						continue
					}
					at := time.Now()
					if err := peer.SealWrite(KindData, body[:64], write); err != nil {
						b.Fatal(err)
					}
					select {
					case p := <-control.Packets():
						other = append(other, time.Since(at))
						p.Release()
					case <-time.After(2 * time.Second):
						b.Fatal("the control association stalled")
					}
					peak = max(peak, len(data.Packets()))
					if tc.read {
						if len(data.Packets()) < 4 {
							b.Fatal("missing data ahead of the control packet")
						}
						for range 4 {
							receive()
						}
					}
				}
				// A control packet can overtake data on the loopback socket.
				want := uint64((w + 1) * (wave + wave/16))
				deadline := time.Now().Add(time.Second)
				for {
					st := h.ExtendedStats()
					if st.DataEnqueued+st.DataQueueDrops == want {
						break
					}
					if time.Now().After(deadline) {
						b.Fatalf("missing packets before the queue: %+v", st)
					}
					runtime.Gosched()
				}
				for len(data.Packets()) != 0 {
					receive()
				}
			}
			b.StopTimer()
			if len(wait)+int(data.DataQueueDrops()) != b.N*wave || len(other) != b.N*wave/16 ||
				control.DataQueueDrops() != 0 || data.Loss().Lost != 0 {
				b.Fatalf("unaccounted ingress: %+v", h.ExtendedStats())
			}
			b.ReportMetric(float64(len(wait)), "delivered")
			b.ReportMetric(float64(data.DataQueueDrops()), "drops")
			b.ReportMetric(float64(peak), "peak")
			b.ReportMetric(float64(data.Loss().Late), "reordered")
			b.ReportMetric(float64(late), "over_15.625ms")
			for name, series := range map[string][]time.Duration{"data": wait, "control": other} {
				slices.Sort(series)
				for _, p := range []int{95, 99} {
					v := series[(p*len(series)+99)/100-1]
					b.ReportMetric(float64(v)/float64(time.Millisecond), fmt.Sprintf("%s_p%d_ms", name, p))
				}
			}
		})
	}
}
