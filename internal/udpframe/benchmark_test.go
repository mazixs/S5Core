package udpframe

import (
	"encoding/binary"
	"testing"
)

// Each operation sends one datagram. In the burst case all slots fill
// before any second piece arrives. Return those pieces in reverse order.
func BenchmarkPairReassembly(b *testing.B) {
	b.Run("sequential", func(b *testing.B) { benchmarkPairs(b, 1) })
	b.Run("reordered16", func(b *testing.B) { benchmarkPairs(b, 16) })
}

func benchmarkPairs(b *testing.B, burst int) {
	var tx, rx Pairs
	var d [1450]byte
	var pending [16][header + len(d)/2]byte
	var sent, delivered uint64
	var index int
	receive := func(counter uint64, packet []byte) {
		want := counter/2 - 1
		if len(packet) != len(d) || binary.BigEndian.Uint64(packet[10:]) != want || binary.BigEndian.Uint64(packet[len(d)-8:]) != want {
			b.Fatal("mismatched pair")
		}
		delivered++
	}
	write := func(piece []byte) error {
		sent++
		if sent%2 == 1 || burst == 1 {
			rx.Receive(sent, piece, receive)
		} else {
			copy(pending[index][:], piece)
		}
		return nil
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(d)))
	b.ResetTimer()
	for i := range b.N {
		index = i % burst
		binary.BigEndian.PutUint64(d[10:], uint64(i))
		binary.BigEndian.PutUint64(d[len(d)-8:], uint64(i))
		if err := tx.Send(d[:], 1374, write); err != nil {
			b.Fatal(err)
		}
		if burst > 1 && (index == burst-1 || i == b.N-1) {
			for j := index; j >= 0; j-- {
				rx.Receive(2*uint64(i-index+j+1), pending[j][:], receive)
			}
		}
	}
	b.StopTimer()
	if delivered != uint64(b.N) || sent != 2*delivered {
		b.Fatalf("delivered %d messages from %d pieces", delivered, sent)
	}
}
