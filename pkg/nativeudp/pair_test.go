package nativeudp

import (
	"bytes"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/mazixs/S5Core/internal/udpframe"
)

// Delay the second piece of message 1 by up to 64 packets, the last point
// at which it can still open. Only one other message is incomplete at a
// time, even when messages 17 and 33 arrive before the delayed piece.
func TestDelayedPairWithinTheReplayWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, count := range []int{16, 17, 33} {
			client, server := pair(t)
			tx, rx := new(udpframe.Pairs), new(udpframe.Pairs)
			var wires [][]byte
			write := func(piece []byte) error {
				wire, err := client.Seal(nil, KindData, piece)
				if err != nil {
					return err
				}
				wires = append(wires, wire)
				return nil
			}
			message := func(id int) []byte {
				d := bytes.Repeat([]byte{byte(id)}, 1499)
				copy(d, []byte{0, 0, 0, 1, 192, 0, 2, 1, 1, 187})
				return d
			}
			for id := 1; id <= count; id++ {
				if err := tx.Send(message(id), client.MaxPayload(), write); err != nil {
					t.Fatal(err)
				}
			}
			if len(wires) != 2*count {
				t.Fatalf("%d messages split into %d packets", count, len(wires))
			}

			var got []int
			receive := func(wire []byte) {
				p, err := server.Open(wire)
				if err != nil {
					t.Fatal(err)
				}
				rx.Receive(p.Counter, p.Data, func(counter uint64, d []byte) {
					id := int(counter/2) + 1
					if counter%2 != 1 || !bytes.Equal(d, message(id)) {
						t.Fatalf("incorrect reassembly at counter %d", counter)
					}
					got = append(got, id)
				})
			}
			receive(wires[0])
			for _, wire := range wires[2:] {
				receive(wire)
			}
			receive(wires[1])
			wantLoss(t, "after the delayed piece", server.FinalLoss(), 0, 1)
			want := append(span(2, count), 1)
			if !slices.Equal(got, want) {
				t.Errorf("%d messages: delivered %v, want %v", count, got, want)
			}
			if n := rx.Incomplete(); n != 0 {
				t.Errorf("%d messages: %d incomplete, want zero", count, n)
			}
		}
	})
}
