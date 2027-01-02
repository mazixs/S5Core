package udpframe

import (
	"bytes"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestPairDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx, rx := new(Pairs), new(Pairs)
		var pieces [][]byte
		capture := func(b []byte) error { pieces = append(pieces, bytes.Clone(b)); return nil }
		d := bytes.Repeat([]byte{9}, 1401)
		d[0], d[1], d[2] = 0, 0, 0
		if err := tx.Send(d, 1174, capture); err != nil || len(pieces) != 2 {
			t.Fatal(err, len(pieces))
		}
		calls := 0
		accept := func(counter uint64, b []byte) {
			calls++
			if !bytes.Equal(b, d) || counter != 85 {
				t.Fatalf("bad payload %d or counter %d", len(b), counter)
			}
		}
		rx.Receive(85, pieces[1], accept)
		rx.Receive(85, pieces[1], accept)
		rx.Receive(83, pieces[0][:header], accept)
		if calls != 0 {
			t.Fatal("partial frame reached application")
		}
		rx.Receive(83, pieces[0], accept)
		rx.Receive(85, pieces[1], accept)
		rx.Receive(83, pieces[0], accept)
		other := new(Pairs)
		other.Receive(83, pieces[0], accept)
		time.Sleep(2 * time.Second)
		other.Receive(85, pieces[1], accept)
		other.Receive(86, pieces[0], accept)
		if calls != 1 || other.Incomplete() != 1 || rx.Incomplete() != 0 {
			t.Fatalf("got %d deliveries, expired=%d, pending=%d", calls, other.Incomplete(), rx.Incomplete())
		}
		var old *Pairs
		if old.Limit(1174) != 1174 || tx.Limit(1174) != MaxMessage || old.Incomplete() != 0 {
			t.Fatal("wrong negotiated limits")
		}
		want := errors.New("fail")
		if err := tx.Send(d, 1174, func([]byte) error { return want }); !errors.Is(err, want) {
			t.Fatal(err)
		}
	})
}

func TestFullReassemblyEvictsOnlyTheOldestPendingMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx, rx := new(Pairs), new(Pairs)
		var pieces [][]byte
		for i := range 18 {
			d := bytes.Repeat([]byte{byte(i)}, 1450)
			if err := tx.Send(d, 1174, func(piece []byte) error {
				pieces = append(pieces, bytes.Clone(piece))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		var delivered [18]int
		receive := func(i int) {
			rx.Receive(uint64(i), pieces[i], func(_ uint64, b []byte) { delivered[b[0]]++ })
		}
		// The first arrival is neither the lowest message ID nor the one
		// that collides with number 17 under modulo indexing.
		receive(8)
		time.Sleep(time.Millisecond)
		// All later arrivals share a timestamp. At the second eviction
		// break the tie by message number, keeping the newly added pair.
		for i := range 18 {
			if i != 4 {
				receive(2 * i)
			}
		}
		for i := range 18 {
			receive(2*i + 1)
			receive(2 * i)
			receive(2*i + 1)
			want := 1
			if i == 4 || i == 0 {
				want = 0
			}
			if delivered[i] != want {
				t.Fatalf("message %d delivered %d times, want %d", i+1, delivered[i], want)
			}
		}
		if n := rx.Incomplete(); n != 2 {
			t.Fatalf("incomplete=%d, want only the two evicted messages", n)
		}
	})
}
