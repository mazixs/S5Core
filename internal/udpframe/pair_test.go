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
		if calls != 1 {
			t.Fatalf("got %d deliveries", calls)
		}
		var old *Pairs
		if old.Limit(1174) != 1174 || tx.Limit(1174) != MaxMessage {
			t.Fatal("wrong negotiated limits")
		}
		want := errors.New("fail")
		if err := tx.Send(d, 1174, func([]byte) error { return want }); !errors.Is(err, want) {
			t.Fatal(err)
		}
	})
}
