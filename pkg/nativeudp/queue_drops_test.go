package nativeudp

import (
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestProbeACKWriteFailuresAreCountedAndWriterRecovers(t *testing.T) {
	hub, err := Listen("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	write := hub.write
	failed := 0
	hub.write = func(wire, oob []byte, to netip.AddrPort) error {
		if failed < 2 {
			failed++
			return syscall.ENOBUFS
		}
		return write(wire, oob, to)
	}
	client, server := pair(t)
	s := hub.RegisterPeer(server.keys, netip.MustParseAddr("127.0.0.1"))
	defer hub.Remove(s)
	c := dialHub(t, hub)
	for range 2 {
		if err := client.SealWriteProbe(Probe{}, func(wire []byte) error { _, err := c.Write(wire); return err }); err != nil {
			t.Fatal(err)
		}
	}
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.ProbeACKWriteErrors == 2 })
	if st := hub.ExtendedStats(); st.ReadErrors != 0 || st.ProbeACKQueueDrops != 0 || st.Accepted != 2 {
		t.Fatalf("a socket write failure was attributed to another stage: %+v", st)
	}
	if err := client.SealWriteProbe(Probe{}, func(wire []byte) error { _, err := c.Write(wire); return err }); err != nil {
		t.Fatal(err)
	}
	var wire [MaxWire]byte
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c.Read(wire[:])
	if err != nil {
		t.Fatal("ACK writer did not recover:", err)
	}
	if p, err := client.Open(wire[:n]); err != nil || p.Kind != KindProbeAck || hub.ExtendedStats().ProbeACKWriteErrors != 2 {
		t.Fatal("recovered ACK or error accounting is incorrect")
	}
}

func TestDataQueueDropsAreCountedAndTheQueueRecovers(t *testing.T) {
	client, server := pair(t)
	hub, err := Listen("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	s := hub.RegisterPeer(server.keys, netip.MustParseAddr("127.0.0.1"))
	defer hub.Remove(s)
	control, other := pairOf(t, 11)
	quiet := hub.RegisterPeer(other.keys, netip.MustParseAddr("127.0.0.1"))
	defer hub.Remove(quiet)
	c := dialHub(t, hub)
	send := func() {
		t.Helper()
		if err := client.SealWrite(KindData, []byte("game"), func(wire []byte) error { _, err := c.Write(wire); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// No reader on this association during the wave. The hub must accept
	// the first 128, report every excess packet, and still serve a peer.
	for range 192 {
		send()
	}
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.DataEnqueued+st.DataQueueDrops == 192 })
	st := hub.ExtendedStats()
	if st.Accepted != 192 || st.DataEnqueued != 128 || st.DataQueueDrops != 64 || st.ProbeACKQueueDrops != 0 || len(s.packets) != 128 {
		t.Fatalf("full queue: %+v, pending=%d", st, len(s.packets))
	}
	if s.DataQueueDrops() != 64 || quiet.DataQueueDrops() != 0 || s.Loss() != (Loss{}) {
		t.Fatalf("queue drops by session: busy=%d quiet=%d, path loss=%+v", s.DataQueueDrops(), quiet.DataQueueDrops(), s.Loss())
	}
	if err := control.SealWrite(KindData, []byte("control"), func(wire []byte) error { _, err := c.Write(wire); return err }); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-quiet.Packets():
		if string(p.Data) != "control" {
			t.Fatal("data crossed associations")
		}
		p.Release()
	case <-time.After(time.Second):
		t.Fatal("a full input queue blocked a different association")
	}
	// A continuously overloaded reader gets no new burst allowance until
	// it catches up. At 64 outstanding, one more must be refused.
	for range 64 {
		(<-s.Packets()).Release()
	}
	send()
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.DataQueueDrops == 65 })
	(<-s.Packets()).Release()
	send()
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.DataEnqueued == 130 })
	if len(s.packets) != 64 {
		t.Fatalf("steady backlog=%d, want 64", len(s.packets))
	}
	for range 64 {
		(<-s.Packets()).Release()
	}
	for range 128 {
		send()
	}
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.DataEnqueued == 130+128 })
	for range 128 {
		p := <-s.Packets()
		if string(p.Data) != "game" {
			t.Fatal("wrong payload after recovery")
		}
		p.Release()
	}
	hub.Remove(s)
	// A packet already settled by the reader can reach the overflow
	// accounting step after Remove. Neither final count may move.
	hub.recordDataQueueDrop(s)
	if s.DataQueueDrops() != 65 || hub.ExtendedStats().DataQueueDrops != 65 || s.FinalLoss() != (Loss{}) {
		t.Fatalf("after removal: drops=%d hub=%+v loss=%+v", s.DataQueueDrops(), hub.ExtendedStats(), s.FinalLoss())
	}
}

func TestDataQueuePartiallyDrainedBurst(t *testing.T) {
	client, server := pair(t)
	hub, err := Listen("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	s := hub.RegisterPeer(server.keys, netip.MustParseAddr("127.0.0.1"))
	defer hub.Remove(s)
	c := dialHub(t, hub)
	write := func(wire []byte) error { _, err := c.Write(wire); return err }
	var total uint64
	send := func(n, pending int, drops uint64) {
		t.Helper()
		for range n {
			if err := client.SealWrite(KindData, []byte("game"), write); err != nil {
				t.Fatal(err)
			}
		}
		total += uint64(n)
		waitForExtendedStats(t, hub, func(st ExtendedStats) bool {
			return st.DataEnqueued+st.DataQueueDrops == total
		})
		st := hub.ExtendedStats()
		if len(s.packets) != pending || st.DataQueueDrops != drops || s.DataQueueDrops() != drops || s.Loss() != (Loss{}) {
			t.Fatalf("after %d sends: pending=%d (want %d), drops=%d (want %d), hub=%+v loss=%+v",
				total, len(s.packets), pending, s.DataQueueDrops(), drops, st, s.Loss())
		}
	}
	drainTo := func(depth int) {
		for len(s.packets) > depth {
			(<-s.Packets()).Release()
		}
	}
	// Interleave a short read with one 128-packet wave. The reader
	// must not forfeit the 48 unused reserve admissions or earn 8 more.
	send(80, 80, 0)
	drainTo(72)
	send(48, 120, 0)
	send(8, 120, 8)
	// Sustained overload: reads leaving 33 pending cannot replenish
	// the reserve. Each round must settle at 64 outstanding.
	for i := range 4 {
		drainTo(33)
		send(32, 64, uint64(9+i))
	}
	// Independent waves can arrive before the channel empties. At
	// half the steady backlog the receiver has caught up enough.
	for range 3 {
		drainTo(32)
		send(96, 128, 12)
	}
	drainTo(0)
}

func TestProbeACKQueueDropsAreCountedWithoutBlockingData(t *testing.T) {
	hub, err := Listen("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	release := make(chan struct{})
	defer close(release)
	stalled := make(chan struct{}, 1)
	write := hub.write
	hub.write = func(wire, oob []byte, to netip.AddrPort) error {
		select {
		case stalled <- struct{}{}:
		default:
		}
		<-release
		return write(wire, oob, to)
	}
	client, server := pair(t)
	s := hub.RegisterPeer(server.keys, netip.MustParseAddr("127.0.0.1"))
	defer hub.Remove(s)
	c := dialHub(t, hub)
	sendProbe := func() {
		t.Helper()
		if err := client.SealWriteProbe(Probe{}, func(wire []byte) error { _, err := c.Write(wire); return err }); err != nil {
			t.Fatal(err)
		}
	}
	sendProbe()
	select {
	case <-stalled:
	case <-time.After(time.Second):
		t.Fatal("the ACK writer did not stall")
	}
	const lost = 9
	for range ackQueue + lost {
		sendProbe()
	}
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.ProbeACKQueueDrops == lost })
	st := hub.ExtendedStats()
	if st.Accepted != 1+ackQueue+lost || len(hub.acks) != ackQueue || st.DataQueueDrops != 0 {
		t.Fatalf("ACK queue: %+v, pending=%d", st, len(hub.acks))
	}
	otherClient, otherServer := pairOf(t, 10)
	other := hub.RegisterPeer(otherServer.keys, netip.MustParseAddr("127.0.0.1"))
	defer hub.Remove(other)
	if err := otherClient.SealWrite(KindData, []byte("other game"), func(wire []byte) error { _, err := c.Write(wire); return err }); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-other.Packets():
		defer p.Release()
		if string(p.Data) != "other game" {
			t.Fatal("data changed")
		}
	case <-time.After(time.Second):
		t.Fatal("a full ACK queue blocked another session")
	}
}
