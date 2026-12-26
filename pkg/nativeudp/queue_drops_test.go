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
	// A smaller wave never filled the reserve. Once it starts draining,
	// refilling the reserve on each read would still prolong a backlog.
	for range 80 {
		send()
	}
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.DataEnqueued == 210 })
	for range 16 {
		(<-s.Packets()).Release()
	}
	send()
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.DataQueueDrops == 66 })
	for range 64 {
		(<-s.Packets()).Release()
	}
	for range 128 {
		send()
	}
	waitForExtendedStats(t, hub, func(st ExtendedStats) bool { return st.DataEnqueued == 338 })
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
	if s.DataQueueDrops() != 66 || hub.ExtendedStats().DataQueueDrops != 66 || s.FinalLoss() != (Loss{}) {
		t.Fatalf("after removal: drops=%d hub=%+v loss=%+v", s.DataQueueDrops(), hub.ExtendedStats(), s.FinalLoss())
	}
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
