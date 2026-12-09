package s5client

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mazixs/S5Core/pkg/transport/ws"
)

func TestWindowsWSSSpareAfterPeerClose(t *testing.T) {
	accepted := make(chan *ws.Conn, 2)
	up := ws.NewUpgrader(ws.UpgraderOpts{Path: "/ws"})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := up.Upgrade(w, r); err == nil {
			accepted <- c
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := clientParams{WSUrl: strings.Replace(server.URL, "https://", "wss://", 1) + "/ws",
		WSMinFrame: 256, WSMaxFrame: 4096, rootCAs: roots, DialTimeout: 2 * time.Second}
	spare, err := dialServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer spare.Close()
	peer := <-accepted
	defer peer.Close()

	const marker = "buffered"
	if _, err := peer.Write([]byte(marker)); err != nil {
		t.Fatal(err)
	}
	if hungUp(spare) {
		t.Fatal("live WSS spare was discarded")
	}
	if err := spare.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var data [len(marker)]byte
	if _, err := io.ReadFull(spare, data[:]); err != nil || string(data[:]) != marker {
		t.Fatalf("spare check consumed or damaged the next frame: %q, %v", data[:], err)
	}

	// Both a WebSocket frame and TLS close_notify precede the FIN.
	if _, err := peer.Write([]byte(marker)); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	awaitTrue(t, "the WSS spare's peer close", func() bool { return hungUp(spare) })

	pool := &prewarmPool{on: true}
	pool.spare = &spareConn{conn: spare, key: spareKey(cfg), born: pool.stamp(),
		maxAge: time.Minute, expire: time.AfterFunc(time.Hour, func() {})}
	c, reused, err := pool.take(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if reused || c == spare {
		t.Fatal("the next tunnel was given a closed WSS spare")
	}
	_ = (<-accepted).Close()
}

func TestWindowsSpareWithoutSocketState(t *testing.T) {
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()
	if hungUp(c) {
		t.Fatal("an unavailable socket state was treated as a peer close")
	}
}
