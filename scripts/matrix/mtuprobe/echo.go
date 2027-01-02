package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/mazixs/S5Core/scripts/matrix/internal/stand"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

type countKey struct {
	run  uint32
	size int
}

// Keep one bit per sequence number. Gaps and reordering are normal when
// the probe crosses a path MTU boundary.
type sequences map[uint32]uint64

func (s *sequences) first(seq uint32) bool {
	if *s == nil {
		*s = make(sequences)
	}
	word, bit := seq/64, uint64(1)<<(seq%64)
	if (*s)[word]&bit != 0 {
		return false
	}
	(*s)[word] |= bit
	return true
}

type count struct {
	Up              int `json:"up"`
	UpBad           int `json:"up_bad,omitempty"`
	Asked           int `json:"asked"`
	UpDup           int `json:"up_duplicates,omitempty"`
	AskDup          int `json:"ask_duplicates,omitempty"`
	ReplyErr        int `json:"reply_errors,omitempty"`
	upSeen, askSeen sequences
}

type echoState struct {
	mu     sync.Mutex
	counts map[countKey]*count
}

func (e *echoState) at(run uint32, size int) *count {
	k := countKey{run, size}
	c := e.counts[k]
	if c == nil {
		c = &count{}
		e.counts[k] = c
	}
	return c
}

func runEcho(args []string) {
	fs := flag.NewFlagSet("echo", flag.ExitOnError)
	udpAddr := fs.String("udp", "", "UDP address of the echo")
	httpAddr := fs.String("http", "", "HTTP address of the bulk origin")
	h3Addr := fs.String("h3", "", "UDP address of the HTTP/3 origin, on a bare socket")
	mgmt := fs.String("mgmt", "", "HTTP address that reports the counts")
	initial := fs.Uint("initial", 0, "InitialPacketSize of the HTTP/3 origin; 0 keeps the quic-go default")
	pmtud := fs.Bool("pmtud", true, "path MTU discovery of the HTTP/3 origin")
	must(fs.Parse(args))
	if *initial > 65535 {
		must(fmt.Errorf("invalid initial QUIC packet size"))
	}

	st := &echoState{counts: map[countKey]*count{}}
	if *udpAddr != "" {
		ua, err := net.ResolveUDPAddr("udp", *udpAddr)
		must(err)
		c, err := net.ListenUDP("udp", ua)
		must(err)
		_ = c.SetReadBuffer(8 << 20)
		_ = c.SetWriteBuffer(8 << 20)
		go st.serveUDP(c)
	}
	var mtu mtuLog
	if *httpAddr != "" {
		l, err := net.Listen("tcp", *httpAddr)
		must(err)
		go func() { must((&http.Server{Handler: bulkMux(), ReadHeaderTimeout: 10 * time.Second}).Serve(l)) }()
	}
	if *h3Addr != "" {
		ua, err := net.ResolveUDPAddr("udp", *h3Addr)
		must(err)
		pc, err := net.ListenUDP("udp", ua)
		must(err)
		cert, _, _ := stand.SelfSigned(ua.IP)
		srv := &http3.Server{Handler: bulkMux(),
			TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}),
			QUICConfig: &quic.Config{MaxIdleTimeout: 60 * time.Second, InitialPacketSize: uint16(*initial),
				DisablePathMTUDiscovery: !*pmtud, Tracer: mtu.tracer("server")}}
		go func() { must(srv.Serve(pc)) }()
	}
	m := http.NewServeMux()
	m.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) {
		run, err := strconv.ParseUint(r.URL.Query().Get("run"), 10, 32)
		if err != nil {
			http.Error(w, "invalid run", http.StatusBadRequest)
			return
		}
		out := map[string]count{}
		st.mu.Lock()
		for k, c := range st.counts {
			if k.run == uint32(run) {
				out[strconv.Itoa(k.size)] = *c
			}
		}
		st.mu.Unlock()
		writeTo(w, out)
	})
	m.HandleFunc("/mtu", func(w http.ResponseWriter, r *http.Request) { writeTo(w, mtu.take()) })
	must(http.ListenAndServe(*mgmt, m))
}

func (e *echoState) serveUDP(c *net.UDPConn) {
	b := make([]byte, 65535)
	back := make([]byte, 65535)
	for {
		n, a, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		kind, run, size, seq, ok := header(b[:n])
		if !ok {
			continue
		}
		e.mu.Lock()
		switch kind {
		case kindUp:
			v := e.at(run, size)
			if n != size {
				v.UpBad++
			} else if v.upSeen.first(seq) {
				v.Up++
			} else {
				v.UpDup++
			}
		case kindAsk:
			v := e.at(run, size)
			if v.askSeen.first(seq) {
				v.Asked++
			} else {
				v.AskDup++
			}
		}
		e.mu.Unlock()
		if kind == kindAsk && size >= hdrLen && size <= len(back) {
			putHeader(back, kindBack, run, size, seq)
			if _, err := c.WriteToUDPAddrPort(back[:size], a); err != nil {
				e.mu.Lock()
				e.at(run, size).ReplyErr++
				e.mu.Unlock()
			}
		}
	}
}

func writeTo(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return
	}
}

// bulkMux serves /bytes?n=N and takes /sink uploads, for TCP and HTTP/3.
func bulkMux() *http.ServeMux {
	m := http.NewServeMux()
	chunk := make([]byte, 64<<10)
	_, _ = rand.Read(chunk)
	m.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		if err != nil || n < 0 {
			http.Error(w, "invalid byte count", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		for n > 0 {
			k := min(n, int64(len(chunk)))
			if _, err := w.Write(chunk[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	m.HandleFunc("/sink", stand.Sink)
	return m
}

// mtuLog keeps the MTU updates of quic-go's path MTU discovery, by side.
type mtuLog struct {
	mu     sync.Mutex
	start  time.Time
	events []mtuEvent
}

type mtuEvent struct {
	Side string  `json:"side"`
	Conn int     `json:"conn"`
	AtMs float64 `json:"at_ms"`
	MTU  int     `json:"mtu"`
	Done bool    `json:"done"`
	Lost int     `json:"lost_so_far"`
}

func (l *mtuLog) take() []mtuEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]mtuEvent(nil), l.events...)
}

func (l *mtuLog) tracer(side string) func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
	var conns int
	return func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
		l.mu.Lock()
		conns++
		if l.start.IsZero() {
			l.start = time.Now()
		}
		l.mu.Unlock()
		return &mtuTrace{log: l, side: side, conn: conns}
	}
}

type mtuTrace struct {
	log  *mtuLog
	side string
	conn int
	lost int
}

func (t *mtuTrace) AddProducer() qlogwriter.Recorder { return t }
func (t *mtuTrace) Close() error                     { return nil }

func (t *mtuTrace) RecordEvent(e qlogwriter.Event) {
	t.log.mu.Lock()
	defer t.log.mu.Unlock()
	switch e := e.(type) {
	case qlog.PacketLost:
		t.lost++
	case qlog.MTUUpdated:
		t.log.events = append(t.log.events, mtuEvent{Side: t.side, Conn: t.conn,
			AtMs: float64(time.Since(t.log.start).Microseconds()) / 1000, MTU: e.Value, Done: e.Done, Lost: t.lost})
	}
}
