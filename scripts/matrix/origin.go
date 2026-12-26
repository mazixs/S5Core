package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/mazixs/S5Core/scripts/matrix/internal/stand"
	"github.com/quic-go/quic-go/http3"
)

const largeSize = 8 << 20

var (
	smallBody = []byte("s5core-matrix-small-body")
	largeBody = bytes.Repeat([]byte("0123456789abcdef"), largeSize/16)
)

type origin struct {
	HTTP     string `json:"http,omitempty"`
	HTTPS    string `json:"https,omitempty"`
	H3       string `json:"h3,omitempty"`
	TCPEcho  string `json:"tcp_echo,omitempty"`
	UDPEcho  string `json:"udp_echo"`
	QUICEcho string `json:"quic_echo,omitempty"`
	CertPEM  string `json:"cert_pem,omitempty"`
	UDPOnly  bool   `json:"udp_only,omitempty"`
	roots    *x509.CertPool
}

// allowed admits loopback and the listed sources; a public origin must not
// serve anyone else.
type allowed []netip.Prefix

func (a allowed) ok(addr net.Addr) bool {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	if ip.IsLoopback() {
		return true
	}
	for _, p := range a {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

type filteredListener struct {
	net.Listener
	allow allowed
}

func (l filteredListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil || l.allow.ok(c.RemoteAddr()) {
			return c, err
		}
		_ = c.Close()
	}
}

// Expose only the filtered read path. Embedding *net.UDPConn also exposes
// batch reads that skip ReadFrom when quic-go enables its fast path.
type bufferedPackets interface {
	net.PacketConn
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type filteredPacketConn struct {
	bufferedPackets
	allow allowed
}

func (c filteredPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.bufferedPackets.ReadFrom(b)
		if err != nil || c.allow.ok(a) {
			return n, a, err
		}
	}
}

func loadOrigin(path string) *origin {
	b, err := os.ReadFile(path)
	must(err)
	o := &origin{}
	must(json.Unmarshal(b, o))
	if o.UDPOnly {
		return o
	}
	o.roots = x509.NewCertPool()
	if !o.roots.AppendCertsFromPEM([]byte(o.CertPEM)) {
		panic("origin file has no certificate")
	}
	return o
}

func mux() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("/small", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(smallBody) })
	m.HandleFunc("/proto", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.Proto)) })
	m.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(largeBody)))
		_, _ = w.Write(largeBody)
	})
	m.HandleFunc("/size", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		n = min(max(n, 0), len(largeBody))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		_, _ = w.Write(largeBody[:n])
	})
	m.HandleFunc("/upload", stand.Sink)
	return m
}

func startOrigin(ip net.IP, allow allowed, datagrams bool) *origin {
	cert, pool, certPEM := stand.SelfSigned(ip)
	o := &origin{roots: pool, CertPEM: certPEM}
	tcp := func() net.Listener {
		l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip})
		must(err)
		return filteredListener{l, allow}
	}
	udp := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
		must(err)
		_ = c.SetReadBuffer(8 << 20)
		_ = c.SetWriteBuffer(8 << 20)
		return c
	}

	hl := tcp()
	o.HTTP = hl.Addr().String()
	go func() { _ = (&http.Server{Handler: mux(), ReadHeaderTimeout: 10 * time.Second}).Serve(hl) }()

	sl := tcp()
	o.HTTPS = sl.Addr().String()
	go func() {
		srv := &http.Server{Handler: mux(), ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
		_ = srv.ServeTLS(sl, "", "")
	}()

	pc := udp()
	o.H3 = pc.LocalAddr().String()
	h3 := &http3.Server{Handler: mux(), TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})}
	go func() { _ = h3.Serve(filteredPacketConn{pc, allow}) }()

	if datagrams {
		q := filteredPacketConn{udp(), allow}
		o.QUICEcho = q.LocalAddr().String()
		l, err := listenTicks(q, cert)
		must(err)
		go echoTicks(l)
	}

	tl := tcp()
	o.TCPEcho = tl.Addr().String()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	o.UDPEcho = startUDPEcho(udp(), allow, false)
	return o
}

type echoSocket interface {
	LocalAddr() net.Addr
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
}

func startUDPEcho(ue echoSocket, allow allowed, timed bool) string {
	epoch := time.Now()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := ue.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			if allow.ok(net.UDPAddrFromAddrPort(a)) {
				if timed {
					stampTick(b[:n], time.Since(epoch))
				}
				_, _ = ue.WriteToUDPAddrPort(b[:n], a)
			}
		}
	}()
	return ue.LocalAddr().String()
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
