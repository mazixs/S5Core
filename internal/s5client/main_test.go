package s5client

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/mazixs/S5Core/pkg/obfs"
	"github.com/mazixs/S5Core/pkg/veil"
)

// Keep the tunnel fixture unchanged while taking optimism from the CLI parser.
func clientParamsWithOptimismEnv(t *testing.T, value string) clientParams {
	t.Helper()
	environment := map[string]string{}
	if value != "" {
		environment["OPTIMISTIC_CONNECT"] = value
	}
	var parsed clientParams
	if err := env.ParseWithOptions(&parsed, env.Options{Environment: environment}); err != nil {
		t.Fatalf("parse client configuration: %v", err)
	}
	cfg := testClientParams()
	cfg.OptimisticConnect = parsed.OptimisticConnect
	return cfg
}

func TestMatchDomain(t *testing.T) {
	patterns := []string{"example.com", "*.google.com"}

	tests := []struct {
		fqdn    string
		matched bool
	}{
		{"example.com", true},
		{"EXAMPLE.COM", true}, // case insensitive
		{"other.com", false},
		{"sub.example.com", false},    // not wildcard for example.com
		{"google.com", true},          // *.google.com also matches google.com
		{"www.google.com", true},      // wildcard match
		{"deep.sub.google.com", true}, // deep wildcard
		{"notgoogle.com", false},
	}

	for _, tt := range tests {
		result := newDomainMatcher(patterns).Match(tt.fqdn)
		if result != tt.matched {
			t.Errorf("matchDomain(%q, %v) = %v, want %v", tt.fqdn, patterns, result, tt.matched)
		}
	}
}

func TestMatchDomain_IDN(t *testing.T) {
	patterns := []string{"*.münchen.de", "münchen.de"}

	tests := []struct {
		fqdn    string
		matched bool
	}{
		{"münchen.de", true},
		{"MÜNCHEN.DE", true},        // case insensitive
		{"www.münchen.de", true},    // wildcard match
		{"xn--mnchen-3ya.de", true}, // already punycode
		{"other.de", false},
	}

	for _, tt := range tests {
		result := newDomainMatcher(patterns).Match(tt.fqdn)
		if result != tt.matched {
			t.Errorf("matchDomain(%q, %v) = %v, want %v", tt.fqdn, patterns, result, tt.matched)
		}
	}
}

func TestMatchDomain_EmptyPatterns(t *testing.T) {
	if newDomainMatcher(nil).Match("example.com") {
		t.Error("expected no match with empty patterns")
	}
	if newDomainMatcher([]string{}).Match("example.com") {
		t.Error("expected no match with empty patterns")
	}
}

func TestSocks5Handshake_ReadsFragmentedFrames(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	type result struct {
		req  []byte
		cmd  byte
		fqdn string
		err  error
	}

	resCh := make(chan result, 1)
	go func() {
		req, cmd, fqdn, err := socks5Handshake(serverConn, nil)
		resCh <- result{
			req:  append([]byte(nil), req...),
			cmd:  cmd,
			fqdn: fqdn,
			err:  err,
		}
	}()

	greeting := []byte{0x05, 0x01, 0x00}
	for _, b := range greeting {
		if _, err := clientConn.Write([]byte{b}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
	}

	var greetingResp [2]byte
	if _, err := io.ReadFull(clientConn, greetingResp[:]); err != nil {
		t.Fatalf("read greeting response: %v", err)
	}
	if !bytes.Equal(greetingResp[:], []byte{0x05, 0x00}) {
		t.Fatalf("unexpected greeting response: %v", greetingResp)
	}

	req := []byte{
		0x05, 0x01, 0x00, 0x03, 0x0b,
		'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
		0x01, 0xbb,
	}
	chunks := [][]byte{
		req[:2],
		req[2:5],
		req[5:11],
		req[11:],
	}
	for _, chunk := range chunks {
		if _, err := clientConn.Write(chunk); err != nil {
			t.Fatalf("write request chunk: %v", err)
		}
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("socks5Handshake: %v", res.err)
	}
	if res.cmd != 0x01 {
		t.Fatalf("unexpected command: %d", res.cmd)
	}
	if res.fqdn != "example.com" {
		t.Fatalf("unexpected fqdn: %q", res.fqdn)
	}
	if !bytes.Equal(res.req, req) {
		t.Fatalf("unexpected raw request: got %v want %v", res.req, req)
	}
}

func TestDialObfsTunnel_PipelinesConnectWithoutAuth(t *testing.T) {
	const psk = "01234567890123456789012345678901"

	connectReq := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb}

	addr, done := startTestObfsServer(t, psk, func(t *testing.T, conn net.Conn) {
		var greeting [3]byte
		if _, err := io.ReadFull(conn, greeting[:]); err != nil {
			t.Fatalf("read greeting: %v", err)
		}
		if !bytes.Equal(greeting[:], []byte{0x05, 0x01, 0x00}) {
			t.Fatalf("unexpected greeting: %v", greeting)
		}

		if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatalf("set read deadline: %v", err)
		}
		gotConnect := make([]byte, len(connectReq))
		if _, err := io.ReadFull(conn, gotConnect); err != nil {
			t.Fatalf("expected pipelined CONNECT before greeting response: %v", err)
		}
		if !bytes.Equal(gotConnect, connectReq) {
			t.Fatalf("unexpected CONNECT request: got %v want %v", gotConnect, connectReq)
		}

		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			t.Fatalf("write greeting response: %v", err)
		}
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatalf("write connect response: %v", err)
		}
	})
	defer done()

	obfsConn, err := dialObfsTunnel(clientParams{
		ServerAddr: addr,
		PSK:        psk,
		MTU:        1400,
	}, connectReq)
	if err != nil {
		t.Fatalf("dialObfsTunnel: %v", err)
	}
	_ = obfsConn.Close()
}

func TestDialObfsTunnel_PipelinesConnectAfterAuthSelection(t *testing.T) {
	const psk = "01234567890123456789012345678901"
	const user = "alice"
	const pass = "secret"

	connectReq := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb}
	authReq := buildUserPassAuthPacket(user, pass)

	addr, done := startTestObfsServer(t, psk, func(t *testing.T, conn net.Conn) {
		var greeting [4]byte
		if _, err := io.ReadFull(conn, greeting[:]); err != nil {
			t.Fatalf("read greeting: %v", err)
		}
		if !bytes.Equal(greeting[:], []byte{0x05, 0x02, 0x00, 0x02}) {
			t.Fatalf("unexpected greeting: %v", greeting)
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			t.Fatalf("write method selection: %v", err)
		}

		gotAuth := make([]byte, len(authReq))
		if _, err := io.ReadFull(conn, gotAuth); err != nil {
			t.Fatalf("read auth request: %v", err)
		}
		if !bytes.Equal(gotAuth, authReq) {
			t.Fatalf("unexpected auth request: got %v want %v", gotAuth, authReq)
		}

		if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatalf("set read deadline: %v", err)
		}
		gotConnect := make([]byte, len(connectReq))
		if _, err := io.ReadFull(conn, gotConnect); err != nil {
			t.Fatalf("expected pipelined CONNECT before auth response: %v", err)
		}
		if !bytes.Equal(gotConnect, connectReq) {
			t.Fatalf("unexpected CONNECT request: got %v want %v", gotConnect, connectReq)
		}

		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			t.Fatalf("write auth response: %v", err)
		}
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatalf("write connect response: %v", err)
		}
	})
	defer done()

	obfsConn, err := dialObfsTunnel(clientParams{
		ServerAddr: addr,
		ProxyUser:  user,
		ProxyPass:  pass,
		PSK:        psk,
		MTU:        1400,
	}, connectReq)
	if err != nil {
		t.Fatalf("dialObfsTunnel: %v", err)
	}
	_ = obfsConn.Close()
}

func startTestObfsServer(t *testing.T, psk string, handler func(t *testing.T, conn net.Conn)) (string, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)

		rawConn, err := ln.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		defer rawConn.Close()

		conn, err := obfs.NewServerConn(rawConn, obfs.Config{
			PSK:    []byte(psk),
			MTU:    1400,
			Scheme: &veil.Clocked{Accepts: everyCipher()},
		})
		if err != nil {
			t.Errorf("obfs.NewConn: %v", err)
			return
		}

		handler(t, conn)
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-doneCh
	}
}

// Приложения экономят RTT, отправляя приветствие SOCKS5 и CONNECT одним
// пакетом. Тест на фрагментацию выше проверяет обратный случай - что разбор
// переживает разрезанный поток; этот проверяет склейку, то есть ровно ту
// механику, с которой начинался баг из боевого отчета.
//
// Оба случая - это одно свойство: разбор не имеет права зависеть от того, как
// поток лег в пакеты.

// clientRequest is the CONNECT a browser sends for example.com:443.
func clientRequest() []byte {
	return []byte{
		0x05, 0x01, 0x00, 0x03, 0x0b,
		'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
		0x01, 0xbb,
	}
}

// runClientHandshake feeds the given chunks to socks5Handshake and returns
// what it parsed.
func runClientHandshake(t *testing.T, chunks [][]byte) (req []byte, cmd byte, fqdn string, err error) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	type result struct {
		req  []byte
		cmd  byte
		fqdn string
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		r, c, f, e := socks5Handshake(serverConn, nil)
		resCh <- result{append([]byte(nil), r...), c, f, e}
	}()

	// Писать и читать одновременно: net.Pipe не буферизует, а ответ на
	// приветствие приходит раньше, чем дочитан CONNECT.
	writeDone := make(chan error, 1)
	go func() {
		for _, chunk := range chunks {
			if _, err := clientConn.Write(chunk); err != nil {
				writeDone <- err
				return
			}
		}
		writeDone <- nil
	}()

	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	var greetingResp [2]byte
	if _, err := io.ReadFull(clientConn, greetingResp[:]); err != nil {
		t.Fatalf("read greeting response: %v", err)
	}
	if !bytes.Equal(greetingResp[:], []byte{0x05, 0x00}) {
		t.Fatalf("unexpected greeting response: %v", greetingResp)
	}

	select {
	case res := <-resCh:
		if werr := <-writeDone; werr != nil && res.err == nil {
			t.Fatalf("write: %v", werr)
		}
		return res.req, res.cmd, res.fqdn, res.err
	case <-time.After(3 * time.Second):
		t.Fatal("socks5Handshake went quiet")
		return nil, 0, "", nil
	}
}

func TestSocks5Handshake_ReadsCoalescedGreetingAndRequest(t *testing.T) {
	stream := append([]byte{0x05, 0x01, 0x00}, clientRequest()...)

	req, cmd, fqdn, err := runClientHandshake(t, [][]byte{stream})
	if err != nil {
		t.Fatalf("socks5Handshake: %v", err)
	}
	if cmd != 0x01 {
		t.Fatalf("unexpected command: %d", cmd)
	}
	if fqdn != "example.com" {
		t.Fatalf("unexpected fqdn: %q", fqdn)
	}
	if !bytes.Equal(req, clientRequest()) {
		t.Fatalf("unexpected raw request: got %v want %v", req, clientRequest())
	}
}

func TestSocks5Handshake_EveryFragmentation(t *testing.T) {
	stream := append([]byte{0x05, 0x01, 0x00}, clientRequest()...)

	for at := 1; at < len(stream); at++ {
		req, cmd, fqdn, err := runClientHandshake(t, [][]byte{stream[:at], stream[at:]})
		if err != nil {
			t.Fatalf("split after byte %d of %d: %v", at, len(stream), err)
		}
		if cmd != 0x01 || fqdn != "example.com" || !bytes.Equal(req, clientRequest()) {
			t.Fatalf("split after byte %d: parsed cmd=%d fqdn=%q req=%v",
				at, cmd, fqdn, req)
		}
	}
}

// everyCipher is what a real server accepts (obfsScheme in pkg/s5server). A
// test server without it takes AES only, and on a machine without AES
// instructions - MIPS, ARM without the crypto extensions - the client picks
// ChaCha and the test fails or hangs.
func everyCipher() []veil.Context {
	var accepts []veil.Context
	for _, c := range veil.Ciphers() {
		accepts = append(accepts, veil.Context{Cipher: c})
	}
	return accepts
}

// CI runs on AES hardware, so without this a test server that went back to
// AES only would pass there and fail on every router the client is built for.
func TestTheClientConnectsWithEitherCipher(t *testing.T) {
	const psk = "01234567890123456789012345678901"
	connectReq := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb}

	for _, cipher := range veil.Ciphers() {
		t.Run(string(cipher), func(t *testing.T) {
			addr, done := startTestObfsServer(t, psk, func(t *testing.T, conn net.Conn) {
				if _, err := io.ReadFull(conn, make([]byte, 3+len(connectReq))); err != nil {
					t.Errorf("read greeting and CONNECT: %v", err)
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					t.Errorf("write replies: %v", err)
				}
			})
			defer done()

			obfsConn, err := dialObfsTunnel(clientParams{
				ServerAddr:       addr,
				PSK:              psk,
				MTU:              1400,
				Cipher:           string(cipher),
				DialTimeout:      5 * time.Second,
				HandshakeTimeout: 5 * time.Second,
			}, connectReq)
			if err != nil {
				t.Fatalf("dialObfsTunnel: %v", err)
			}
			_ = obfsConn.Close()
		})
	}
}
