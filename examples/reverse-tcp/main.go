// Command reverse-tcp connects two dedicated s5session peers. It publishes
// exactly one loopback TCP service, with its address set by the publisher.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/mazixs/S5Core/pkg/s5session"
)

const service = "origin"

var errLocal = errors.New("the local service requires a loopback IP and port")

func main() {
	var listen, connect, forward, target string
	flag.StringVar(&listen, "listen", "", "dedicated session listener IP:port")
	flag.StringVar(&forward, "forward", "", "loopback IP:port to expose on the listening host")
	flag.StringVar(&connect, "connect", "", "session peer IP:port matching its certificate")
	flag.StringVar(&target, "target", "", "loopback IP:port of the service on the connecting host")
	cert := flag.String("cert", "self.crt", "local certificate")
	key := flag.String("key", "self.key", "local private key")
	peer := flag.String("peer-cert", "peer.crt", "other host's self-signed public certificate")
	flag.Parse()
	accept := listen != "" && forward != "" && connect == "" && target == ""
	publish := connect != "" && target != "" && listen == "" && forward == ""
	if flag.NArg() != 0 || (!accept && !publish) {
		log.Fatal("use -listen with -forward or -connect with -target")
	}
	cfg, pin, err := credentials(*cert, *key, *peer)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if accept {
		err = run(ctx, cfg, pin, true, listen, forward)
	} else {
		err = run(ctx, cfg, pin, false, connect, target)
	}
	if err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}

func credentials(cert, key, peer string) (*tls.Config, s5session.Peer, error) {
	var none s5session.Peer
	self, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, none, err
	}
	data, err := os.ReadFile(peer)
	if err != nil {
		return nil, none, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, none, errors.New("expected one peer certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, none, err
	}
	if bytes.Equal(self.Certificate[0], leaf.Raw) {
		return nil, none, errors.New("use a distinct identity on each host")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{self}, RootCAs: roots, ClientCAs: roots}, s5session.Identity(leaf), nil
}

func run(ctx context.Context, cfg *tls.Config, pin s5session.Peer, server bool, endpoint, local string) error {
	addr, err := netip.ParseAddrPort(endpoint)
	if err != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() || addr.Addr().Zone() != "" {
		return errors.New("supply a specific session IP and port")
	}
	port, err := netip.ParseAddrPort(local)
	if err != nil || port.Port() == 0 || !port.Addr().IsLoopback() || port.Addr().Zone() != "" {
		return errLocal
	}
	if server {
		s, err := s5session.NewServer(ctx, cfg, pin)
		if err != nil {
			return err
		}
		defer closeEndpoint(s)
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", addr.String())
		if err != nil {
			return err
		}
		defer closeEndpoint(ln)
		f, err := s.ForwardTCP(ctx, port, service)
		if err != nil {
			return err
		}
		defer closeEndpoint(f)
		return serve(ctx, ln, s, f)
	}
	cfg = cfg.Clone()
	cfg.ServerName = addr.Addr().String()
	c, err := s5session.NewClient(ctx, cfg, pin)
	if err != nil {
		return err
	}
	defer closeEndpoint(c)
	if _, err := c.PublishTCP(service, port); err != nil {
		return err
	}
	dialer := new(net.Dialer)
	if _, err := c.Connect(ctx, func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", addr.String())
	}); err != nil {
		return fmt.Errorf("connect session: %w", err)
	}
	log.Print("session connected")
	<-c.Done()
	return c.Err()
}

func serve(ctx context.Context, ln net.Listener, s *s5session.Session, f *s5session.Forward) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	wg.Go(func() {
		select {
		case <-ctx.Done():
		case <-s.Done():
		case <-f.Done():
		}
		closeEndpoint(ln)
	})
	log.Print("listening for the session peer")
	// Continue accepting replacement paths. Bound concurrent handshakes
	// independently of the SDK's limit on authenticated paths.
	pending := make(chan struct{}, 4)
	for {
		raw, err := ln.Accept()
		if err != nil {
			if cause := s.Err(); cause != nil {
				return cause
			}
			return err
		}
		select {
		case pending <- struct{}{}:
			wg.Go(func() {
				defer func() { <-pending }()
				if err := s.Accept(ctx, raw); err != nil && ctx.Err() == nil {
					log.Print("session handshake rejected")
				}
			})
		default:
			closeEndpoint(raw)
		}
	}
}

func closeEndpoint(c io.Closer) {
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Print("endpoint close failed")
	}
}
