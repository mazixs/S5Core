package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"

	"github.com/quic-go/quic-go"
)

const (
	quicTicksName = "game/quic-64hz-200b"
	tickALPN      = "matrix-ticks/1"
)

// This echo protocol is confined to the benchmark module.
func tickConfig() *quic.Config {
	return &quic.Config{EnableDatagrams: true, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1}
}

func listenTicks(pc net.PacketConn, cert tls.Certificate) (*quic.Listener, error) {
	return quic.Listen(pc, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{tickALPN},
	}, tickConfig())
}

func echoTicks(l *quic.Listener) {
	for {
		c, err := l.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = c.CloseWithError(0, "") }()
			for {
				b, err := c.ReceiveDatagram(c.Context())
				if err != nil || c.SendDatagram(b) != nil {
					return
				}
			}
		}()
	}
}

type quicTicks struct {
	conn   *quic.Conn
	socket net.PacketConn
}

func dialTicks(ctx context.Context, socks string, o *origin) (tickConn, error) {
	dst, err := net.ResolveUDPAddr("udp", o.QUICEcho)
	if err != nil {
		return nil, err
	}
	pc, err := listenPacket(ctx, socks)
	if err != nil {
		return nil, err
	}
	c, err := quic.Dial(ctx, pc, dst, &tls.Config{
		RootCAs: o.roots, ServerName: dst.IP.String(), MinVersion: tls.VersionTLS13,
		NextProtos: []string{tickALPN},
	}, tickConfig())
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	q := &quicTicks{conn: c, socket: pc}
	if !c.ConnectionState().SupportsDatagrams.Remote {
		_ = q.Close()
		return nil, errors.New("origin did not negotiate QUIC DATAGRAM")
	}
	return q, nil
}

func (q *quicTicks) Close() error {
	return errors.Join(q.conn.CloseWithError(0, ""), q.socket.Close())
}

func (q *quicTicks) ReadFrom(dst []byte) (int, net.Addr, error) {
	b, err := q.conn.ReceiveDatagram(q.conn.Context())
	if err != nil {
		return 0, nil, err
	}
	if len(b) > len(dst) {
		return 0, nil, io.ErrShortBuffer
	}
	return copy(dst, b), q.conn.RemoteAddr(), nil
}

func (q *quicTicks) WriteTo(b []byte, _ net.Addr) (int, error) {
	if err := q.conn.SendDatagram(b); err != nil {
		return 0, err
	}
	return len(b), nil
}
