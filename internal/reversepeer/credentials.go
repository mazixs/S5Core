// Package reversepeer loads distinct, mutually pinned identities for
// dedicated s5session peers. The application supplies the server name.
package reversepeer

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/mazixs/S5Core/pkg/s5session"
)

// Load trusts only the supplied peer certificate. s5session also verifies
// its exact leaf fingerprint after each mutual TLS handshake.
func Load(cert, key, peer string) (*tls.Config, s5session.Peer, error) {
	var none s5session.Peer
	self, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, none, fmt.Errorf("load local identity: %w", err)
	}
	data, err := os.ReadFile(peer)
	if err != nil {
		return nil, none, fmt.Errorf("read peer certificate: %w", err)
	}
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || len(bytes.TrimSpace(rest)) != 0 {
		return nil, none, errors.New("expected one peer certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, none, fmt.Errorf("parse peer certificate: %w", err)
	}
	if bytes.Equal(self.Certificate[0], leaf.Raw) {
		return nil, none, errors.New("use a distinct identity on each host")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{self}, RootCAs: roots, ClientCAs: roots}, s5session.Identity(leaf), nil
}
