package main

import (
	"errors"
	"flag"
	"io"
	"net/netip"
	"regexp"
	"strings"
)

type config struct {
	listen, connect     netip.AddrPort
	cert, key, peerCert string
	forwards, targets   mappings
	udp                 udpConfig
	l3                  l3Config
}

type mapping struct {
	name string
	addr netip.AddrPort
}

type mappings []mapping

var serviceName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func (m mappings) String() string {
	items := make([]string, len(m))
	for i, entry := range m {
		items[i] = entry.name + "=" + entry.addr.String()
	}
	return strings.Join(items, ",")
}

func (m *mappings) Set(value string) error {
	name, address, ok := strings.Cut(value, "=")
	if !ok || !serviceName.MatchString(name) {
		return errors.New("expected name=IP:port with a 1-128 character service name using letters, digits, dot, underscore or hyphen")
	}
	addr, err := endpoint(address)
	if err != nil || !addr.Addr().IsLoopback() {
		return errors.New("services require a loopback IP and a nonzero port")
	}
	for _, entry := range *m {
		if entry.name == name {
			return errors.New("duplicate service name")
		}
	}
	*m = append(*m, mapping{name: name, addr: addr})
	return nil
}

func endpoint(value string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(value)
	ip := addr.Addr().Unmap()
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || (!ip.IsLoopback() && !ip.IsGlobalUnicast()) {
		return netip.AddrPort{}, errors.New("supply a specific unicast IP and nonzero port")
	}
	return netip.AddrPortFrom(ip, addr.Port()), nil
}

func validateMappings(forwards, targets mappings) error {
	bound := make(map[netip.AddrPort]bool, len(forwards))
	for _, f := range forwards {
		if bound[f.addr] {
			return errors.New("two forwards cannot bind the same socket")
		}
		bound[f.addr] = true
	}
	for _, t := range targets {
		if bound[t.addr] {
			return errors.New("a target cannot point to a local forward")
		}
	}
	return nil
}

func parseConfig(args []string, out io.Writer) (config, error) {
	var c config
	fs := flag.NewFlagSet("s5reverse", flag.ContinueOnError)
	fs.SetOutput(out)
	listen := fs.String("listen", "", "dedicated session listener IP:port")
	connect := fs.String("connect", "", "peer IP:port matching its certificate")
	fs.StringVar(&c.cert, "cert", "self.crt", "local certificate file")
	fs.StringVar(&c.key, "key", "self.key", "local private key file")
	fs.StringVar(&c.peerCert, "peer-cert", "peer.crt", "other host's public certificate file")
	fs.Var(&c.forwards, "forward", "name=IP:port to bind on loopback for a remote TCP service (repeatable)")
	fs.Var(&c.targets, "target", "name=IP:port of a loopback TCP service to publish (repeatable)")
	c.udp.flags(fs)
	c.l3.flags(fs)
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	server := *listen != ""
	if fs.NArg() != 0 || server == (*connect != "") {
		return c, errors.New("choose exactly one of -listen and -connect and use named flags only")
	}
	var err error
	if server {
		c.listen, err = endpoint(*listen)
	} else {
		c.connect, err = endpoint(*connect)
	}
	if err != nil {
		return c, err
	}
	if err := validateMappings(c.forwards, c.targets); err != nil {
		return c, err
	}
	for _, f := range c.forwards {
		if f.addr == c.listen || f.addr == c.connect {
			return c, errors.New("a TCP forward cannot use the session endpoint")
		}
	}
	for _, t := range c.targets {
		if t.addr == c.listen {
			return c, errors.New("a TCP target cannot point to the session listener")
		}
	}
	if err := validateMappings(c.udp.forwards, c.udp.targets); err != nil {
		return c, err
	}
	if err := c.l3.validate(); err != nil {
		return c, err
	}
	if !server && c.l3.peer.routes(c.connect.Addr()) {
		return c, errors.New("the session endpoint must stay outside the peer networks")
	}
	if len(c.forwards)+len(c.targets) == 0 && !c.udp.enabled() && !c.l3.enabled() {
		return c, errors.New("select at least one TCP service, UDP service or TUN interface")
	}
	return c, nil
}
