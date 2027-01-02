package main

import (
	"flag"
	"fmt"
)

type udpConfig struct {
	forwards, targets mappings
}

func (u *udpConfig) flags(fs *flag.FlagSet) {
	fs.Var(&u.forwards, "udp-forward", "name=loopback-IP:port to receive local UDP datagrams (repeatable)")
	fs.Var(&u.targets, "udp-target", "name=loopback-IP:port of a published UDP service (repeatable)")
}

func (u udpConfig) enabled() bool {
	return len(u.forwards)+len(u.targets) > 0
}

func (u udpConfig) start(p *peer) error {
	for _, m := range u.targets {
		fn, err := p.session.PublishUDP(m.name, m.addr)
		if err != nil {
			return fmt.Errorf("publish UDP service %q: %w", m.name, err)
		}
		p.add(revoke(fn))
	}
	for _, m := range u.forwards {
		f, err := p.session.ForwardUDP(p.ctx, m.addr, m.name)
		if err != nil {
			return fmt.Errorf("forward UDP service %q: %w", m.name, err)
		}
		p.add(f)
	}
	return nil
}
