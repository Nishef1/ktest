package serverlist

import (
	"errors"
	"slices"
	"strings"
)

const (
	MozillaHop = "mozilla"
	modePrefix = "mode:"
	maxHops    = 4
)

type Chain struct {
	Servers []Server
	Mode    string
	Method  string
}

var chainModes = []string{"fast", "aether", "psiphon", "tor", "lantern", MozillaHop}

func (l List) Chain(id string) (Chain, error) {
	var chain Chain
	seen := map[string]bool{}
	for at := id; at != ""; at = l.Via[at] {
		if seen[at] {
			return Chain{}, errors.New("this chain runs in a circle")
		}
		seen[at] = true
		if mode, ok := strings.CutPrefix(at, modePrefix); ok {
			name, method, _ := strings.Cut(mode, "/")
			if !slices.Contains(chainModes, name) {
				return Chain{}, errors.New("this connection cannot be part of a chain")
			}
			if id == MozillaHop {
				return Chain{}, errors.New("Mozilla can only run through your own servers")
			}
			chain.Mode, chain.Method = name, first(method, "auto")
			return chain, chain.check()
		}
		if at == MozillaHop && at == id {
			continue
		}
		server, ok := l.Server(at)
		if !ok {
			return Chain{}, errors.New("a server of this chain no longer exists; choose the chain again")
		}
		chain.Servers = append(chain.Servers, server)
	}
	return chain, chain.check()
}

func (c Chain) check() error {
	if len(c.Servers) > maxHops {
		return errors.New("a chain can have up to 4 servers")
	}
	for i, server := range c.Servers {
		if server.Protocol == "ikev2" && (len(c.Servers) > 1 || c.Mode != "") {
			return errors.New("IKEv2 runs in the system itself, so it cannot be part of a chain")
		}
		if !server.needsUDP() {
			continue
		}
		for _, carrier := range c.Servers[i+1:] {
			if carrier.Protocol == "ssh" {
				return errors.New(server.Title() + " needs UDP, and SSH cannot carry it")
			}
		}
		if c.Mode == MozillaHop || c.Mode == "psiphon" || c.Mode == "tor" || c.Mode == "lantern" {
			return errors.New(server.Title() + " needs UDP, and this connection cannot carry it")
		}
	}
	return nil
}

func (s Server) needsUDP() bool { return s.Protocol == "wireguard" || s.Network == "kcp" }

func (l *List) SetVia(id, via string) error {
	old, had := l.Via[id]
	if via == "" {
		delete(l.Via, id)
		return nil
	}
	if l.Via == nil {
		l.Via = map[string]string{}
	}
	l.Via[id] = via
	for start := range l.Via {
		if _, known := l.Server(start); start != id && start != MozillaHop && !known {
			continue
		}
		if _, err := l.Chain(start); err != nil {
			if start != id && !l.uses(start, id) {
				continue
			}
			if had {
				l.Via[id] = old
			} else {
				delete(l.Via, id)
			}
			return err
		}
	}
	return nil
}

func (l List) uses(start, id string) bool {
	seen := map[string]bool{}
	for at := start; at != "" && !seen[at]; at = l.Via[at] {
		if at == id {
			return true
		}
		seen[at] = true
	}
	return false
}

func (l List) Title(server Server) string { return first(l.Names[server.ID], server.Title()) }

func (l *List) Rename(id, name string) error {
	if _, ok := l.Server(id); !ok {
		return errors.New("this server no longer exists")
	}
	if name = clean(name, 120); name == "" {
		delete(l.Names, id)
		return nil
	}
	if l.Names == nil {
		l.Names = map[string]string{}
	}
	l.Names[id] = name
	return nil
}
