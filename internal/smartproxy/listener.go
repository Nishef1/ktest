package smartproxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
)

type ListenerPolicy struct {
	User     string
	Password string
	DenyUDP  bool
	LAN      bool
}

func (l ListenerPolicy) admits(peer net.Addr) bool {
	if !l.LAN {
		return true
	}
	address, ok := peer.(*net.TCPAddr)
	return ok && (address.IP.IsPrivate() || address.IP.IsLoopback() || address.IP.IsLinkLocalUnicast())
}

func (l ListenerPolicy) authenticate(c net.Conn, methods []byte) error {
	if l.User == "" && l.Password == "" {
		if !bytes.Contains(methods, []byte{0}) {
			_, _ = c.Write([]byte{5, 0xff})
			return errors.New("no acceptable auth method")
		}
		_, err := c.Write([]byte{5, 0})
		return err
	}
	if !bytes.Contains(methods, []byte{2}) {
		_, _ = c.Write([]byte{5, 0xff})
		return errors.New("the client did not offer a username and password")
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return err
	}
	header := make([]byte, 2)
	if _, err := io.ReadFull(c, header); err != nil {
		return err
	}
	if header[0] != 1 {
		return errors.New("unknown SOCKS password version")
	}
	user := make([]byte, int(header[1])+1)
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	password := make([]byte, user[len(user)-1])
	if _, err := io.ReadFull(c, password); err != nil {
		return err
	}
	same := subtle.ConstantTimeCompare(user[:len(user)-1], []byte(l.User)) & subtle.ConstantTimeCompare(password, []byte(l.Password))
	if same != 1 {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("wrong SOCKS username or password")
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

func (l ListenerPolicy) refuses(command byte, host string) bool {
	if command == 3 {
		return l.DenyUDP
	}
	if !l.LAN {
		return false
	}
	if name := strings.ToLower(strings.TrimSuffix(host, ".")); name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast())
}

func (p *Proxy) mapped(name string) []netip.Addr {
	if p.cfg.MapHost == nil {
		return nil
	}
	return p.cfg.MapHost(name)
}

func (p *Proxy) mappedAddress(name string) string {
	for _, address := range p.mapped(name) {
		if p.familyAllows(address.String()) {
			return address.String()
		}
	}
	return ""
}

func (p *Proxy) lookupDirect(ctx context.Context, network, name string) ([]netip.Addr, error) {
	if p.cfg.LookupDirect != nil {
		return p.cfg.LookupDirect(ctx, network, name)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, name)
}
