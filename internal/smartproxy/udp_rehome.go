package smartproxy

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	rehomeHeadStart = 250 * time.Millisecond
	rehomeBacklog   = 8
	rehomeEdges     = 8
	rehomeWave      = 3
)

var (
	metaRanges          = prefixes("31.13.64.0/18", "57.144.0.0/14", "157.240.0.0/16", "163.70.128.0/17", "185.60.216.0/22")
	metaQUICNets        = []string{"57.144.244", "57.144.0", "57.145.22", "57.144.222"}
	cloudflareQUICEdges = []string{"104.18.32.47", "162.159.135.232", "172.64.41.4"}
)

func isMeta(ip netip.Addr) bool {
	return slices.ContainsFunc(metaRanges, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func metaServices(name string) []string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	under := func(domain string) bool { return name == domain || strings.HasSuffix(name, "."+domain) }
	switch {
	case name == "static.cdninstagram.com":
		return []string{"34", "1"}
	case under("cdninstagram.com"), under("instagram.com"):
		return []string{"34"}
	case name == "static.xx.fbcdn.net":
		return []string{"128", "1"}
	case under("fbcdn.net"):
		return []string{"128", "5"}
	case under("facebook.net"):
		return []string{"128", "1"}
	case under("threads.net"), under("threads.com"):
		return []string{"1", "34"}
	case under("facebook.com"), under("fbsbx.com"), under("messenger.com"), under("whatsapp.com"), under("whatsapp.net"):
		return []string{"1"}
	}
	return nil
}

func quicAlternates(destination string, names []string) []string {
	ip, err := netip.ParseAddr(destination)
	if err != nil || !ip.Unmap().Is4() {
		return nil
	}
	ip = ip.Unmap()
	var out []string
	switch {
	case isCloudflare(ip):
		out = slices.Clone(cloudflareQUICEdges)
	case isMeta(ip) && len(names) > 0:
		services := metaServices(names[0])
		for _, name := range names[1:] {
			other := metaServices(name)
			services = slices.DeleteFunc(services, func(s string) bool { return !slices.Contains(other, s) })
		}
		for _, service := range services {
			for _, block := range metaQUICNets {
				out = append(out, block+"."+service)
			}
		}
	}
	out = slices.DeleteFunc(out, func(a string) bool { return a == ip.String() })
	return out[:min(len(out), rehomeEdges)]
}

type fanMember struct {
	conn    net.Conn
	address string
}

type fanned struct {
	data []byte
	from string
}

type fanConn struct {
	net.Conn
	dial func(address string) (net.Conn, error)

	mu       sync.Mutex
	members  []fanMember
	backlog  [][]byte
	winner   *fanMember
	deadline time.Time
	closed   bool

	inbox chan fanned
	done  chan struct{}
	timer *time.Timer
}

func dialFan(addresses []string, dial func(address string) (net.Conn, error)) (*fanConn, error) {
	f := &fanConn{dial: dial, inbox: make(chan fanned, 64), done: make(chan struct{})}
	var first error
	for i, address := range addresses {
		conn, err := dial(address)
		if err != nil {
			first = err
			continue
		}
		f.Conn = conn
		f.members = []fanMember{{conn, address}}
		go f.read(f.members[0])
		rest := addresses[i+1:]
		f.mu.Lock()
		f.timer = time.AfterFunc(rehomeHeadStart, func() { f.widen(rest) })
		f.mu.Unlock()
		return f, nil
	}
	return nil, first
}

func (f *fanConn) widen(addresses []string) {
	for i, address := range addresses {
		if i > 0 && i%rehomeWave == 0 {
			select {
			case <-f.done:
				return
			case <-time.After(rehomeHeadStart):
			}
		}
		if f.answeredBy() != "" {
			return
		}
		conn, err := f.dial(address)
		if err != nil {
			continue
		}
		f.mu.Lock()
		if f.closed || f.winner != nil {
			f.mu.Unlock()
			_ = conn.Close()
			return
		}
		member := fanMember{conn, address}
		f.members = append(f.members, member)
		for _, datagram := range f.backlog {
			_, _ = conn.Write(datagram)
		}
		f.mu.Unlock()
		go f.read(member)
	}
}

func (f *fanConn) claim(member fanMember, datagram []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.winner != nil {
		return f.winner.conn == member.conn
	}
	if f.closed || len(datagram) == 0 || datagram[0]&0x80 == 0 {
		return false
	}
	f.winner, f.backlog = &member, nil
	for _, other := range f.members {
		if other.conn != member.conn {
			_ = other.conn.Close()
		}
	}
	return true
}

func (f *fanConn) read(member fanMember) {
	buf := make([]byte, 65535)
	for {
		n, err := member.conn.Read(buf)
		if err != nil {
			if f.answeredBy() == member.address {
				_ = f.Close()
			}
			return
		}
		if !f.claim(member, buf[:n]) {
			continue
		}
		select {
		case f.inbox <- fanned{slices.Clone(buf[:n]), member.address}:
		case <-f.done:
			return
		}
	}
}

func (f *fanConn) Read(p []byte) (int, error) {
	for {
		f.mu.Lock()
		deadline := f.deadline
		f.mu.Unlock()
		var expired <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			expired = timer.C
		}
		select {
		case packet := <-f.inbox:
			if timer != nil {
				timer.Stop()
			}
			return copy(p, packet.data), nil
		case <-f.done:
			return 0, net.ErrClosed
		case <-expired:
			f.mu.Lock()
			current := f.deadline
			f.mu.Unlock()
			if !current.IsZero() && !time.Now().Before(current) {
				return 0, os.ErrDeadlineExceeded
			}
		}
	}
}

func (f *fanConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, net.ErrClosed
	}
	if f.winner != nil {
		return f.winner.conn.Write(p)
	}
	if len(f.backlog) < rehomeBacklog {
		f.backlog = append(f.backlog, slices.Clone(p))
	}
	sent := false
	var last error
	for _, member := range f.members {
		if _, err := member.conn.Write(p); err != nil {
			last = err
		} else {
			sent = true
		}
	}
	if !sent {
		return 0, last
	}
	return len(p), nil
}

func (f *fanConn) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadline = t
	return nil
}

func (f *fanConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	close(f.done)
	if f.timer != nil {
		f.timer.Stop()
	}
	for _, member := range f.members {
		_ = member.conn.Close()
	}
	return nil
}

func (f *fanConn) answeredBy() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.winner == nil {
		return ""
	}
	return f.winner.address
}
