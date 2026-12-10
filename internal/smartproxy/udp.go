package smartproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// RFC 1928 UDP associations live exactly as long as their TCP control socket.
// DNS uses ExchangeDNS; other datagrams require a verified foreign SOCKS exit.
// In particular, UDP never falls back to an ISP socket when an exit fails.
func (p *Proxy) serveUDP(parent context.Context, control net.Conn, host, port string) {
	peer, ok := control.RemoteAddr().(*net.TCPAddr)
	local, localOK := control.LocalAddr().(*net.TCPAddr)
	ip := net.ParseIP(host)
	if !ok || !localOK || ip == nil || (!ip.IsUnspecified() && !ip.Equal(peer.IP)) {
		_, _ = control.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP})
	if err != nil {
		_, _ = control.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer socket.Close()
	bound := socket.LocalAddr().(*net.UDPAddr)
	reply, _ := udpPacket(bound.IP.String(), strconv.Itoa(bound.Port), nil)
	reply[0], reply[1] = 5, 0
	if _, err := control.Write(reply); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { _ = socket.Close(); _ = control.Close() })
	var exit *udpExit
	directSockets := map[string]net.Conn{}
	var jobs sync.WaitGroup
	// Close both directions before joining workers, even if cancellation's
	// AfterFunc has not been scheduled yet.
	defer func() {
		cancel()
		stop()
		_ = socket.Close()
		_ = control.Close()
		if exit != nil {
			exit.close()
		}
		for _, conn := range directSockets {
			_ = conn.Close()
		}
		jobs.Wait()
	}()
	jobs.Add(1)
	go func() {
		defer jobs.Done()
		_, _ = io.Copy(io.Discard, control)
		cancel()
	}()
	clientPort, _ := strconv.Atoi(port)
	var client *net.UDPAddr
	// DNS is concurrent, but its outstanding work and lifetime are bounded.
	slots := make(chan struct{}, 8)
	buffer := make([]byte, 65535)
	for {
		_ = socket.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, source, err := socket.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		if !source.IP.Equal(peer.IP) || (clientPort != 0 && source.Port != clientPort) {
			continue
		}
		destination, dstPort, payload, err := parseUDPPacket(buffer[:n])
		if err != nil {
			continue
		}
		if client == nil {
			clientPort, client = source.Port, source
		}
		if dstPort == "53" && p.cfg.ExchangeDNS != nil {
			select {
			case slots <- struct{}{}:
			default:
				continue
			}
			data := append([]byte(nil), payload...)
			jobs.Add(1)
			go func() {
				defer jobs.Done()
				defer func() { <-slots }()
				dctx, done := context.WithTimeout(ctx, 8*time.Second)
				defer done()
				response, err := p.cfg.ExchangeDNS(dctx, data)
				if err != nil {
					if ctx.Err() == nil {
						p.emit(ctx, Event{Host: destination, Port: "53", Site: "DNS", Err: err.Error()})
					}
					return
				}
				p.learnDNS(response)
				packet, err := udpPacket(destination, dstPort, response)
				if err == nil {
					_, _ = socket.WriteToUDP(packet, source)
				}
			}()
			continue
		}
		if dstPort != "53" && p.familyAllows(destination) {
			name, family, direct, reject := p.cfg.Split.target(destination)
			if reject {
				continue
			}
			if direct {
				key := net.JoinHostPort(destination, dstPort)
				conn := directSockets[key]
				if conn == nil {
					if len(directSockets) >= 32 {
						continue
					}
					conn, err = p.splitDial(ctx, "udp", name, dstPort, family)
					if err != nil {
						continue
					}
					directSockets[key] = conn
					jobs.Add(1)
					go func(conn net.Conn, host, port string, target *net.UDPAddr) {
						defer jobs.Done()
						defer conn.Close()
						buf := make([]byte, 65535)
						for {
							n, err := conn.Read(buf)
							if err != nil {
								return
							}
							packet, err := udpPacket(host, port, buf[:n])
							if err == nil {
								_, _ = socket.WriteToUDP(packet, target)
							}
						}
					}(conn, destination, dstPort, source)
				}
				if _, err := conn.Write(payload); err != nil {
					_ = conn.Close()
					delete(directSockets, key)
				}
				continue // never substitute an exit or another direct destination
			}
		}
		// Keep the original domain for exit authorization. For a selected
		// family, the relay receives only a trusted numeric destination.
		var outgoing []byte
		if p.singleFamily() {
			if !p.familyAllows(destination) {
				continue
			}
			resolved, resolveErr := p.familyTarget(ctx, destination)
			if resolveErr != nil {
				continue
			}
			outgoing, err = udpPacket(resolved, dstPort, payload)
			if err != nil {
				continue
			}
		} else {
			outgoing = buffer[:n]
		}
		// A dead upstream control socket ends its UDP association. Reopen
		// for new application datagrams, never replay an attempted write.
		if exit != nil {
			select {
			case <-exit.done:
				exit.close()
				exit = nil
			default:
			}
		}
		if exit != nil && !p.udpExitAllowed(exit.route, destination) {
			exit.close()
			exit = nil
		}
		if exit == nil {
			exit, err = p.openUDPExit(ctx, destination, dstPort)
			if err != nil {
				if ctx.Err() == nil {
					p.emit(ctx, Event{UDP: true, Host: destination, Port: dstPort, Site: siteKey(destination), Err: err.Error()})
				}
				continue
			}
			// One association event, never one event per user packet.
			p.emit(ctx, Event{UDP: true, Host: destination, Port: dstPort, Site: siteKey(destination), OK: true, Path: exit.route.Name})
			current, target := exit, client
			exit.sent = coreSentFor(exit.control)
			jobs.Add(1)
			go func() {
				defer jobs.Done()
				defer current.control.Close()
				defer current.socket.Close()
				received := coreActivityFor(current.control)
				buf := make([]byte, 65535)
				for {
					n, err := current.socket.Read(buf)
					if err != nil {
						return
					}
					if host, _, _, err := parseUDPPacket(buf[:n]); err == nil &&
						(!p.singleFamily() || net.ParseIP(host) != nil && p.familyAllows(host)) {
						if received != nil {
							received.Store(time.Now().UnixNano())
						}
						_, _ = socket.WriteToUDP(buf[:n], target)
					}
				}
			}()
		}
		if !p.udpExitAllowed(exit.route, destination) || p.verifyUDPRoute(ctx, exit.route) != nil {
			continue
		}
		// Preserve the SOCKS header, including numeric IPv6 destinations.
		// Record demand before the write: a broken local relay is also
		// an unanswered request, and a fast reply may arrive immediately.
		if sent := exit.sent; sent != nil {
			sent.Store(time.Now().UnixNano())
		}
		if _, err := exit.socket.Write(outgoing); err != nil {
			exit.close()
			exit = nil
		}
	}
}

type udpExit struct {
	control net.Conn
	socket  *net.UDPConn
	route   *upstreamState
	stop    func() bool
	done    chan struct{}
	sent    *atomic.Int64
}

func (e *udpExit) close() {
	e.stop()
	_ = e.socket.Close()
	_ = e.control.Close()
	if e.done != nil {
		<-e.done
	}
}

// udpCarrierAllowed: Aether requires every managed destination to use a
// working WARP carrier; its observed IP may geolocate to Iran. Balanced/Fast
// instead need a verified foreign SOCKS5 UDP relay. Strict exit-only modes keep
// their verified-foreign requirement. No mode falls back to direct UDP.
func (p *Proxy) udpCarrierAllowed(host string) bool {
	if !p.exitRequired(host) || p.exitOnly(host) {
		return false
	}
	// Without exit-only names every destination is ordinary.
	if p.cfg.ExitOnly == nil || net.ParseIP(host) == nil {
		return true
	}
	names := p.resolved.names(host, time.Now())
	for _, n := range names {
		if p.cfg.ExitOnly(n) {
			return false
		}
	}
	return len(names) > 0
}

// udpRouteEligible: a foreign exit within the session's protected pin, or
// (for non-protected destinations only) a working exit carrier.
func (p *Proxy) udpRouteEligibleLocked(u *upstreamState, host string, carrier bool) bool {
	if !u.Exit || (u.Match != nil && !u.Match(host)) {
		return false
	}
	if u.AIEligible && (p.aiPinned == "" || p.aiPinned == u.Name) {
		return true
	}
	return carrier
}

func (p *Proxy) udpExitAllowed(u *upstreamState, host string) bool {
	protected := p.exitOnly(host)
	carrier := p.udpCarrierAllowed(host)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cfg.NativeLocalProfile {
		if !nativeLocalUpstream(u.Upstream) {
			return false
		}
	} else if p.cfg.LocalOnly || p.cfg.RejectExits || !p.udpRouteEligibleLocked(u, host, carrier) {
		return false
	}
	// An association opened for an ordinary destination must not evade the
	// frozen protected route when its next datagram targets a protected name.
	if protected && p.cfg.Frozen != nil && p.cfg.Frozen.Protected != u.Name {
		return false
	}
	for _, active := range p.ups {
		if active == u {
			return true
		}
	}
	return false
}

// UDP routing is distinct from a frozen TCP/HTTPS method. Balanced may
// select a local method for TCP while sending QUIC only through an already
// verified foreign SOCKS5 UDP associate. Never create a direct UDP fallback.
func (p *Proxy) udpCandidates(host string) []*upstreamState {
	protected := p.exitOnly(host)
	carrier := p.udpCarrierAllowed(host)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cfg.NativeLocalProfile {
		if len(p.ups) == 1 && nativeLocalUpstream(p.ups[0].Upstream) {
			return []*upstreamState{p.ups[0]}
		}
		return nil
	}
	selected := p.aiPinned
	if pins := p.cfg.Frozen; pins != nil && protected {
		if pins.Protected == "" {
			return nil
		}
		selected = pins.Protected
	}
	var out, carriers []*upstreamState
	for _, u := range p.ups {
		if u.Exit && u.AIEligible && (u.Match == nil || u.Match(host)) && (selected == "" || u.Name == selected) {
			out = append(out, u)
		} else if carrier && !u.AIEligible && p.udpRouteEligibleLocked(u, host, true) {
			carriers = append(carriers, u)
		}
	}
	// Foreign exits first, so one association also serves protected names.
	return append(out, carriers...)
}

func (p *Proxy) openUDPExit(ctx context.Context, host, port string) (*udpExit, error) {
	if len(p.udpCandidates(host)) == 0 && p.cfg.EnsureExit != nil {
		wait, stop := context.WithTimeout(ctx, 45*time.Second)
		err := p.cfg.EnsureExit(wait)
		stop()
		if err != nil {
			return nil, err
		}
	}
	for _, u := range p.udpCandidates(host) {
		if !p.udpExitAllowed(u, host) || p.verifyUDPRoute(ctx, u) != nil {
			continue
		}
		e, err := dialUDPExit(ctx, u, p.cfg.ConnectTimeout)
		if err != nil {
			continue
		}
		p.mu.Lock()
		allowed := !u.AIEligible || p.aiPinned == "" || p.aiPinned == u.Name
		if allowed && u.AIEligible {
			p.aiPinned = u.Name
		}
		p.mu.Unlock()
		if allowed {
			return e, nil
		}
		e.close()
	}
	if p.cfg.NativeLocalProfile {
		return nil, errors.New("native local profile refused SOCKS UDP; direct fallback is disabled")
	}
	return nil, errors.New("UDP requires a verified SOCKS5 exit with UDP ASSOCIATE (foreign unless the destination is known to be ordinary); direct fallback is disabled")
}

// verifyUDPRoute mirrors TCP: a foreign exit keeps its trust lease, a
// carrier is only rechecked as a working carrier.
func (p *Proxy) verifyUDPRoute(ctx context.Context, u *upstreamState) error {
	if p.cfg.NativeLocalProfile && nativeLocalUpstream(u.Upstream) {
		return nil // the pinned Xray profile, not a foreign exit, owns UDP policy
	}
	if u.AIEligible {
		return p.verifyExit(ctx, u)
	}
	return p.verifyCarrier(ctx, u)
}

func dialUDPExit(ctx context.Context, route *upstreamState, timeout time.Duration) (*udpExit, error) {
	control, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", route.Addr)
	if err != nil {
		return nil, err
	}
	good := false
	defer func() {
		if !good {
			_ = control.Close()
		}
	}()
	stopHandshake := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stopHandshake()
	_ = control.SetDeadline(time.Now().Add(timeout))
	if _, err = control.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	var greeting [2]byte
	if _, err = io.ReadFull(control, greeting[:]); err != nil {
		return nil, err
	}
	if greeting != [2]byte{5, 0} {
		return nil, errors.New("SOCKS UDP authentication refused")
	}
	if _, err = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	var header [4]byte
	if _, err = io.ReadFull(control, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 5 || header[1] != 0 || header[2] != 0 {
		return nil, errors.New("SOCKS UDP association refused")
	}
	length := 4
	if header[3] == 4 {
		length = 16
	} else if header[3] != 1 {
		return nil, errors.New("SOCKS UDP relay must use a numeric address")
	}
	address := make([]byte, length+2)
	if _, err = io.ReadFull(control, address); err != nil {
		return nil, err
	}
	ip := net.IP(address[:length])
	peer := control.RemoteAddr().(*net.TCPAddr).IP
	if ip.IsUnspecified() {
		ip = peer
	}
	// KTest's transport cores are local. Refuse a relay redirect to a public
	// UDP socket, which would send unencrypted datagrams outside that core.
	if !ip.IsLoopback() || !peer.IsLoopback() {
		return nil, errors.New("SOCKS UDP relay must remain on loopback")
	}
	port := int(binary.BigEndian.Uint16(address[length:]))
	if port == 0 {
		return nil, errors.New("invalid UDP relay port")
	}
	socket, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return nil, err
	}
	_ = control.SetDeadline(time.Time{})
	e := &udpExit{control: control, socket: socket, route: route, done: make(chan struct{})}
	e.stop = context.AfterFunc(ctx, func() { _ = socket.Close(); _ = control.Close() })
	go func() {
		defer close(e.done)
		_, _ = io.Copy(io.Discard, control)
		_ = socket.Close()
	}()
	good = true
	return e, nil
}

func parseUDPPacket(packet []byte) (host, port string, payload []byte, err error) {
	bad := func() (string, string, []byte, error) {
		return "", "", nil, errors.New("invalid or fragmented SOCKS UDP datagram")
	}
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return bad()
	}
	offset, length := 4, 0
	switch packet[3] {
	case 1:
		length = 4
	case 4:
		length = 16
	case 3:
		if len(packet) < 5 || packet[4] == 0 {
			return bad()
		}
		offset, length = 5, int(packet[4])
	default:
		return bad()
	}
	if len(packet) < offset+length+2 {
		return bad()
	}
	if packet[3] == 3 {
		host = string(packet[offset : offset+length])
	} else {
		host = net.IP(packet[offset : offset+length]).String()
	}
	number := binary.BigEndian.Uint16(packet[offset+length:])
	if number == 0 {
		return bad()
	}
	return host, strconv.Itoa(int(number)), packet[offset+length+2:], nil
}

func udpPacket(host, port string, payload []byte) ([]byte, error) {
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return nil, fmt.Errorf("invalid UDP port %q", port)
	}
	out := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(append(out, 1), v4...)
		} else {
			out = append(append(out, 4), ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid UDP hostname")
		}
		out = append(append(out, 3, byte(len(host))), host...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(number))
	return append(out, payload...), nil
}
