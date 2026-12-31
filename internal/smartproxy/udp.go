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

	"github.com/Nishef1/ktest/internal/sockswire"
)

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
	directFlows := map[string]*directFlow{}
	var jobs sync.WaitGroup
	defer func() {
		cancel()
		stop()
		_ = socket.Close()
		_ = control.Close()
		if exit != nil {
			exit.close()
		}
		for _, flow := range directFlows {
			flow.close()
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
	slots := make(chan struct{}, 8)
	buffer := make([]byte, 65535)
	const idle = 2 * time.Minute
	_ = socket.SetReadDeadline(time.Now().Add(idle))
	for {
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
		_ = socket.SetReadDeadline(time.Now().Add(idle))
		if client == nil {
			clientPort, client = source.Port, source
		}
		if dstPort == "53" && p.cfg.ExchangeDNS != nil {
			select {
			case slots <- struct{}{}:
			default:
				continue
			}
			p.traffic.up.Add(int64(len(payload)))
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
					p.traffic.down.Add(int64(len(response)))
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
			key := net.JoinHostPort(destination, dstPort)
			flow := directFlows[key]
			if flow != nil && flow.finished() {
				delete(directFlows, key)
				flow = nil
			}
			raced := false
			var openers [][]byte
			switch {
			case flow != nil:
			case direct:
				openers = [][]byte{quicOpener(dstPort, payload)}
			case p.directQUICAllowed(destination):
				name = destination
				if openers = quicOpeners(dstPort, payload); openers == nil {
					openers = [][]byte{nil}
					break
				}
				raced = true
				if reply := versionNegotiation(payload); reply != nil && p.quicRefused(destination, p.quicRoute(destination) != nil, time.Now()) {
					if packet, err := udpPacket(destination, dstPort, reply); err == nil {
						_, _ = socket.WriteToUDP(packet, source)
					}
					continue
				}
			}
			open := func(flow *directFlow, host, port, dial, family string, target *net.UDPAddr) bool {
				var conn net.Conn
				var err error
				var fan *fanConn
				if route := p.quicRoute(dial); raced && len(route) > 0 {
					fan, err = dialFan(route, func(address string) (net.Conn, error) {
						return p.splitDial(ctx, "udp", address, port, family)
					})
					conn = fan
				} else {
					conn, err = p.splitDial(ctx, "udp", dial, port, family)
				}
				if err != nil {
					return false
				}
				_ = conn.SetReadDeadline(time.Now().Add(idle))
				if opener := flow.opener(); opener != nil {
					_, _ = conn.Write(opener)
				}
				flow.replace(conn, time.Now())
				jobs.Add(1)
				go func() {
					defer jobs.Done()
					defer flow.lost(conn)
					buf := make([]byte, 65535)
					for {
						n, err := conn.Read(buf)
						if err != nil {
							return
						}
						forward, first, at := flow.accept(conn, buf[:n])
						if !forward {
							continue
						}
						if first {
							edge, path := "", "direct QUIC"
							if fan != nil && fan.answeredBy() != host {
								edge, path = fan.answeredBy(), "direct QUIC through another edge"
							}
							p.rememberQUIC(host, at, edge)
							p.emit(ctx, Event{UDP: true, Host: host, Port: port, Site: siteKey(host), OK: true, Path: path})
						}
						_ = conn.SetReadDeadline(time.Now().Add(idle))
						packet, err := udpPacket(host, port, buf[:n])
						if err == nil {
							_ = socket.SetReadDeadline(time.Now().Add(idle))
							p.traffic.down.Add(int64(n))
							_, _ = socket.WriteToUDP(packet, target)
						}
					}
				}()
				return true
			}
			if flow == nil && len(openers) > 0 {
				if len(directFlows) >= 32 {
					for k, old := range directFlows {
						if old.finished() {
							delete(directFlows, k)
						}
					}
					if len(directFlows) >= 32 {
						continue
					}
				}
				start := 0
				if raced {
					start = p.quicKnown(destination).At
				}
				flow = newDirectFlow(openers, start)
				if !open(flow, destination, dstPort, name, family, source) {
					continue
				}
				directFlows[key] = flow
				if raced {
					silent, routed := destination, p.quicRoute(destination) != nil
					flow.watch(quicGiveUp, func() { p.silenceQUIC(silent, routed, time.Now()) })
				}
			} else if flow != nil && flow.stale(time.Now()) && quicOpener(dstPort, payload) != nil {
				flow.advance()
				open(flow, destination, dstPort, destination, family, source)
			}
			if flow != nil {
				if !flow.write(payload, time.Now().Add(idle)) {
					flow.close()
					delete(directFlows, key)
				} else {
					p.traffic.up.Add(int64(len(payload)))
				}
				continue
			}
		}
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
			p.emit(ctx, Event{UDP: true, Host: destination, Port: dstPort, Site: siteKey(destination), OK: true, Path: exit.route.Name})
			current, target := exit, client
			exit.sent = coreSentFor(exit.control)
			exit.receiveDone = make(chan struct{})
			jobs.Add(1)
			go func() {
				defer jobs.Done()
				defer close(current.receiveDone)
				defer current.control.Close()
				defer current.socket.Close()
				received := coreActivityFor(current.control)
				buf := make([]byte, 65535)
				for {
					n, err := current.socket.Read(buf)
					if err != nil {
						return
					}
					if host, _, payload, err := parseUDPPacket(buf[:n]); err == nil &&
						(!p.singleFamily() || net.ParseIP(host) != nil && p.familyAllows(host)) {
						if received != nil {
							received.Store(time.Now().UnixNano())
						}
						_ = socket.SetReadDeadline(time.Now().Add(idle))
						p.traffic.down.Add(int64(len(payload)))
						_, _ = socket.WriteToUDP(buf[:n], target)
					}
				}
			}()
		}
		if !p.udpExitAllowed(exit.route, destination) || p.verifyUDPRoute(ctx, exit.route) != nil {
			continue
		}
		if sent := exit.sent; sent != nil {
			sent.Store(time.Now().UnixNano())
		}
		if _, err := exit.socket.Write(outgoing); err != nil {
			exit.close()
			exit = nil
		} else {
			p.traffic.up.Add(int64(len(payload)))
		}
	}
}

type udpExit struct {
	control     net.Conn
	socket      *net.UDPConn
	route       *upstreamState
	stop        func() bool
	done        chan struct{}
	receiveDone chan struct{}
	sent        *atomic.Int64
}

func (e *udpExit) close() {
	e.stop()
	_ = e.socket.Close()
	_ = e.control.Close()
	if e.done != nil {
		<-e.done
	}
	if e.receiveDone != nil {
		<-e.receiveDone
	}
}

func (p *Proxy) udpCarrierAllowed(host string) bool {
	if p.cfg.ExitOnly == nil {
		return true
	}
	if !p.exitRequired(host) || p.exitOnly(host) {
		return false
	}
	if net.ParseIP(host) == nil {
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
	for _, active := range p.ups {
		if active == u {
			return true
		}
	}
	return false
}

func (p *Proxy) udpCandidates(host string) []*upstreamState {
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
	var out, carriers []*upstreamState
	for _, u := range p.ups {
		if u.TCPOnly {
			continue
		}
		if u.Exit && u.AIEligible && (u.Match == nil || u.Match(host)) && (selected == "" || u.Name == selected) {
			out = append(out, u)
		} else if carrier && !u.AIEligible && p.udpRouteEligibleLocked(u, host, true) {
			carriers = append(carriers, u)
		}
	}
	return append(out, carriers...)
}

func (p *Proxy) openUDPExit(ctx context.Context, host, port string) (*udpExit, error) {
	if len(p.udpCandidates(host)) == 0 && p.cfg.EnsureExit != nil && !p.cfg.DirectQUIC {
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

func (p *Proxy) verifyUDPRoute(ctx context.Context, u *upstreamState) error {
	if p.cfg.NativeLocalProfile && nativeLocalUpstream(u.Upstream) {
		return nil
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
	reply, err := sockswire.Associate(control)
	if err != nil {
		return nil, err
	}
	ip := reply.IP
	if ip == nil {
		return nil, errors.New("SOCKS UDP relay must use a numeric address")
	}
	peer := control.RemoteAddr().(*net.TCPAddr).IP
	if ip.IsUnspecified() {
		ip = peer
	}
	// Never resolve a relay name or redirect native UDP off loopback.
	if !ip.IsLoopback() || !peer.IsLoopback() {
		return nil, errors.New("SOCKS UDP relay must remain on loopback")
	}
	port := reply.Port
	socket, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return nil, err
	}
	if !stopHandshake() || ctx.Err() != nil {
		_ = socket.Close()
		return nil, ctx.Err()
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
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = make([]byte, 4, 10+len(payload))
			out[3] = 1
			out = append(out, v4...)
		} else {
			out = make([]byte, 4, 22+len(payload))
			out[3] = 4
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid UDP hostname")
		}
		out = make([]byte, 5, 7+len(host)+len(payload))
		out[3], out[4] = 3, byte(len(host))
		out = append(out, host...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(number))
	return append(out, payload...), nil
}
