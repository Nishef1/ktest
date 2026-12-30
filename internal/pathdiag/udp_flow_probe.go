package pathdiag

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

const (
	udpFlowPackets = 24
	udpFlowPacing  = 40 * time.Millisecond
	udpFlowGrace   = 900 * time.Millisecond
	// A flow cut after about 15 datagrams leaves every later request of the
	// same socket unanswered, although the earlier ones came back.
	udpFlowCutoff  = 16
	udpFlowSilence = 8
)

// defaultSTUNServers answer plain RFC 8489 Binding Requests.
var defaultSTUNServers = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}

// probeUDPFlow sends a paced series of STUN Binding Requests from one socket
// and reports whether replies stop early in the flow. tested is false when no
// server answered at all, which says nothing about a packet-count cut-off.
func probeUDPFlow(ctx context.Context, servers []string) (dropped, tested bool, detail string) {
	detail = "no STUN server answered"
	for _, server := range servers {
		if ctx.Err() != nil {
			return false, false, ctx.Err().Error()
		}
		answered, err := stunSeries(ctx, server)
		if err != nil {
			detail = err.Error()
			continue
		}
		last, count := -1, 0
		for i, ok := range answered {
			if ok {
				last, count = i, count+1
			}
		}
		if count < 3 {
			continue
		}
		detail = fmt.Sprintf("%d/%d replies, last for packet %d", count, udpFlowPackets, last+1)
		dropped = last < udpFlowCutoff && udpFlowPackets-1-last >= udpFlowSilence && count*3 >= (last+1)*2
		return dropped, true, detail
	}
	return false, false, detail
}

func stunSeries(ctx context.Context, server string) ([]bool, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	// The first three transaction bytes mark this series; the last is the index.
	var mark [11]byte
	if _, err := rand.Read(mark[:]); err != nil {
		return nil, err
	}
	answered := make([]bool, udpFlowPackets)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for got := 0; got < udpFlowPackets; {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n < 20 || [11]byte(buf[8:19]) != mark || int(buf[19]) >= udpFlowPackets || answered[buf[19]] {
				continue
			}
			answered[buf[19]] = true
			got++
		}
	}()

	request := make([]byte, 20)
	binary.BigEndian.PutUint16(request[0:2], 0x0001)     // Binding Request
	binary.BigEndian.PutUint32(request[4:8], 0x2112A442) // magic cookie
	copy(request[8:19], mark[:])
	var sendErr error
	ticker := time.NewTicker(udpFlowPacing)
	defer ticker.Stop()
	for i := 0; i < udpFlowPackets && ctx.Err() == nil; i++ {
		request[19] = byte(i)
		if _, err := conn.Write(request); err != nil {
			sendErr = err
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(udpFlowGrace))
	<-done
	// A canceled series is truncated by us, not by the network.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return answered, sendErr
}
