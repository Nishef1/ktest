package connectiondns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

const (
	reservedBit     = 0x40
	evasiveStagger  = 300 * time.Millisecond
	evasiveTimeout  = 2 * time.Second
	evasiveHeadway  = 600 * time.Millisecond
	dnsTypeA        = 1
	dnsTypeAAAA     = 28
	dnsHeaderLength = 12
)

type disguise func(query []byte, questionEnd int) []byte

type evasion struct {
	server   string
	disguise disguise
}

var backupEvasions = []evasion{
	{"8.8.8.8:53", withReservedBit},
	{"9.9.9.9:9953", asWritten},
	{"8.8.8.8:53", withForwardName},
	{"208.67.222.222:443", asWritten},
	{"1.1.1.1:53", withReservedBit},
}

func chosenEvasions(server string) []evasion {
	return []evasion{{server, withReservedBit}, {server, withForwardName}, {server, withClaimedAnswer}}
}

func asWritten(query []byte, _ int) []byte {
	return query
}

func withReservedBit(query []byte, _ int) []byte {
	marked := slices.Clone(query)
	marked[3] |= reservedBit
	return marked
}

func questionOnly(query []byte, questionEnd int) []byte {
	trimmed := slices.Clone(query[:questionEnd])
	clear(trimmed[6:dnsHeaderLength])
	return trimmed
}

func withClaimedAnswer(query []byte, questionEnd int) []byte {
	claimed := questionOnly(query, questionEnd)
	claimed[7] = 1
	return claimed
}

func withForwardName(query []byte, questionEnd int) []byte {
	trimmed := questionOnly(query, questionEnd)
	nameEnd := questionEnd - 4
	moved := append(slices.Clone(trimmed[:dnsHeaderLength]), 0xc0, dnsHeaderLength+6)
	moved = append(moved, trimmed[nameEnd:]...)
	return append(moved, trimmed[dnsHeaderLength:nameEnd]...)
}

func evasiveUDP(ctx context.Context, path evasion, query []byte, questionEnd int) ([]byte, error) {
	response, err := exchangeShapedUDP(ctx, path.server, path.disguise(query, questionEnd), query, questionEnd)
	if err != nil {
		return nil, err
	}
	if code := response[3] & 0x0f; code != 0 && code != 3 {
		return nil, errors.New("DNS server refused the query")
	}
	if response[2]&0x02 != 0 {
		return nil, errors.New("DNS response was truncated")
	}
	if hijacked(response) {
		return nil, errors.New("the network answered with its block page")
	}
	response[3] &^= reservedBit
	return response, nil
}

func evasiveExchange(paths []evasion) func(context.Context, []byte) ([]byte, error) {
	return func(ctx context.Context, query []byte) ([]byte, error) {
		questionEnd, err := wireQuestionEnd(query)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, evasiveTimeout)
		defer cancel()
		type result struct {
			response []byte
			err      error
		}
		results := make(chan result, len(paths))
		next, pending := 0, 0
		launch := func() {
			if next == len(paths) {
				return
			}
			path := paths[next]
			next++
			pending++
			go func() {
				response, err := evasiveUDP(ctx, path, query, questionEnd)
				results <- result{response, err}
			}()
		}
		launch()
		ticker := time.NewTicker(evasiveStagger)
		defer ticker.Stop()
		lastErr := errors.New("no DNS server configured")
		for pending > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ticker.C:
				launch()
			case r := <-results:
				pending--
				if r.err == nil {
					return r.response, nil
				}
				lastErr = r.err
				launch()
			}
		}
		return nil, lastErr
	}
}

func hedged[Q string | []byte, A []string | []byte](primary, backup func(context.Context, Q) (A, error), headway time.Duration) func(context.Context, Q) (A, error) {
	return func(ctx context.Context, question Q) (A, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		type result struct {
			answer A
			err    error
			first  bool
		}
		results := make(chan result, 2)
		run := func(ask func(context.Context, Q) (A, error), first bool) {
			answer, err := ask(ctx, question)
			results <- result{answer, err, first}
		}
		go run(primary, true)
		timer := time.NewTimer(headway)
		defer timer.Stop()
		pending, started := 1, false
		start := func() {
			if !started {
				started = true
				pending++
				go run(backup, false)
			}
		}
		var primaryErr, backupErr error
		for pending > 0 {
			select {
			case <-timer.C:
				start()
			case r := <-results:
				pending--
				if r.err == nil {
					return r.answer, nil
				}
				if r.first {
					primaryErr = r.err
					start()
				} else {
					backupErr = r.err
				}
			}
		}
		var none A
		return none, errors.Join(primaryErr, backupErr)
	}
}

func WithEvasiveExchange(primary func(context.Context, []byte) ([]byte, error)) func(context.Context, []byte) ([]byte, error) {
	return hedged(primary, evasiveExchange(backupEvasions), evasiveHeadway)
}

func WithEvasiveLookup(primary smartproxy.Resolver, ipv6 bool) smartproxy.Resolver {
	kind := uint16(dnsTypeA)
	if ipv6 {
		kind = dnsTypeAAAA
	}
	return smartproxy.Resolver(hedged(primary, evasiveLookup(evasiveExchange(backupEvasions), kind), evasiveHeadway))
}

func evasiveLookup(exchange func(context.Context, []byte) ([]byte, error), kind uint16) func(context.Context, string) ([]string, error) {
	return func(ctx context.Context, host string) ([]string, error) {
		query, err := buildQuery(host, kind)
		if err != nil {
			return nil, err
		}
		response, err := exchange(ctx, query)
		if err != nil {
			return nil, err
		}
		var addresses []string
		for _, record := range answerRecords(response) {
			if record.kind != kind {
				continue
			}
			ip := net.IP(record.data)
			if (len(ip) == net.IPv4len || len(ip) == net.IPv6len) && !smartproxy.Bogus(ip) {
				addresses = append(addresses, ip.String())
			}
		}
		if len(addresses) == 0 {
			return nil, errors.New("no address in the DNS answer")
		}
		return addresses, nil
	}
}

func buildQuery(host string, kind uint16) ([]byte, error) {
	query := make([]byte, dnsHeaderLength)
	if _, err := rand.Read(query[:2]); err != nil {
		return nil, err
	}
	query[2], query[5] = 0x01, 1
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("invalid DNS name")
		}
		query = append(append(query, byte(len(label))), label...)
	}
	query = append(query, 0)
	query = binary.BigEndian.AppendUint16(query, kind)
	return binary.BigEndian.AppendUint16(query, 1), nil
}
