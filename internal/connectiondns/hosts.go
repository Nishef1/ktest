package connectiondns

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

type Hosts map[string][]netip.Addr

func (h Hosts) Find(name string) []netip.Addr {
	if len(h) == 0 {
		return nil
	}
	return h[strings.ToLower(strings.TrimSuffix(name, "."))]
}

func (h Hosts) Resolver(next smartproxy.Resolver, ipv6 bool) smartproxy.Resolver {
	if len(h) == 0 || next == nil {
		return next
	}
	return func(ctx context.Context, host string) ([]string, error) {
		mapped := h.Find(host)
		if len(mapped) == 0 {
			return next(ctx, host)
		}
		var out []string
		for _, address := range mapped {
			if address.Is6() == ipv6 {
				out = append(out, address.String())
			}
		}
		if len(out) == 0 {
			return nil, errors.New("the DNS host mapping has no address of this family")
		}
		return out, nil
	}
}

func (h Hosts) Exchange(next func(context.Context, []byte) ([]byte, error)) func(context.Context, []byte) ([]byte, error) {
	if len(h) == 0 || next == nil {
		return next
	}
	return func(ctx context.Context, query []byte) ([]byte, error) {
		end, err := wireQuestionEnd(query)
		if err != nil || query[2]&0xf8 != 0 || binary.BigEndian.Uint16(query[end-2:]) != 1 {
			return next(ctx, query)
		}
		mapped := h.Find(questionName(query))
		if len(mapped) == 0 {
			return next(ctx, query)
		}
		kind := binary.BigEndian.Uint16(query[end-4:])
		response := append([]byte(nil), query[:end]...)
		response[2], response[3] = 0x80|query[2]&1, 0x80
		clear(response[6:dnsHeaderLength])
		for _, address := range mapped {
			if kind == dnsTypeA && address.Is4() || kind == dnsTypeAAAA && address.Is6() {
				raw := address.AsSlice()
				response[7]++
				response = append(response, 0xc0, dnsHeaderLength, byte(kind>>8), byte(kind), 0, 1, 0, 0, 0, 60, 0, byte(len(raw)))
				response = append(response, raw...)
			}
		}
		return response, nil
	}
}

func questionName(query []byte) string {
	var labels []string
	for offset := dnsHeaderLength; query[offset] != 0; offset += int(query[offset]) + 1 {
		labels = append(labels, string(query[offset+1:offset+1+int(query[offset])]))
	}
	return strings.Join(labels, ".")
}
