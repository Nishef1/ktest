package awg

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	mrand "math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

const (
	initiationSize = 148
	responseSize   = 92
	cookieSize     = 64
	transportSize  = 32
	macSize        = 16
	maxJunk        = 128
	maxPacket      = 1280
	maxSignature   = 1200
)

var (
	errInvalid = errors.New("the AmneziaWG settings are not valid")
	tagPattern = regexp.MustCompile(`<\s*(b|rc|rd|r|t|c)\s*([^>]*)>`)
)

var Keys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}

type Range struct{ Min, Max uint32 }

type Params struct {
	Junk, JunkMin, JunkMax int
	Padding                [4]int
	Header                 [4]Range
	Signature              []string
}

func Parse(get func(key string) string) (*Params, error) {
	p := Params{}
	number := func(key string, limit int) (int, error) {
		text := strings.TrimSpace(get(key))
		if text == "" {
			return 0, nil
		}
		value, err := strconv.Atoi(text)
		if err != nil || value < 0 || value > limit {
			return 0, errInvalid
		}
		return value, nil
	}
	var err error
	if p.Junk, err = number("jc", maxJunk); err != nil {
		return nil, err
	}
	if p.JunkMin, err = number("jmin", maxPacket); err != nil {
		return nil, err
	}
	if p.JunkMax, err = number("jmax", maxPacket); err != nil || p.JunkMax < p.JunkMin {
		return nil, errInvalid
	}
	plain := true
	for i, key := range []string{"s1", "s2", "s3", "s4"} {
		if p.Padding[i], err = number(key, maxSignature); err != nil {
			return nil, err
		}
		plain = plain && p.Padding[i] == 0
	}
	for i, key := range []string{"h1", "h2", "h3", "h4"} {
		p.Header[i] = Range{uint32(i + 1), uint32(i + 1)}
		text := strings.TrimSpace(get(key))
		if text == "" || text == "0" {
			continue
		}
		low, high, ranged := strings.Cut(text, "-")
		if !ranged {
			high = low
		}
		first, firstErr := strconv.ParseUint(strings.TrimSpace(low), 10, 32)
		last, lastErr := strconv.ParseUint(strings.TrimSpace(high), 10, 32)
		if firstErr != nil || lastErr != nil || last < first {
			return nil, errInvalid
		}
		p.Header[i] = Range{uint32(first), uint32(last)}
		plain = plain && p.standard(i)
	}
	for i := range p.Header {
		for j := range i {
			if p.Header[i].Min <= p.Header[j].Max && p.Header[j].Min <= p.Header[i].Max {
				return nil, errInvalid
			}
		}
	}
	for _, key := range []string{"i1", "i2", "i3", "i4", "i5"} {
		if spec := strings.TrimSpace(get(key)); spec != "" {
			if _, err := render(spec); err != nil {
				return nil, err
			}
			p.Signature = append(p.Signature, spec)
		}
	}
	if plain && p.Junk == 0 && len(p.Signature) == 0 {
		return nil, nil
	}
	return &p, nil
}

func (p *Params) standard(kind int) bool {
	return p.Header[kind] == Range{uint32(kind + 1), uint32(kind + 1)}
}

func random(size int) []byte {
	out := make([]byte, size)
	_, _ = rand.Read(out)
	return out
}

func letters(size int, set string) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = set[mrand.IntN(len(set))]
	}
	return out
}

func render(spec string) ([]byte, error) {
	found := tagPattern.FindAllStringSubmatchIndex(spec, -1)
	if found == nil || strings.TrimSpace(tagPattern.ReplaceAllString(spec, "")) != "" {
		return nil, errInvalid
	}
	out := []byte{}
	for _, at := range found {
		name, argument := spec[at[2]:at[3]], strings.TrimSpace(spec[at[4]:at[5]])
		switch name {
		case "b":
			digits, ok := strings.CutPrefix(argument, "0x")
			bytes, err := hex.DecodeString(digits)
			if !ok || err != nil {
				return nil, errInvalid
			}
			out = append(out, bytes...)
		case "t", "c":
			out = binary.BigEndian.AppendUint32(out, uint32(time.Now().Unix()))
		default:
			size, err := strconv.Atoi(argument)
			if err != nil || size < 0 || size > maxSignature {
				return nil, errInvalid
			}
			switch name {
			case "r":
				out = append(out, random(size)...)
			case "rd":
				out = append(out, letters(size, "0123456789")...)
			default:
				out = append(out, letters(size, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")...)
			}
		}
		if len(out) > maxSignature {
			return nil, errInvalid
		}
	}
	return out, nil
}

type Codec struct {
	params         Params
	server, client [32]byte
}

func key(text string) ([]byte, error) {
	out, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(out) != 32 {
		return nil, errInvalid
	}
	return out, nil
}

func NewCodec(params Params, serverPublic, clientPrivate string) (*Codec, error) {
	server, err := key(serverPublic)
	if err != nil {
		return nil, err
	}
	private, err := key(clientPrivate)
	if err != nil {
		return nil, err
	}
	client, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	return &Codec{params: params, server: blake2s.Sum256(append([]byte("mac1----"), server...)),
		client: blake2s.Sum256(append([]byte("mac1----"), client...))}, nil
}

func (c *Codec) Preamble() [][]byte {
	out := [][]byte{}
	for _, spec := range c.params.Signature {
		if packet, err := render(spec); err == nil {
			out = append(out, packet)
		}
	}
	for range c.params.Junk {
		size := c.params.JunkMin + mrand.IntN(c.params.JunkMax-c.params.JunkMin+1)
		out = append(out, random(max(size, 1)))
	}
	return out
}

func sign(message []byte, key [32]byte) {
	mac, err := blake2s.New128(key[:])
	if err != nil {
		return
	}
	at := len(message) - 2*macSize
	_, _ = mac.Write(message[:at])
	copy(message[at:], mac.Sum(nil))
}

func (c *Codec) Outbound(packet []byte) []byte {
	if len(packet) < transportSize || packet[0] < 1 || packet[0] > 4 {
		return packet
	}
	kind := int(packet[0]) - 1
	body := slices.Clone(packet)
	if !c.params.standard(kind) {
		header := c.params.Header[kind]
		binary.LittleEndian.PutUint32(body, header.Min+uint32(mrand.Uint64N(uint64(header.Max-header.Min)+1)))
		if kind == 0 && len(body) == initiationSize {
			sign(body, c.server)
		}
	}
	if c.params.Padding[kind] == 0 {
		return body
	}
	return append(random(c.params.Padding[kind]), body...)
}

func (c *Codec) Inbound(packet []byte) ([]byte, bool) {
	for kind, size := range []int{initiationSize, responseSize, cookieSize, transportSize} {
		padding := c.params.Padding[kind]
		length := len(packet) - padding
		if length < size || kind < 3 && length != size {
			continue
		}
		header := binary.LittleEndian.Uint32(packet[padding:])
		if c.params.standard(kind) {
			if packet[padding] != byte(kind+1) {
				continue
			}
		} else if header < c.params.Header[kind].Min || header > c.params.Header[kind].Max {
			continue
		}
		body := slices.Clone(packet[padding:])
		if !c.params.standard(kind) {
			binary.LittleEndian.PutUint32(body, uint32(kind+1))
			if kind == 1 {
				sign(body, c.client)
			}
		}
		return body, true
	}
	return nil, false
}
