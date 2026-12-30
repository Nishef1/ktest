package exitnode

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type Range struct{ Min, Max int64 }

func (r *Range) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		var n int64
		if err := json.Unmarshal(b, &n); err != nil {
			return fmt.Errorf("range: want a number or \"min-max\", got %s", b)
		}
		r.Min, r.Max = n, n
		return nil
	}
	low, high, found := strings.Cut(strings.TrimSpace(text), "-")
	min, err := strconv.ParseInt(strings.TrimSpace(low), 10, 32)
	if err != nil {
		return fmt.Errorf("range %q: %w", text, err)
	}
	max := min
	if found {
		if max, err = strconv.ParseInt(strings.TrimSpace(high), 10, 32); err != nil {
			return fmt.Errorf("range %q: %w", text, err)
		}
	}
	if min > max {
		min, max = max, min
	}
	r.Min, r.Max = min, max
	return nil
}

func randBetween(from, to int64) int64 {
	if from == to {
		return from
	}
	if to < from {
		from, to = to, from
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return from + int64(binary.BigEndian.Uint64(b[:])%uint64(to-from))
}

type Fragment struct {
	PacketsFrom, PacketsTo int64
	Lengths, Delays        []Range
	MaxSplit               Range
}

type Noise struct {
	Reset Range
	Items []NoiseItem
}

type NoiseItem struct {
	Rand, RandRange, Delay Range
	Packet                 []byte
}

type Mask struct {
	TCP []Fragment
	UDP []Noise
	// STUNOpener optionally emits an RFC 8489 STUN Binding Request on the
	// same UDP socket before tunnel datagrams (mask JSON "stunOpener").
	STUNOpener STUNOpenerConfig
}

type rawMask struct {
	TCP []struct {
		Type     string `json:"type"`
		Settings struct {
			Packets  string  `json:"packets"`
			Length   *Range  `json:"length"`
			Delay    *Range  `json:"delay"`
			Lengths  []Range `json:"lengths"`
			Delays   []Range `json:"delays"`
			MaxSplit Range   `json:"maxSplit"`
		} `json:"settings"`
	} `json:"tcp"`
	UDP []struct {
		Type     string `json:"type"`
		Settings struct {
			Reset Range `json:"reset"`
			Noise []struct {
				Rand      Range  `json:"rand"`
				RandRange *Range `json:"randRange"`
				Type      string `json:"type"`
				Packet    string `json:"packet"`
				Delay     Range  `json:"delay"`
			} `json:"noise"`
		} `json:"settings"`
	} `json:"udp"`
	STUNOpener *STUNOpenerConfig `json:"stunOpener"`
}

func ParseMask(text string) (Mask, error) {
	var raw rawMask
	dec := json.NewDecoder(strings.NewReader(text))
	if err := dec.Decode(&raw); err != nil {
		return Mask{}, fmt.Errorf("finalMask: %w", err)
	}
	var m Mask
	for _, t := range raw.TCP {
		if !strings.EqualFold(t.Type, "fragment") {
			return Mask{}, fmt.Errorf("finalMask: unsupported tcp mask %q", t.Type)
		}
		s := t.Settings
		var f Fragment
		switch packets := strings.ToLower(strings.TrimSpace(s.Packets)); packets {
		case "tlshello":
			f.PacketsFrom, f.PacketsTo = 0, 1
		case "":
		default:
			var r Range
			if err := r.UnmarshalJSON([]byte(strconv.Quote(packets))); err != nil {
				return Mask{}, err
			}
			if r.Min == 0 {
				return Mask{}, errors.New("finalMask: fragment packets can't start at 0")
			}
			f.PacketsFrom, f.PacketsTo = r.Min, r.Max
		}
		f.Lengths, f.Delays = s.Lengths, s.Delays
		if len(f.Lengths) == 0 {
			if s.Length == nil {
				return Mask{}, errors.New("finalMask: fragment needs lengths")
			}
			f.Lengths = []Range{*s.Length}
		}
		if f.Lengths[len(f.Lengths)-1].Min == 0 {
			return Mask{}, errors.New("finalMask: last lengths entry min can't be 0")
		}
		if len(f.Delays) == 0 {
			if s.Delay != nil {
				f.Delays = []Range{*s.Delay}
			} else {
				f.Delays = []Range{{}}
			}
		}
		f.MaxSplit = s.MaxSplit
		m.TCP = append(m.TCP, f)
	}
	for _, u := range raw.UDP {
		if !strings.EqualFold(u.Type, "noise") {
			return Mask{}, fmt.Errorf("finalMask: unsupported udp mask %q", u.Type)
		}
		n := Noise{Reset: u.Settings.Reset}
		for _, item := range u.Settings.Noise {
			it := NoiseItem{Rand: item.Rand, Delay: item.Delay, RandRange: Range{0, 255}}
			if item.RandRange != nil {
				if item.RandRange.Min < 0 || item.RandRange.Max > 255 {
					return Mask{}, errors.New("finalMask: invalid randRange")
				}
				it.RandRange = *item.RandRange
			}
			if item.Packet != "" {
				if item.Rand.Max > 0 {
					return Mask{}, errors.New("finalMask: noise item has both packet and rand")
				}
				if t := strings.ToLower(item.Type); t != "" && t != "str" {
					return Mask{}, fmt.Errorf("finalMask: unsupported noise packet type %q", item.Type)
				}
				it.Packet = []byte(item.Packet)
			}
			n.Items = append(n.Items, it)
		}
		m.UDP = append(m.UDP, n)
	}
	if raw.STUNOpener != nil {
		m.STUNOpener = *raw.STUNOpener
	}
	return m, nil
}

const (
	PresetTLSHelloZero = "tlshello-0-len"
	PresetTLSHello     = "tlshello"
	PresetUDPNoise     = "udp-noise"
	PresetUDPSTUN      = "udp-stun"
)

var presetJSON = map[string]string{
	PresetTLSHelloZero: `{"tcp": [
  {"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["0", "104", "1"], "delays": ["0"], "maxSplit": "0"}},
  {"type": "fragment", "settings": {"packets": "1-1", "lengths": ["114", "1"], "delays": ["1"], "maxSplit": "11"}}
]}`,
	PresetTLSHello: `{"tcp": [
  {"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["6", "98", "1"], "delays": ["0"], "maxSplit": "0"}},
  {"type": "fragment", "settings": {"packets": "1-1", "lengths": ["114", "1"], "delays": ["1"], "maxSplit": "11"}}
]}`,
	PresetUDPNoise: `{"udp": [{"type": "noise", "settings": {"reset": "28", "noise": [` +
		strings.TrimSuffix(strings.Repeat(`{"rand": "1200-1230", "delay": "10"},`, 24), ",") + `]}}]}`,
	// PresetUDPSTUN opens QUIC/H3 UDP flows with 2x RFC 8489 STUN Binding
	// Requests, a fake QUIC v2 probe (triggers Version Negotiation), and 2 small
	// junk datagrams — without burning the ISP's ~15-packet drop budget on a
	// 24-packet noise flood.
	PresetUDPSTUN: `{"stunOpener": {"enabled": true, "stunCount": 2, "fakeQuicV2": true, "junkCount": 2, "resetSeconds": 25}}`,
}

func Preset(name string) (Mask, error) {
	text, ok := presetJSON[name]
	if !ok {
		return Mask{}, fmt.Errorf("unknown exit-node preset %q", name)
	}
	return ParseMask(text)
}
