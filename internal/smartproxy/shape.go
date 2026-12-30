package smartproxy

import (
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
)

type shapePoint struct {
	anchor byte
	offset int
}

type Shape struct {
	Newer bool
	Lead  bool
	Alert bool
	Apart bool
	Head  int
	Cuts  []shapePoint
}

const (
	shapeMaxCuts   = 16
	shapeMaxOffset = 2048
	shapeMaxHead   = 512
)

var errBadShape = errors.New("invalid handshake shape")

func (s Shape) String() string {
	var parts []string
	for _, c := range s.Cuts {
		parts = append(parts, string(c.anchor)+strconv.Itoa(c.offset))
	}
	if s.Newer {
		parts = append(parts, "newer")
	}
	if s.Lead {
		parts = append(parts, "lead")
	}
	if s.Alert {
		parts = append(parts, "alert")
	}
	if s.Apart {
		parts = append(parts, "apart")
	}
	if s.Head > 0 {
		parts = append(parts, "head"+strconv.Itoa(s.Head))
	}
	return strings.Join(parts, ",")
}

func ParseShape(text string) (Shape, error) {
	var s Shape
	if text == "" || len(text) > 256 {
		return s, errBadShape
	}
	for _, part := range strings.Split(text, ",") {
		switch {
		case part == "newer":
			s.Newer = true
		case part == "lead":
			s.Lead = true
		case part == "alert":
			s.Alert = true
		case part == "apart":
			s.Apart = true
		case strings.HasPrefix(part, "head"):
			n, err := strconv.Atoi(part[len("head"):])
			if err != nil || n < 1 || n > shapeMaxHead {
				return Shape{}, errBadShape
			}
			s.Head = n
		case len(part) > 1 && strings.IndexByte("hse", part[0]) >= 0:
			n, err := strconv.Atoi(part[1:])
			if err != nil || n < -shapeMaxOffset || n > shapeMaxOffset || len(s.Cuts) >= shapeMaxCuts {
				return Shape{}, errBadShape
			}
			s.Cuts = append(s.Cuts, shapePoint{part[0], n})
		default:
			return Shape{}, errBadShape
		}
	}
	return s, nil
}

func (s Shape) positions(flight []byte) []int {
	if len(flight) < 7 {
		return nil
	}
	length := len(flight) - 5
	start, end, ok := sniRange(flight)
	start, end = start-5, end-5
	if !ok {
		start, end = length/2, length/2
	}
	var cuts []int
	for _, c := range s.Cuts {
		at := c.offset
		switch c.anchor {
		case 's':
			at += start
		case 'e':
			at += end
		}
		if at > 0 && at < length {
			cuts = append(cuts, 5+at)
		}
	}
	slices.Sort(cuts)
	return slices.Compact(cuts)
}

func (s Shape) packets(flight []byte) [][]byte {
	records, err := splitRecords(flight, s.positions(flight))
	if err != nil {
		return [][]byte{flight}
	}
	if s.Newer {
		for _, record := range records {
			record[2] = 4
		}
	}
	if s.Lead {
		empty := []byte{0x16, records[0][1], records[0][2], 0, 0}
		records = append([][]byte{empty}, records...)
	}
	if s.Alert {
		warning := []byte{0x15, records[0][1], records[0][2], 0, 2, 1, 90}
		records = append([][]byte{warning}, records...)
	}
	out := records
	if !s.Apart {
		out = [][]byte{concat(records)}
	}
	if s.Head > 0 && s.Head < len(out[0]) {
		out = append([][]byte{out[0][:s.Head], out[0][s.Head:]}, out[1:]...)
	}
	return out
}

func (s Shape) send(c net.Conn, flight []byte) error {
	return writeSegments(c, s.packets(flight))
}

func seedShapes() []Shape {
	around := []shapePoint{{'s', -5}, {'s', 0}, {'s', 5}, {'e', 0}, {'e', 5}}
	return []Shape{
		{Cuts: []shapePoint{{'h', 1}}},
		{Cuts: around},
		{Cuts: []shapePoint{{'h', 3}}},
		{Newer: true, Cuts: []shapePoint{{'h', 1}}},
		{Lead: true, Cuts: []shapePoint{{'h', 1}}},
		{Lead: true},
		{Newer: true, Cuts: around},
		{Cuts: []shapePoint{{'h', 1}}, Apart: true},
		{Cuts: []shapePoint{{'e', 0}}},
		{Newer: true, Lead: true, Cuts: []shapePoint{{'s', 1}}},
		{Cuts: []shapePoint{{'h', 1}, {'s', 2}, {'e', -2}}, Apart: true},
		{Newer: true, Head: 5},
		{Alert: true},
	}
}

func (s Shape) mutate() Shape {
	out := s
	out.Cuts = slices.Clone(s.Cuts)
	for range 1 + rand.IntN(3) {
		switch rand.IntN(8) {
		case 0:
			out.Newer = !out.Newer
		case 1:
			out.Lead = !out.Lead
		case 2:
			out.Apart = !out.Apart
		case 3:
			out.Head = []int{0, 1, 3, 5, 6 + rand.IntN(90)}[rand.IntN(5)]
		case 4:
			out.Alert = !out.Alert
		case 5:
			if len(out.Cuts) > 0 {
				i := rand.IntN(len(out.Cuts))
				out.Cuts = slices.Delete(out.Cuts, i, i+1)
			}
		default:
			if len(out.Cuts) < shapeMaxCuts {
				anchor := "hse"[rand.IntN(3)]
				offset := rand.IntN(17) - 8
				if anchor == 'h' {
					offset = 1 + rand.IntN(48)
				}
				out.Cuts = append(out.Cuts, shapePoint{anchor, offset})
			}
		}
	}
	return out
}
