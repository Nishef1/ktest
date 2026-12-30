package connectiondns

import (
	"encoding/binary"
	"net/netip"
)

var iranBlockPage = netip.MustParsePrefix("10.10.34.0/24")

func hijacked(response []byte) bool {
	offset, err := wireQuestionEnd(response)
	if err != nil {
		return false
	}
	for range binary.BigEndian.Uint16(response[6:8]) {
		for offset < len(response) && response[offset] != 0 && response[offset]&0xC0 != 0xC0 {
			offset += 1 + int(response[offset])
		}
		if offset >= len(response) {
			return false
		}
		if response[offset]&0xC0 == 0xC0 {
			offset++
		}
		offset++
		if offset+10 > len(response) {
			return false
		}
		kind := binary.BigEndian.Uint16(response[offset:])
		length := int(binary.BigEndian.Uint16(response[offset+8:]))
		offset += 10
		if offset+length > len(response) {
			return false
		}
		if kind == 1 && length == 4 && iranBlockPage.Contains(netip.AddrFrom4([4]byte(response[offset:offset+4]))) {
			return true
		}
		offset += length
	}
	return false
}
