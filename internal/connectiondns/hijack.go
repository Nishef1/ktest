package connectiondns

import (
	"encoding/binary"
	"net/netip"
)

var iranBlockPage = netip.MustParsePrefix("10.10.34.0/24")

type answerRecord struct {
	kind uint16
	data []byte
}

func answerRecords(response []byte) []answerRecord {
	offset, err := wireQuestionEnd(response)
	if err != nil {
		return nil
	}
	var records []answerRecord
	for range binary.BigEndian.Uint16(response[6:8]) {
		for offset < len(response) && response[offset] != 0 && response[offset]&0xC0 != 0xC0 {
			offset += 1 + int(response[offset])
		}
		if offset >= len(response) {
			break
		}
		if response[offset]&0xC0 == 0xC0 {
			offset++
		}
		offset++
		if offset+10 > len(response) {
			break
		}
		kind := binary.BigEndian.Uint16(response[offset:])
		length := int(binary.BigEndian.Uint16(response[offset+8:]))
		offset += 10
		if offset+length > len(response) {
			break
		}
		records = append(records, answerRecord{kind, response[offset : offset+length]})
		offset += length
	}
	return records
}

func hijacked(response []byte) bool {
	for _, record := range answerRecords(response) {
		if record.kind == dnsTypeA && len(record.data) == 4 && iranBlockPage.Contains(netip.AddrFrom4([4]byte(record.data))) {
			return true
		}
	}
	return false
}
