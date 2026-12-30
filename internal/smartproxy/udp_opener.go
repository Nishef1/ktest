package smartproxy

import (
	"crypto/rand"
	"encoding/binary"
)

const (
	quicInitialMinimum = 1200
	stunHeaderBytes    = 20
	stunBinding        = 0x0001
	stunCookie         = 0x2112a442
)

func quicOpener(port string, payload []byte) []byte {
	if port != "443" || len(payload) < quicInitialMinimum || payload[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(payload[1:5]) != 1 {
		return nil
	}
	request := make([]byte, stunHeaderBytes)
	binary.BigEndian.PutUint16(request, stunBinding)
	binary.BigEndian.PutUint32(request[4:8], stunCookie)
	if _, err := rand.Read(request[8:]); err != nil {
		return nil
	}
	return request
}
