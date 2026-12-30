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
	channelNumber      = 0x4000
	channelDataBytes   = 28
)

func quicOpeners(port string, payload []byte) [][]byte {
	request := quicOpener(port, payload)
	if request == nil {
		return nil
	}
	data := make([]byte, 4+channelDataBytes)
	binary.BigEndian.PutUint16(data, channelNumber)
	binary.BigEndian.PutUint16(data[2:], channelDataBytes)
	if _, err := rand.Read(data[4:]); err != nil {
		return [][]byte{request}
	}
	return [][]byte{data, request}
}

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
