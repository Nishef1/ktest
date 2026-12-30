package smartproxy

import "net"

// SplitTLSMidSNI returns the byte offset exactly at the midpoint of the
// server_name extension hostname inside a single-record TLS ClientHello.
// It returns (0, false) when no SNI hostname of length >= 2 is present.
func SplitTLSMidSNI(f []byte) (int, bool) {
	start, end, ok := sniRange(f)
	if !ok || end-start < 2 {
		return 0, false
	}
	return start + (end-start)/2, true
}

// SendTLSSplit sends a TLS ClientHello split across the midpoint of the SNI
// hostname. When withRecordSplit is true, the ClientHello is first split into
// two valid TLS handshake records at the midpoint and then sent as separate
// TCP segments.
func SendTLSSplit(c net.Conn, f []byte, withRecordSplit bool) error {
	mid, ok := SplitTLSMidSNI(f)
	if !ok {
		_, err := c.Write(f)
		return err
	}
	if withRecordSplit {
		recs, err := splitRecords(f, []int{mid})
		if err != nil {
			_, werr := c.Write(f)
			return werr
		}
		return writeSegments(c, recs)
	}
	return writeSegments(c, [][]byte{f[:mid], f[mid:]})
}
