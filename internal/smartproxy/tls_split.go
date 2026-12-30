package smartproxy

import "net"

func SplitTLSMidSNI(f []byte) (int, bool) {
	start, end, ok := sniRange(f)
	if !ok || end-start < 2 {
		return 0, false
	}
	return start + (end-start)/2, true
}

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
