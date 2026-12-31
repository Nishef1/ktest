package smartproxy

import (
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

type dyingConn struct {
	net.Conn
	data []byte
	end  error
}

func (c *dyingConn) SetReadDeadline(time.Time) error { return nil }

func (c *dyingConn) Read(b []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, c.end
	}
	n := copy(b, c.data)
	c.data = c.data[n:]
	return n, nil
}

func TestAPathThatDiesEarlyCountsAsACut(t *testing.T) {
	dead := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ETIMEDOUT)}
	reset := &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	record := append([]byte{23, 3, 3, 0x40, 0x00}, make([]byte, 0x4000)...)
	for _, test := range []struct {
		name string
		size int
		end  error
		cut  bool
	}{
		{"between records", 1, dead, true},
		{"nothing received", 0, dead, false},
		{"after a long download", wholeBytes/len(record) + 1, dead, false},
		{"reset", 1, reset, false},
	} {
		var data []byte
		for range test.size {
			data = append(data, record...)
		}
		w := &recordWatch{Conn: &dyingConn{data: data, end: test.end}, wait: time.Second}
		buffer := make([]byte, 32<<10)
		for {
			if _, err := w.Read(buffer); err != nil {
				break
			}
		}
		if w.cut.Load() != test.cut {
			t.Fatalf("%s: cut = %t", test.name, w.cut.Load())
		}
	}
}
