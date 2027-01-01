package corelog

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"time"
)

const limit = 96 << 10

var levels = map[string]int{"none": 0, "error": 1, "warning": 2, "info": 3, "debug": 4}

var (
	mu    sync.Mutex
	level = "warning"
	data  []byte
)

func ValidLevel(name string) bool {
	_, ok := levels[name]
	return ok
}

func SetLevel(name string) {
	mu.Lock()
	defer mu.Unlock()
	if ValidLevel(name) {
		level = name
	}
}

func Level() string {
	mu.Lock()
	defer mu.Unlock()
	return level
}

func Enabled(name string) bool {
	mu.Lock()
	defer mu.Unlock()
	return levels[name] > 0 && levels[name] <= levels[level]
}

func store(text []byte) {
	data = append(data, text...)
	if overflow := len(data) - limit; overflow > 0 {
		if end := bytes.IndexByte(data[overflow:], '\n'); end >= 0 {
			overflow += end + 1
		}
		data = append([]byte(nil), data[overflow:]...)
	}
}

func Add(severity, source, text string) {
	if !Enabled(severity) {
		return
	}
	line := fmt.Sprintf("%s [%s] %s: %s\n", time.Now().Format("2006/01/02 15:04:05"), severity, source,
		strings.ReplaceAll(strings.TrimSpace(text), "\n", " "))
	mu.Lock()
	defer mu.Unlock()
	store([]byte(line))
}

func Text() string {
	mu.Lock()
	defer mu.Unlock()
	return string(data)
}

func Clear() {
	mu.Lock()
	defer mu.Unlock()
	data = nil
}

type Writer struct {
	mu      sync.Mutex
	pending []byte
}

func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pending = append(w.pending, p...)
	end := bytes.LastIndexByte(w.pending, '\n')
	if end < 0 && len(w.pending) < 8192 {
		return len(p), nil
	}
	if end < 0 {
		end = len(w.pending) - 1
	}
	if Level() != "none" {
		mu.Lock()
		store(w.pending[:end+1])
		mu.Unlock()
	}
	w.pending = append([]byte(nil), w.pending[end+1:]...)
	return len(p), nil
}
