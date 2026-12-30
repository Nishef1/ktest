package mobilebridge

import (
	"os"
	"runtime/debug"
)

const (
	androidGCPercent  = 50
	androidMemoryByte = 256 << 20
)

func applyMemoryTuning() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(androidGCPercent)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(androidMemoryByte)
	}
}

func TrimMemory() {
	debug.FreeOSMemory()
}
