package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/Nishef1/ktest/internal/systemtun"
)

func autoElevate(args []string) bool {
	if runtime.GOOS != "windows" || os.Getenv("KTEST_NO_ELEVATE") != "" {
		return false
	}
	if len(args) > 0 && args[0] != "connect" && args[0] != "unblock" {
		return false
	}
	if len(args) > 0 && len(args) > 1 && args[1] == elevatedSessionArg {
		return false
	}
	for _, a := range args {
		switch a {
		case "-h", "-help", "--help":
			return false
		}
	}
	if info, err := os.Stdin.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if exe, err := os.Executable(); err != nil || strings.Contains(strings.ToLower(exe), "go-build") {
		return false
	}
	if systemtun.IsAdmin() {
		return false
	}
	fmt.Println("ktest needs Administrator for the system tunnel and packet tools. Windows will ask for permission.")
	if err := systemtun.Elevate(args); err != nil {
		fmt.Println("Continuing without Administrator:", err)
		return false
	}
	fmt.Println("Opened in the Administrator window. This one can be closed.")
	return true
}
