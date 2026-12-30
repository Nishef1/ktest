//go:build !windows

package coreprocess

import "os/exec"

func HideConsole(*exec.Cmd) {}

func KillChildrenOnExit() {}
