package main

import (
	"github.com/Nishef1/ktest/internal/coreprocess"
	"os/exec"
)

// The terminal uses the same scoped child-process lifecycle as Android.
func runTracked(cmd *exec.Cmd) error           { return coreprocess.Run(cmd) }
func reapTracked() int                         { return coreprocess.Reap() }
func trackedCount() int                        { return coreprocess.Count() }
func configureEnrollmentProcess(cmd *exec.Cmd) { coreprocess.Configure(cmd) }
func hideConsole(cmd *exec.Cmd)                { coreprocess.HideConsole(cmd) }
func killChildrenOnExit()                      { coreprocess.KillChildrenOnExit() }
