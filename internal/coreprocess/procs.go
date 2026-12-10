package coreprocess

import (
	"context"
	"os/exec"
	"sync"
	"time"
)

var liveProcs = struct {
	mu    sync.Mutex
	procs map[int]*exec.Cmd
	gone  chan struct{}
}{procs: map[int]*exec.Cmd{}}

func Run(cmd *exec.Cmd) error {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 3 * time.Second
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	closeJob, err := confineTrackedProcess(cmd.Process)
	if err != nil {
		KillTree(pid)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	liveProcs.mu.Lock()
	if len(liveProcs.procs) == 0 {
		liveProcs.gone = make(chan struct{})
	}
	liveProcs.procs[pid] = cmd
	liveProcs.mu.Unlock()
	defer func() {
		closeJob()
		liveProcs.mu.Lock()
		delete(liveProcs.procs, pid)
		if len(liveProcs.procs) == 0 {
			close(liveProcs.gone)
		}
		liveProcs.mu.Unlock()
	}()
	return cmd.Wait()
}

func Reap() int {
	liveProcs.mu.Lock()
	pids := make([]int, 0, len(liveProcs.procs))
	for pid := range liveProcs.procs {
		pids = append(pids, pid)
	}
	liveProcs.mu.Unlock()
	for _, pid := range pids {
		KillTree(pid)
	}
	return len(pids)
}

func Count() int {
	liveProcs.mu.Lock()
	defer liveProcs.mu.Unlock()
	return len(liveProcs.procs)
}

func WaitGone(ctx context.Context, limit time.Duration) bool {
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	for {
		liveProcs.mu.Lock()
		if len(liveProcs.procs) == 0 {
			liveProcs.mu.Unlock()
			return true
		}
		gone := liveProcs.gone
		liveProcs.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return Count() == 0
		case <-gone:
		}
	}
}
