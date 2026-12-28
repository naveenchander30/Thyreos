//go:build unix

package main

import (
	"syscall"
	"time"
)

// cpuNow is the CPU time this process has used so far (user + system).
func cpuNow() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

const clock = "process CPU time"
