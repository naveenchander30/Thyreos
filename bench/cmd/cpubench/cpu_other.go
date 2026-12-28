//go:build !unix

package main

import "time"

var started = time.Now()

// cpuNow falls back to wall-clock time where getrusage is not available.
func cpuNow() time.Duration { return time.Since(started) }

const clock = "wall-clock time (no getrusage on this platform)"
