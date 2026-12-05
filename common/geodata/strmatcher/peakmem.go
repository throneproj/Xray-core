package strmatcher

import (
	"runtime"
	"runtime/debug"
)

// Forced garbage collections mark the whole heap, so only builds of at least these sizes run them.
const (
	PeakMemEntries = 10000
	PeakMemBytes   = 1 << 20
)

// PeakMemGC forces a garbage collection during a large build, and once the build is done also returns the freed
// memory to the OS. iOS and Android collect during every build, for their memory caps.
func PeakMemGC(large, done bool) {
	switch {
	case runtime.GOOS == "ios" || runtime.GOOS == "android":
		runtime.GC()
	case large && done:
		debug.FreeOSMemory()
	case large:
		runtime.GC()
	}
}
