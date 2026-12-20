package metrics

import (
	"runtime"
	"testing"
	"time"
)

// Re-enabling periodic metrics logging repeatedly must not leave the previous
// ticker goroutine behind. Each EnableLogging call starts one loop with its own
// stop channel/ticker; DisableLogging must stop it and the runtime count must
// return to baseline.
func TestM05LoggingRepeatedEnableDisableReturnsGoroutines(t *testing.T) {
	logMutex.Lock()
	oldDuration := logDuration
	logMutex.Unlock()
	t.Cleanup(func() {
		DisableLogging()
		logMutex.Lock()
		logDuration = oldDuration
		logMutex.Unlock()
	})

	DisableLogging()
	if err := SetLoggingDuration(5 * time.Millisecond); err != nil {
		t.Fatalf("SetLoggingDuration() failed: %v", err)
	}
	baseline := runtime.NumGoroutine()
	const cycles = 35
	for i := 0; i < cycles; i++ {
		EnableLogging()
		time.Sleep(12 * time.Millisecond) // let the new loop run at least one tick
		DisableLogging()
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline+1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	final := runtime.NumGoroutine()
	t.Logf("metrics logging cycles=%d goroutines baseline=%d final=%d", cycles, baseline, final)
	if final > baseline+1 {
		t.Fatalf("goroutines after %d logging cycles = %d, baseline = %d", cycles, final, baseline)
	}
}
