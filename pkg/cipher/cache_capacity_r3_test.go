// Copyright (C) 2026  mieru authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package cipher

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The C2 capacity contract: the 32,768/32,769 boundary, the admission ceiling, the per-sweep trim
// cap, the bytes at peak and the watermark after the burst.
//
// # The numbers these tests defend
//
//	cacheRetentionBudget   32,768 entries   capacity sweeps trim toward this
//	cacheOverflowAllowance  4,096 entries   slack that keeps the +1 case from cascading
//	cacheEntriesCeiling    36,864 entries   HARD admission bound (budget + allowance)
//	cacheDeleteBudget       2,048 entries   most one sweep deletes (expired + trim)
//	cacheTrimBatch          2,048 entries   the part of that budget a capacity trim uses
//
// 32,769 simultaneous credentials must be served with ZERO misses per round: the old trigger at
// exactly 32,768 removed the entries the next cycle was about to use, so a one-key overflow turned
// the whole working set into a derivation storm (100% misses, measured by C2).

// cacheBurstCredential returns a synthetic credential distinct from the cycle and eviction labels.
func cacheBurstCredential(round int) string {
	return cacheTestCredential(1_000_000 + round)
}

// TestBlockCipherCacheCapacityBoundaryHasNoMisses is the C2 boundary case: a working set of
// exactly the retention budget and one of budget+1 both stay resident, and two measured rounds
// over each are served from the cache.
func TestBlockCipherCacheCapacityBoundaryHasNoMisses(t *testing.T) {
	for _, size := range []int{cacheRetentionBudget, cacheRetentionBudget + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			clearBlockCipherCache()
			defer clearBlockCipherCache()
			base := cacheCycleEpochStart()
			primeCycleSweepClock(t, base)
			_ = cacheCycleRound(t, size, 0, base)
			for round := 1; round <= 2; round++ {
				misses := cacheCycleRound(t, size, round, base)
				if misses != 0 {
					t.Fatalf("size=%d round=%d: %d misses (want 0); entries=%d ceiling=%d",
						size, round, misses, cacheEntryCount(), cacheEntriesCeiling)
				}
			}
			if got := cacheEntryCount(); got > cacheEntriesCeiling {
				t.Fatalf("size=%d: retained %d entries, want <= %d", size, got, cacheEntriesCeiling)
			}
			t.Logf("size=%d: two measured rounds, 0 misses, %d entries retained", size, cacheEntryCount())
		})
	}
}

// TestBlockCipherCacheBurstIsAdmissionBoundedAndTrimmedInOneBatch drives the cache past the
// ceiling while the sweep lock is held, so no sweep can run during the burst. The publication
// ceiling must still be exact (admission, not the sweep, enforces it), one subsequent lookup must
// remove at most one trim batch, and the idle fallback must release the retained burst once the
// entries are past the idle timeout.
func TestBlockCipherCacheBurstIsAdmissionBoundedAndTrimmedInOneBatch(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()
	base := cacheCycleEpochStart()
	primeCycleSweepClock(t, base)

	var beforeStats runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&beforeStats)

	// Hold the sweep lock: the burst sees no sweep at all, which is the worst case the C2
	// overshoot probe created on purpose.
	cacheSweepLock.Lock()
	const burst = cacheEntriesCeiling + 2*cacheTrimBatch + 64
	for i := 0; i < burst; i++ {
		if _, err := getCachedCiphers(cacheBurstCredential(i), base); err != nil {
			cacheSweepLock.Unlock()
			t.Fatalf("getCachedCiphers(%d) failed: %v", i, err)
		}
	}
	var peakStats runtime.MemStats
	runtime.ReadMemStats(&peakStats)
	peakEntries := cacheEntryCount()
	cacheSweepLock.Unlock()

	if peakEntries != cacheEntriesCeiling {
		t.Fatalf("burst peak = %d entries, want the admission ceiling %d", peakEntries, cacheEntriesCeiling)
	}
	if got := cacheEntries.Load(); got != int64(cacheEntriesCeiling) {
		t.Fatalf("cache entry counter at peak = %d, want %d", got, cacheEntriesCeiling)
	}
	peakBytes := int64(peakStats.HeapAlloc) - int64(beforeStats.HeapAlloc)
	t.Logf("MEASURED burst: %d credentials requested, peak=%d entries, heap=%d B (%.2f MiB, %.0f B/entry), ceiling=%d",
		burst, peakEntries, peakBytes, float64(peakBytes)/(1<<20), float64(peakBytes)/float64(peakEntries), cacheEntriesCeiling)

	// ONE lookup on the full cache starts the capacity sweep. It may remove at most one batch.
	before := cacheEntryCount()
	start := time.Now()
	if _, err := getCachedCiphers(cacheBurstCredential(0), base.Add(time.Second)); err != nil {
		t.Fatalf("lookup after the burst failed: %v", err)
	}
	elapsed := time.Since(start)
	after := cacheEntryCount()
	removed := before - after
	if removed <= 0 {
		t.Fatalf("one lookup removed %d entries from an at-ceiling cache", removed)
	}
	if removed > cacheTrimBatch {
		t.Fatalf("one lookup removed %d entries, want at most %d", removed, cacheTrimBatch)
	}
	if after < cacheRetentionBudget {
		t.Fatalf("the watermark after one batch = %d entries, below the retention budget %d", after, cacheRetentionBudget)
	}
	t.Logf("MEASURED single trim: %d -> %d entries (removed %d, cap %d) in %v; watermark=%d (budget=%d)",
		before, after, removed, cacheTrimBatch, elapsed, after, cacheRetentionBudget)

	// The idle fallback is lookup-triggered too: after cacheIdleTimeout, the
	// successive lookups reclaim the entries that became unusable in
	// cacheDeleteBudget-sized batches. With NO lookups the map retains them; that
	// is the stated lifecycle contract, not an accident.
	idle := base.Add(cacheIdleTimeout + time.Second)
	remaining := cacheEntryCount()
	sweeps := 0
	maxRemoved := 0
	for remaining > 0 {
		before := remaining
		evictBlockCipherCache(idle)
		remaining = cacheEntryCount()
		removed := before - remaining
		if removed > cacheDeleteBudget {
			t.Fatalf("one idle sweep removed %d entries, want at most %d", removed, cacheDeleteBudget)
		}
		if removed > maxRemoved {
			maxRemoved = removed
		}
		sweeps++
		if sweeps > cacheEntriesCeiling/cacheDeleteBudget+2 {
			t.Fatalf("idle reclaim did not converge: %d entries left after %d sweeps", remaining, sweeps)
		}
	}
	t.Logf("MEASURED idle fallback: %d sweeps at +%v, max %d deletions per sweep (cap %d), released all retained entries",
		sweeps, cacheIdleTimeout+time.Second, maxRemoved, cacheDeleteBudget)
}

// TestBlockCipherCacheConcurrentBurstStaysUnderTheCeiling runs the same ceiling against eight
// concurrent publishers. The burst exactly fills the allowance (base+1 = 32,769 resident, 4,096
// new keys, 4,095 free slots), so at least 4,095 of the new keys are admitted and the last one may
// be refused while the count sits at the ceiling. The test then asks what the burst cost: the
// excess credentials were refused (not admitted), the sweep that the full cache triggered removed
// one batch of the oldest entries and left the burst set resident, and a round over the burst set
// pays at most one derivation.
func TestBlockCipherCacheConcurrentBurstStaysUnderTheCeiling(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()
	base := cacheCycleEpochStart()
	primeCycleSweepClock(t, base)
	_ = cacheCycleRound(t, cacheRetentionBudget+1, 0, base)

	const goroutines = 8
	const perGoroutine = 512
	var peak atomic.Int64
	stopSampler := make(chan struct{})
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		for {
			select {
			case <-stopSampler:
				return
			default:
			}
			if current := cacheEntries.Load(); current > peak.Load() {
				peak.Store(current)
			}
			runtime.Gosched()
		}
	}()

	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				credential := cacheBurstCredential(g*perGoroutine + i)
				if _, err := getCachedCiphers(credential, base.Add(2*time.Second)); err != nil {
					t.Errorf("burst lookup failed: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(stopSampler)
	<-samplerDone

	if got := peak.Load(); got > int64(cacheEntriesCeiling) {
		t.Fatalf("concurrent burst peak = %d entries, want <= %d", got, cacheEntriesCeiling)
	}
	filled := cacheEntryCount()
	if filled > cacheEntriesCeiling {
		t.Fatalf("after the burst: %d entries, want <= %d", filled, cacheEntriesCeiling)
	}
	if filled >= cacheEntriesCeiling {
		t.Fatalf("a burst that reached the ceiling did not trigger the capacity batch: %d entries", filled)
	}

	// The burst set is the newest data, so the batch trim removed the warm working set's oldest
	// entries, not the burst keys. A round over the burst set pays at most one derivation: the key
	// admission refused while the cache sat at the ceiling.
	if _, err := getCachedCiphers(cacheBurstCredential(0), base.Add(3*time.Second)); err != nil {
		t.Fatalf("lookup after the burst failed: %v", err)
	}
	misses := 0
	for i := 0; i < goroutines*perGoroutine; i++ {
		credential := cacheBurstCredential(i)
		if !cacheEntryUsable(credential, base.Add(3*time.Second)) {
			misses++
		}
		if _, err := getCachedCiphers(credential, base.Add(3*time.Second)); err != nil {
			t.Fatalf("post-burst round failed: %v", err)
		}
	}
	if misses > 1 {
		t.Fatalf("post-burst round: %d misses over %d admitted-or-refused burst credentials, want at most 1",
			misses, goroutines*perGoroutine)
	}
	if got := cacheEntryCount(); got > cacheEntriesCeiling {
		t.Fatalf("after the post-burst round: %d entries, want <= %d", got, cacheEntriesCeiling)
	}
	t.Logf("MEASURED concurrent burst: %d goroutines x %d keys, peak=%d entries, watermark=%d, post-burst misses=%d/%d, retained=%d",
		goroutines, perGoroutine, peak.Load(), filled, misses, goroutines*perGoroutine, cacheEntryCount())
}
