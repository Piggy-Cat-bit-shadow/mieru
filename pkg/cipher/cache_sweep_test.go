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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestBlockCipherCacheSweepIsExclusive is the audit's first latch: two callers
// that both see a sweep due must not run two sweeps at the same time. The
// second caller skips the sweep instead of waiting behind it, so a lookup is
// never blocked by a sweep.
func TestBlockCipherCacheSweepIsExclusive(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	original := blockCipherCacheEvict
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	var running, peak, bodies atomic.Int32
	blockCipherCacheEvict = func(time.Time) bool {
		bodies.Add(1)
		current := running.Add(1)
		for {
			observed := peak.Load()
			if current <= observed || peak.CompareAndSwap(observed, current) {
				break
			}
		}
		enteredOnce.Do(func() { close(entered) })
		<-release
		running.Add(-1)
		return false
	}
	defer func() { blockCipherCacheEvict = original }()

	now := time.Now()
	go maybeEvictBlockCipherCache(now)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first sweep never started")
	}

	// The first sweep is parked inside its body. Make a sweep due again for a
	// second caller and check that it returns without entering the body.
	cacheLastSweep.Store(0)
	secondDone := make(chan struct{})
	go func() {
		maybeEvictBlockCipherCache(now)
		close(secondDone)
	}()
	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the second caller blocked behind the running sweep")
	}
	if got := peak.Load(); got != 1 {
		t.Fatalf("concurrent sweep bodies = %d, want 1", got)
	}
	if got := bodies.Load(); got != 1 {
		t.Fatalf("sweep bodies entered = %d, want 1", got)
	}

	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for running.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first sweep never finished")
		}
		time.Sleep(time.Millisecond)
	}

	// Once the sweep finished, the next due caller runs again.
	cacheLastSweep.Store(0)
	maybeEvictBlockCipherCache(now)
	if got := bodies.Load(); got != 2 {
		t.Fatalf("sweep bodies entered = %d, want 2", got)
	}
	if got := peak.Load(); got != 1 {
		t.Fatalf("concurrent sweep bodies = %d, want 1", got)
	}
}

// TestBlockCipherCacheSweepDoesNotDeleteReplacedEntry is the audit's second
// latch: after the scan observed an old value, a lookup stores a new value for
// the same credential. The removal pass must delete only the value it observed,
// so the new generation is still in the cache and the next lookup hits.
func TestBlockCipherCacheSweepDoesNotDeleteReplacedEntry(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	credential := cacheTestCredential(1)
	now := time.Now()
	if _, err := getCachedCiphers(credential, now); err != nil {
		t.Fatalf("getCachedCiphers() failed: %v", err)
	}
	oldValue, ok := blockCipherCache.Load(credential)
	if !ok {
		t.Fatal("the entry was not cached")
	}

	// The scan runs at an instant that makes the entry idle, so the removal pass
	// is going to try to delete it.
	scan := scanBlockCipherCache(now.Add(cacheIdleTimeout+time.Minute), false)
	if len(scan.entries) != 1 {
		t.Fatalf("the scan observed %d entries, want 1", len(scan.entries))
	}

	// A concurrent lookup regenerates the entry before the removal pass runs.
	if _, err := getCachedCiphers(credential, now.Add(cacheIdleTimeout+time.Minute)); err != nil {
		t.Fatalf("getCachedCiphers() failed: %v", err)
	}
	newValue, ok := blockCipherCache.Load(credential)
	if !ok {
		t.Fatal("the regenerated entry was not cached")
	}
	if newValue == oldValue {
		t.Fatal("the entry was not regenerated")
	}

	scan.remove()
	if value, ok := blockCipherCache.Load(credential); !ok || value != newValue {
		t.Fatal("the removal pass deleted the entry stored after the scan observed the old one")
	}
	if got := cacheEntries.Load(); got != 1 {
		t.Fatalf("cache entry count = %d, want 1", got)
	}
}

// TestBlockCipherCacheSweepKeepsConcurrentInserts checks that entries inserted
// while a sweep is in progress are neither removed by the sweep nor lost from
// the entry count. This replaces the insert counter the audit asked to hand
// over atomically: there is no counter to hand over any more, and the sweep
// snapshot only covers entries that existed when it started.
func TestBlockCipherCacheSweepKeepsConcurrentInserts(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	now := time.Now()
	for i := 0; i < 16; i++ {
		if _, err := getCachedCiphers(cacheTestCredential(i), now); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
	}
	scan := scanBlockCipherCache(now.Add(cacheIdleTimeout+time.Minute), false)

	// Insert while the sweep is in progress: new credentials, and a replacement
	// for one that the scan observed.
	for i := 100; i < 200; i++ {
		if _, err := getCachedCiphers(cacheTestCredential(i), now.Add(cacheIdleTimeout+2*time.Minute)); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
	}
	if _, err := getCachedCiphers(cacheTestCredential(0), now.Add(cacheIdleTimeout+2*time.Minute)); err != nil {
		t.Fatalf("getCachedCiphers() failed: %v", err)
	}

	scan.remove()
	if got, want := cacheEntryCount(), 101; got != want {
		t.Fatalf("cache entries = %d, want %d", got, want)
	}
	if got, want := cacheEntries.Load(), int64(cacheEntryCount()); got != want {
		t.Fatalf("cache entry count = %d, want %d", got, want)
	}
}

// TestBlockCipherCacheEntryAccounting checks that the entry count used to
// decide whether a capacity sweep is due stays equal to the number of entries
// in the map across concurrent inserts, hits, replacements and sweeps.
func TestBlockCipherCacheEntryAccounting(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			now := time.Now()
			for i := 0; i < 500; i++ {
				credential := cacheTestCredential((g*500 + i) % 700)
				if _, err := getCachedCiphers(credential, now); err != nil {
					t.Errorf("getCachedCiphers() failed: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			evictBlockCipherCache(time.Now().Add(cacheIdleTimeout * 2))
		}
	}()
	wg.Wait()

	if got, want := cacheEntries.Load(), int64(cacheEntryCount()); got != want {
		t.Fatalf("cache entry count = %d, want %d", got, want)
	}
}
