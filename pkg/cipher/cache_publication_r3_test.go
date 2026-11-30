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
	"testing"
	"time"
)

// The C2 publication-order contract of the credential cache.
//
// # The two latches
//
//  1. Generation: a lookup for the previous epoch pauses before it installs its entry, a lookup
//     for the current epoch publishes first, and the delayed one then tries to publish. The
//     delayed value must NOT replace the current template; it is a valid list for its own epoch
//     and the caller still gets it, but publishing it would make the next current-epoch lookup
//     find an unusable entry and derive again.
//  2. Snapshot: a lookup pauses with its entry already claimed but not yet installed, the sweep
//     captures its publication snapshot and starts ranging, and only then the store completes.
//     The entry was published after the snapshot, so the sweep must not observe or remove it.
//
// The hooks are the same two points the audit's overlay used; they are nil in production.

// cacheLatch runs fn once.
func onceHook(fn func()) func() {
	var once sync.Once
	return func() { once.Do(fn) }
}

func TestBlockCipherCacheDelayedPublicationCannotOverwriteNewerEpoch(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()
	base := cacheCycleEpochStart()
	primeCycleSweepClock(t, base)
	credential := cacheCycleCredential(0)

	allocated := make(chan *cachedCiphers, 1)
	release := make(chan struct{})
	done := make(chan error, 1)
	cacheBeforePublish = func(entry *cachedCiphers) {
		// Only the old-epoch lookup is parked; the current-epoch lookup publishes immediately.
		if entry.createTime.Equal(base) {
			allocated <- entry
			<-release
		}
	}
	defer func() { cacheBeforePublish = nil }()

	go func() {
		_, err := getCachedCiphers(credential, base)
		done <- err
	}()
	delayed := <-allocated

	newer, err := getCachedCiphers(credential, base.Add(KeyRefreshInterval))
	if err != nil {
		t.Fatalf("current-epoch lookup failed: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("delayed lookup failed: %v", err)
	}

	stored, ok := blockCipherCache.Load(credential)
	if !ok {
		t.Fatal("the current-epoch entry disappeared from the cache")
	}
	if stored.(*cachedCiphers) != newer {
		t.Fatal("a delayed previous-epoch publication overwrote the current template")
	}
	if delayed.epoch != cipherKeyEpoch(base) {
		t.Fatalf("the delayed entry epoch = %d, want the previous epoch", delayed.epoch)
	}
	if delayed.published.Load() != 0 {
		t.Fatal("the refused entry was marked as published")
	}
	// The template that survived must be the one the CURRENT epoch serves from cache.
	now := base.Add(KeyRefreshInterval)
	if !cacheEntryUsable(credential, now) {
		t.Fatal("the surviving template is not usable in the current epoch")
	}
	if entry, err := getCachedCiphers(credential, now); err != nil {
		t.Fatalf("current-epoch lookup after the latch failed: %v", err)
	} else if entry != newer {
		t.Fatal("the current-epoch lookup did not reuse the surviving template")
	}
}

func TestBlockCipherCacheScanSnapshotExcludesPostScanPublication(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()
	base := cacheCycleEpochStart()
	primeCycleSweepClock(t, base)
	credential := cacheCycleCredential(0)

	atPublish := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	cacheBeforePublish = func(*cachedCiphers) {
		close(atPublish)
		<-release
	}
	defer func() { cacheBeforePublish = nil }()

	go func() {
		_, err := getCachedCiphers(credential, base)
		done <- err
	}()
	<-atPublish
	cacheAfterScanSeq = onceHook(func() {
		close(release)
		if err := <-done; err != nil {
			t.Errorf("delayed lookup failed: %v", err)
		}
	})
	defer func() { cacheAfterScanSeq = nil }()

	// The scan instant makes the entry idle, so if the scan observed it, it would remove it.
	scan := scanBlockCipherCache(base.Add(cacheIdleTimeout+time.Second), false)
	removed := scan.remove()
	if len(scan.entries) != 0 || removed != 0 {
		t.Fatalf("a store published after the scan snapshot was observed: entries=%d removed=%d",
			len(scan.entries), removed)
	}
	if _, ok := blockCipherCache.Load(credential); !ok {
		t.Fatal("the post-scan publication was removed by the sweep")
	}
	// A later scan (taken after the publication completed) does observe and expire it, which
	// proves the exclusion above came from the snapshot rule, not from a broken idle decision.
	later := scanBlockCipherCache(base.Add(cacheIdleTimeout+time.Second), false)
	if len(later.entries) != 1 {
		t.Fatalf("a later scan observed %d entries, want 1", len(later.entries))
	}
	if removed := later.remove(); removed != 1 {
		t.Fatalf("a later scan removed %d entries, want 1", removed)
	}
}
