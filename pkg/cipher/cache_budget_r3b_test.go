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
	"sort"
	"testing"
	"time"
)

// The C3 remediation contract of the credential cache: one deletion budget for
// every removal path, and one claim order taken before the derivation.
//
//  1. cacheDeleteBudget (2,048) bounds EVERY single sweep, including the
//     expired-entry reclamation. The C3 probe filled 36,864 expired mappings
//     and one lookup deleted all of them: the expired pass was unbounded and
//     the capacity trim had its own quota. The backlog must now drain over
//     subsequent lookups, each removing at most the budget.
//  2. The generation claim is taken BEFORE the derivation. The C3 latch let an
//     earlier same-epoch lookup derive and publish after a later one and
//     replace its newer template. The claim order must follow the start order,
//     independently of the finish order.

// cacheFillEntriesRetained counts the cache entries that are not one of the
// probe credentials, i.e. the synthetic fill entries that survived.
func cacheFillEntriesRetained(probes []string) int {
	present := 0
	for _, credential := range probes {
		if _, ok := blockCipherCache.Load(credential); ok {
			present++
		}
	}
	return cacheEntryCount() - present
}

// cacheExpiredEntryCount counts the entries a sweep at now would consider idle.
func cacheExpiredEntryCount(now time.Time) int {
	nowNano := now.UnixNano()
	n := 0
	blockCipherCache.Range(func(key, value any) bool {
		entry, ok := value.(*cachedCiphers)
		if ok && nowNano-entry.createTime.UnixNano() > int64(cacheIdleTimeout) {
			n++
		}
		return true
	})
	return n
}

// fillSyntheticCacheEntries publishes count synthetic entries created at the
// given instant. The cipher list is irrelevant here: the entries exist to be
// observed and removed by the sweep, and no cipher is ever used from them.
func fillSyntheticCacheEntries(t *testing.T, offset, count int, created time.Time) {
	t.Helper()
	for i := 0; i < count; i++ {
		entry := &cachedCiphers{
			createTime: created,
			epoch:      cipherKeyEpoch(created),
			startSeq:   cacheClaimSeq.Add(1),
		}
		if !publishCachedCiphers(cacheBurstCredential(offset+i), entry) {
			t.Fatalf("publishCachedCiphers(%d) refused at %d entries", offset+i, cacheEntryCount())
		}
	}
}

// drainExpiredBacklog performs lookups until no expired entry is left and
// checks every single lookup against the budget. It returns per lookup latency,
// the largest number of entries one lookup removed, and the number of lookups.
func drainExpiredBacklog(t *testing.T, fill int, now time.Time, probes *[]string) (latencies []time.Duration, maxRemoved, lookups int) {
	t.Helper()
	for cacheExpiredEntryCount(now) > 0 {
		if lookups > cacheEntriesCeiling/cacheDeleteBudget+2 {
			t.Fatalf("expired backlog did not drain after %d lookups, %d expired entries left",
				lookups, cacheExpiredEntryCount(now))
		}
		credential := cacheCycleCredential(len(*probes))
		*probes = append(*probes, credential)
		retainedBefore := cacheFillEntriesRetained(*probes)
		start := latencyClock()
		if _, err := getCachedCiphers(credential, now); err != nil {
			t.Fatalf("drain lookup %d failed: %v", lookups, err)
		}
		latencies = append(latencies, latencyDuration(latencyClock()-start))
		removed := retainedBefore - cacheFillEntriesRetained(*probes)
		if removed > cacheDeleteBudget {
			t.Fatalf("one drain lookup removed %d entries, want at most %d", removed, cacheDeleteBudget)
		}
		if removed > maxRemoved {
			maxRemoved = removed
		}
		lookups++
	}
	return latencies, maxRemoved, lookups
}

// logRecoveryLatency prints the measured tail of the lookups that drain an
// expired backlog: this is the first traffic after a long idle period.
func logRecoveryLatency(t *testing.T, label string, latencies []time.Duration) {
	t.Helper()
	if len(latencies) == 0 {
		t.Logf("MEASURED %s: no drain lookup was needed", label)
		return
	}
	sorted := append([]time.Duration(nil), latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	t.Logf("MEASURED %s: lookups=%d clock_quantum=%v clock_overhead=%v p50=%v p95=%v p99=%v max=%v",
		label, len(sorted), latencyResolution(), latencyClockOverhead(),
		latencyPercentile(sorted, 0.50), latencyPercentile(sorted, 0.95),
		latencyPercentile(sorted, 0.99), sorted[len(sorted)-1])
}

// TestBlockCipherCacheSingleSweepDeletionBudget pins the one-budget rule at the
// three boundaries the C3 report asks for: below the ceiling (idle-only path),
// at the ceiling (capacity path) and a mix of expired and live entries (both
// paths in one sweep). Every lookup deletes at most cacheDeleteBudget expired
// entries, and the backlog that the first lookup leaves behind is reclaimed by
// the following lookups without waiting for cacheSweepInterval.
func TestBlockCipherCacheSingleSweepDeletionBudget(t *testing.T) {
	t.Run("below-ceiling-2049", func(t *testing.T) {
		clearBlockCipherCache()
		defer clearBlockCipherCache()
		base := cacheCycleEpochStart()
		const fill = cacheDeleteBudget + 1
		fillSyntheticCacheEntries(t, 0, fill, base)
		now := base.Add(cacheIdleTimeout + time.Second)

		probes := []string{cacheCycleCredential(0)}
		start := latencyClock()
		if _, err := getCachedCiphers(probes[0], now); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
		firstLatency := latencyDuration(latencyClock() - start)
		removed := fill - cacheFillEntriesRetained(probes)
		if removed != cacheDeleteBudget {
			t.Fatalf("below the ceiling, one lookup removed %d expired entries, want the budget %d",
				removed, cacheDeleteBudget)
		}
		if expired := cacheExpiredEntryCount(now); expired != fill-removed {
			t.Fatalf("after the first lookup: %d expired entries left, want %d", expired, fill-removed)
		}
		if !cacheSweepPending.Load() {
			t.Fatal("the first lookup left an expired backlog but did not schedule another sweep")
		}
		latencies, maxRemoved, lookups := drainExpiredBacklog(t, fill, now, &probes)
		latencies = append([]time.Duration{firstLatency}, latencies...)
		if expired := cacheExpiredEntryCount(now); expired != 0 {
			t.Fatalf("%d expired entries left after the drain", expired)
		}
		if cacheSweepPending.Load() {
			t.Fatal("the sweep is still pending after the expired backlog drained")
		}
		if got := fill - cacheFillEntriesRetained(probes); got != fill {
			t.Fatalf("reclaimed %d of %d expired entries", got, fill)
		}
		logRecoveryLatency(t, "below-ceiling recovery", latencies)
		t.Logf("MEASURED below-ceiling: first=%v one_lookup_removed=%d drain_lookups=%d max_removed_per_lookup=%d cap=%d",
			firstLatency, removed, lookups, maxRemoved, cacheDeleteBudget)
	})

	t.Run("at-ceiling-36864", func(t *testing.T) {
		clearBlockCipherCache()
		defer clearBlockCipherCache()
		base := cacheCycleEpochStart()
		const fill = cacheEntriesCeiling
		fillSyntheticCacheEntries(t, 0, fill, base)
		now := base.Add(cacheIdleTimeout + time.Second)

		probes := []string{cacheCycleCredential(0)}
		start := latencyClock()
		if _, err := getCachedCiphers(probes[0], now); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
		firstLatency := latencyDuration(latencyClock() - start)
		removed := fill - cacheFillEntriesRetained(probes)
		if removed != cacheDeleteBudget {
			t.Fatalf("at the ceiling, one lookup removed %d expired entries, want the budget %d",
				removed, cacheDeleteBudget)
		}
		if !cacheSweepPending.Load() {
			t.Fatal("the at-ceiling lookup left an expired backlog but did not schedule another sweep")
		}
		latencies, maxRemoved, lookups := drainExpiredBacklog(t, fill, now, &probes)
		latencies = append([]time.Duration{firstLatency}, latencies...)
		if expired := cacheExpiredEntryCount(now); expired != 0 {
			t.Fatalf("%d expired entries left after the drain", expired)
		}
		if cacheSweepPending.Load() {
			t.Fatal("the sweep is still pending after the expired backlog drained")
		}
		if got := fill - cacheFillEntriesRetained(probes); got != fill {
			t.Fatalf("reclaimed %d of %d expired entries", got, fill)
		}
		// 36,864 / 2,048 = 18 lookups: the first one plus the drain.
		if total := lookups + 1; total != fill/cacheDeleteBudget {
			t.Fatalf("drained the backlog in %d lookups, want %d", total, fill/cacheDeleteBudget)
		}
		logRecoveryLatency(t, "at-ceiling recovery", latencies)
		t.Logf("MEASURED at-ceiling: first=%v one_lookup_removed=%d drain_lookups=%d max_removed_per_lookup=%d cap=%d total_removed=%d",
			firstLatency, removed, lookups, maxRemoved, cacheDeleteBudget, fill)
	})

	t.Run("mixed-expired-and-live", func(t *testing.T) {
		clearBlockCipherCache()
		defer clearBlockCipherCache()
		base := cacheCycleEpochStart()
		const fill = cacheEntriesCeiling
		const expiredFill = 1000
		fillSyntheticCacheEntries(t, 0, expiredFill, base)
		// The live entries are one second younger than the idle timeout at the
		// scan instant, so only the capacity trim may remove them.
		fillSyntheticCacheEntries(t, expiredFill, fill-expiredFill, base.Add(cacheIdleTimeout))
		now := base.Add(cacheIdleTimeout + time.Second)

		probes := []string{cacheCycleCredential(0)}
		if _, err := getCachedCiphers(probes[0], now); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
		removed := fill - cacheFillEntriesRetained(probes)
		if removed != cacheDeleteBudget {
			t.Fatalf("mixed lookup removed %d entries, want the shared budget %d", removed, cacheDeleteBudget)
		}
		if expired := cacheExpiredEntryCount(now); expired != 0 {
			t.Fatalf("mixed lookup left %d expired entries, want 0", expired)
		}
		// The expired pass used expiredFill of the budget; the capacity trim may
		// use only the rest, so the live set cannot drop below the retention
		// budget in one sweep.
		liveRemoved := removed - expiredFill
		if liveRemoved != cacheDeleteBudget-expiredFill {
			t.Fatalf("capacity trim removed %d live entries, want %d (the rest of the budget)",
				liveRemoved, cacheDeleteBudget-expiredFill)
		}
		remaining := cacheFillEntriesRetained(probes)
		if remaining != fill-expiredFill-liveRemoved {
			t.Fatalf("retained %d fill entries, want %d", remaining, fill-expiredFill-liveRemoved)
		}
		if remaining < cacheRetentionBudget {
			t.Fatalf("one mixed sweep dropped the live set to %d, below the retention budget %d",
				remaining, cacheRetentionBudget)
		}
		if cacheSweepPending.Load() {
			t.Fatal("no expired entry was left behind, but another sweep was scheduled")
		}
		t.Logf("MEASURED mixed: entries=%d expired=%d live=%d one_lookup_removed=%d (expired %d + live %d) cap=%d retained=%d",
			fill, expiredFill, fill-expiredFill, removed, expiredFill, liveRemoved, cacheDeleteBudget, remaining)
	})
}

// TestBlockCipherCacheSameEpochClaimOrder is the C3 latch: the earlier lookup
// claims its generation before the derivation starts, pauses, the later lookup
// of the same epoch derives and publishes first, and the earlier lookup then
// resumes. The later template must survive; the earlier result is still returned
// to its own caller but must not be published.
func TestBlockCipherCacheSameEpochClaimOrder(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()
	base := cacheCycleEpochStart()
	newerTime := base.Add(time.Second)
	if cipherKeyEpoch(base) != cipherKeyEpoch(newerTime) {
		t.Fatal("the fixture crossed a key epoch")
	}
	primeCycleSweepClock(t, base)
	credential := cacheCycleCredential(0)

	paused := make(chan uint64, 1)
	resume := make(chan struct{})
	cacheBeforeDerive = func(now time.Time) {
		if now.Equal(base) {
			// The claim must already be taken when the derivation starts.
			paused <- cacheClaimSeq.Load()
			<-resume
		}
	}
	defer func() { cacheBeforeDerive = nil }()

	type lookupResult struct {
		entry *cachedCiphers
		err   error
	}
	done := make(chan lookupResult, 1)
	go func() {
		entry, err := getCachedCiphers(credential, base)
		done <- lookupResult{entry: entry, err: err}
	}()
	claimAtPause := <-paused
	if claimAtPause == 0 {
		t.Fatal("the derivation latch ran before the generation claim")
	}

	newer, err := getCachedCiphers(credential, newerTime)
	if err != nil {
		t.Fatalf("the later same-epoch lookup failed: %v", err)
	}
	close(resume)
	older := <-done
	if older.err != nil {
		t.Fatalf("the earlier same-epoch lookup failed: %v", older.err)
	}

	if older.entry == newer {
		t.Fatal("the earlier lookup reused the later template instead of deriving")
	}
	if older.entry.startSeq != claimAtPause {
		t.Fatalf("the earlier lookup published claim %d, want the pre-derivation claim %d",
			older.entry.startSeq, claimAtPause)
	}
	if !older.entry.createTime.Equal(base) {
		t.Fatalf("the earlier lookup template was built at off=%v, want off=0",
			older.entry.createTime.Sub(base))
	}
	if older.entry.published.Load() != 0 {
		t.Fatal("the earlier same-epoch template was published after the later one")
	}
	if newer.startSeq <= claimAtPause {
		t.Fatalf("the later lookup claimed %d, want more than the earlier claim %d",
			newer.startSeq, claimAtPause)
	}

	stored, ok := blockCipherCache.Load(credential)
	if !ok {
		t.Fatal("the newer same-epoch template disappeared from the cache")
	}
	if current := stored.(*cachedCiphers); current != newer {
		t.Fatalf("the late earlier-epoch publication replaced the newer same-epoch template: "+
			"stored offset=%v newer offset=%v stored seq=%d newer seq=%d",
			current.createTime.Sub(base), newer.createTime.Sub(base),
			current.startSeq, newer.startSeq)
	}
	// The surviving template is the one the next lookup serves from the cache.
	entry, err := getCachedCiphers(credential, newerTime)
	if err != nil {
		t.Fatalf("the lookup after the latch failed: %v", err)
	}
	if entry != newer {
		t.Fatal("the lookup after the latch did not reuse the newer template")
	}
}
