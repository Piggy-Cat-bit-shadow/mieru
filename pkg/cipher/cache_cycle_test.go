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
	"crypto/sha256"
	"fmt"
	"sort"
	"testing"
	"time"
)

// The credentials below are synthetic: each one is the SHA-256 of a public
// label, so no real user secret is used by these tests.

// cacheCycleCredential returns a synthetic, stable credential for a cycle
// position. A deployment whose traffic rotates through the whole set (one
// handshake per credential and per round) is what the audit measured.
func cacheCycleCredential(round int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "cache-cycle-test-credential-%06d", round))
	return string(sum[:])
}

// cacheCycleEpochStart returns an instant that is exactly on the two minute key
// epoch boundary, so every round of a cycle stays inside a single epoch.
func cacheCycleEpochStart() time.Time {
	base := time.Unix(1_800_000_000, 0) // a multiple of the two minute epoch.
	return base.Truncate(KeyRefreshInterval)
}

// cacheCycleInstant returns the lookup instant of a cycle position. Each round
// spans one second of simulated time and the instants grow in scan order, which
// is the adversarial shape for an eviction policy that removes the oldest
// entries: the entries removed first are the ones the next round reaches first.
func cacheCycleInstant(base time.Time, round, index, size int) time.Time {
	step := time.Second / time.Duration(size)
	return base.Add(time.Duration(round)*time.Second + time.Duration(index)*step)
}

// primeCycleSweepClock stamps the last sweep time far in the future without
// touching the cache, so the insertion pass that follows does not start with a
// time triggered sweep at its first entry. That sweep would shift the insert
// based sweep boundaries by one; without this, the counterexample depends on
// what an earlier test left in the package level sweep state.
func primeCycleSweepClock(t *testing.T, base time.Time) {
	t.Helper()
	maybeEvictBlockCipherCache(base.Add(24 * time.Hour))
	if got := cacheLastSweep.Load(); got != base.Add(24*time.Hour).UnixNano() {
		t.Fatalf("the sweep clock was not primed: %d", got)
	}
}

// cacheEntryUsable reports whether the credential has an entry the next lookup
// would use. An entry is usable while it is younger than cacheValidInterval
// (ignoring the jitter that only shortens its life) and belongs to the current
// key epoch.
func cacheEntryUsable(credential string, now time.Time) bool {
	value, ok := blockCipherCache.Load(credential)
	if !ok {
		return false
	}
	entry := value.(*cachedCiphers)
	if entry.epoch != cipherKeyEpoch(now) {
		return false
	}
	return !entry.createTime.Add(cacheValidInterval).Before(now)
}

// cacheCycleRound performs one full pass over the working set and returns the
// number of lookups that did not find a usable cache entry.
func cacheCycleRound(t *testing.T, size, round int, base time.Time) (misses int) {
	t.Helper()
	for i := 0; i < size; i++ {
		credential := cacheCycleCredential(i)
		now := cacheCycleInstant(base, round, i, size)
		if !cacheEntryUsable(credential, now) {
			misses++
		}
		if _, err := getCachedCiphers(credential, now); err != nil {
			t.Fatalf("getCachedCiphers(%d) failed: %v", i, err)
		}
	}
	return misses
}

// TestBlockCipherCacheCyclicScanHasNoMisses is the audit counterexample: a
// deployment with more simultaneously valid credentials than the cache cap used
// to pay a miss for every handshake of every round after the first, because the
// capacity trim removed the entries the next round was about to use and every
// trim caused more misses that armed the next trim. A working set that fits in
// the cache must be served from the cache on every round, and the cache must
// still be bounded.
func TestBlockCipherCacheCyclicScanHasNoMisses(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	sizes := []int{8192, 8704, 9000, 16384}
	for _, size := range sizes {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			clearBlockCipherCache()

			base := cacheCycleEpochStart()
			primeCycleSweepClock(t, base)
			// Warm the cache with one full pass, then measure two rounds.
			_ = cacheCycleRound(t, size, 0, base)

			for round := 1; round <= 2; round++ {
				misses := cacheCycleRound(t, size, round, base)
				if misses != 0 {
					t.Fatalf("round %d of a %d credential cycle: %d misses (%.2f%%), "+
						"want 0; cache entries = %d", round, size, misses,
						100*float64(misses)/float64(size), cacheEntryCount())
				}
			}
			if entries := cacheEntryCount(); entries > cacheEntriesCeiling {
				t.Fatalf("after two rounds: cache entries = %d, want <= %d", entries, cacheEntriesCeiling)
			}
		})
	}
}

// TestBlockCipherCacheHotAndColdMix checks the audit's mixed workload: a hot
// subset must stay resident while cold credentials are scanned around it, and
// the cold scan must not evict the hot entries.
func TestBlockCipherCacheHotAndColdMix(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	const (
		workingSet = 16384
		hotSet     = 256
		rounds     = 2
	)
	base := cacheCycleEpochStart()
	primeCycleSweepClock(t, base)
	for i := 0; i < workingSet; i++ {
		if _, err := getCachedCiphers(cacheCycleCredential(i), cacheCycleInstant(base, 0, i, workingSet)); err != nil {
			t.Fatalf("getCachedCiphers(%d) failed: %v", i, err)
		}
	}

	for round := 1; round <= rounds; round++ {
		for i := 0; i < workingSet; i++ {
			// 80% of the traffic goes to the hot subset, the rest cycles the
			// whole working set.
			position := i
			if i%5 != 0 {
				position = i % hotSet
			}
			credential := cacheCycleCredential(position)
			now := cacheCycleInstant(base, round, i, workingSet)
			if !cacheEntryUsable(credential, now) {
				t.Fatalf("round %d: hot and cold mix missed credential %d", round, i)
			}
			if _, err := getCachedCiphers(credential, now); err != nil {
				t.Fatalf("getCachedCiphers(%d) failed: %v", i, err)
			}
		}
	}
	if entries := cacheEntryCount(); entries > cacheEntriesCeiling {
		t.Fatalf("cache entries = %d, want <= %d", entries, cacheEntriesCeiling)
	}
}

func latencyPercentile(sorted []time.Duration, fraction float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	index := int(fraction * float64(len(sorted)-1))
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

// TestBlockCipherCacheHandshakeLatency measures the tail of the per handshake
// cache work for an 8k and a 16k credential working set, plus the derivation
// ratio. A cache that keeps the working set derives no key on a warm round and
// the tail stays in the tens of nanoseconds; a cache that evicts entries to
// stay under a smaller cap derives three keys per miss and the tail moves to
// the tens of microseconds. The ciphertext generated below is made from the
// warm entry that the measured round reads, so the decrypt attempt in the
// measured path is the real AEAD work.
func TestBlockCipherCacheHandshakeLatency(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	const passes = 2
	sizes := []int{8192, 16384, 32769}
	for _, size := range sizes {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			clearBlockCipherCache()

			// Pick an epoch start in the near future, so a round of the harness
			// stays inside one epoch without depending on the wall clock.
			base := time.Now().Add(time.Hour).Truncate(KeyRefreshInterval)
			primeCycleSweepClock(t, base)
			payload := []byte("handshake latency probe")
			ciphertexts := make([][]byte, size)
			for i := 0; i < size; i++ {
				entry, err := getCachedCiphers(cacheCycleCredential(i), cacheCycleInstant(base, 0, i, size))
				if err != nil {
					t.Fatalf("getCachedCiphers(%d) failed: %v", i, err)
				}
				block := entry.cipherList[1]
				ciphertext := make([]byte, block.NonceSize()+len(payload)+block.Overhead())
				if err := block.Encrypt(ciphertext[:0], payload); err != nil {
					t.Fatalf("Encrypt(%d) failed: %v", i, err)
				}
				ciphertexts[i] = ciphertext
			}

			for pass := 1; pass <= passes; pass++ {
				lookupLatency := make([]time.Duration, 0, size)
				fullLatency := make([]time.Duration, 0, size)
				misses := 0
				for i := 0; i < size; i++ {
					credential := cacheCycleCredential(i)
					now := cacheCycleInstant(base, pass, i, size)
					if !cacheEntryUsable(credential, now) {
						misses++
					}
					start := latencyClock()
					entry, err := getCachedCiphers(credential, now)
					lookupElapsed := latencyDuration(latencyClock() - start)
					if err != nil {
						t.Fatalf("getCachedCiphers(%d) failed: %v", i, err)
					}
					lookupLatency = append(lookupLatency, lookupElapsed)
					start = latencyClock()
					if _, _, err := selectDecryptStateless(ciphertexts[i], nil, entry.cipherList); err != nil {
						t.Fatalf("selectDecryptStateless(%d) failed: %v", i, err)
					}
					fullLatency = append(fullLatency, latencyDuration(latencyClock()-start))
				}
				sort.Slice(lookupLatency, func(i, j int) bool { return lookupLatency[i] < lookupLatency[j] })
				sort.Slice(fullLatency, func(i, j int) bool { return fullLatency[i] < fullLatency[j] })
				t.Logf("size=%d pass=%d misses=%d hit_rate=%.2f%% entries=%d clock_quantum=%v clock_overhead=%v "+
					"lookup_p50=%v lookup_p95=%v lookup_p99=%v lookup_max=%v "+
					"full_p50=%v full_p95=%v full_p99=%v full_max=%v",
					size, pass, misses, 100*float64(size-misses)/float64(size), cacheEntryCount(),
					latencyResolution(), latencyClockOverhead(),
					latencyPercentile(lookupLatency, 0.50), latencyPercentile(lookupLatency, 0.95), latencyPercentile(lookupLatency, 0.99), lookupLatency[len(lookupLatency)-1],
					latencyPercentile(fullLatency, 0.50), latencyPercentile(fullLatency, 0.95), latencyPercentile(fullLatency, 0.99), fullLatency[len(fullLatency)-1])
				if misses != 0 {
					t.Fatalf("size %d pass %d: %d misses, want 0", size, pass, misses)
				}
			}
			if entries := cacheEntryCount(); entries > cacheEntriesCeiling {
				t.Fatalf("cache entries = %d, want <= %d", entries, cacheEntriesCeiling)
			}
		})
	}
}

// TestBlockCipherCacheEpochSwitch checks the synchronized epoch change: an
// entry from the previous epoch is unusable, so the first round after the
// boundary derives again (this is the protocol, not cache eviction), and the
// next round is served from the cache again with the cache still bounded.
func TestBlockCipherCacheEpochSwitch(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	const size = 8704
	base := cacheCycleEpochStart()
	primeCycleSweepClock(t, base)
	_ = cacheCycleRound(t, size, 0, base)

	previousEpoch := cipherKeyEpoch(base)
	base = base.Add(KeyRefreshInterval)
	if got := cipherKeyEpoch(base); got == previousEpoch {
		t.Fatalf("the epoch did not change: %d", got)
	}
	if misses := cacheCycleRound(t, size, 0, base); misses != size {
		t.Fatalf("first round after the epoch switch: %d misses, want %d", misses, size)
	}
	if misses := cacheCycleRound(t, size, 1, base); misses != 0 {
		t.Fatalf("second round after the epoch switch: %d misses, want 0", misses)
	}
	if entries := cacheEntryCount(); entries > cacheEntriesCeiling {
		t.Fatalf("cache entries = %d, want <= %d", entries, cacheEntriesCeiling)
	}
}
