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
	"runtime"
	"sync"
	"testing"
	"time"
)

// The credentials below are synthetic: each one is the SHA-256 of a public
// label, so no real user secret is used by these tests.

func cacheTestCredential(round int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "cache-eviction-test-credential-%06d", round))
	return string(sum[:])
}

func cacheEntryCount() int {
	n := 0
	blockCipherCache.Range(func(key, value any) bool {
		n++
		return true
	})
	return n
}

func clearBlockCipherCache() {
	blockCipherCache.Range(func(key, value any) bool {
		blockCipherCache.Delete(key)
		return true
	})
	cacheEntries.Store(0)
	cacheLastSweep.Store(0)
	cacheSweepPending.Store(false)
}

// TestBlockCipherCacheBoundedUnderCredentialRotation is the regression test for
// the unbounded credential cache: a long lived process that keeps seeing new
// credentials (rotated server users, changed client passwords) must not retain
// one entry per credential forever.
func TestBlockCipherCacheBoundedUnderCredentialRotation(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	now := time.Now()
	const rounds = 1000
	for i := 1; i <= rounds; i++ {
		// One minute of process life, and one new credential, per round.
		now = now.Add(time.Minute)
		if _, err := getCachedCiphers(cacheTestCredential(i), now); err != nil {
			t.Fatalf("getCachedCiphers(round %d) failed: %v", i, err)
		}
		if i == 1 || i == 10 || i == 100 || i == rounds {
			if got := cacheEntryCount(); got > rounds {
				t.Fatalf("round %d: cache entries = %d", i, got)
			}
		}
	}

	if got, max := cacheEntryCount(), int(cacheIdleTimeout/time.Minute)+2; got > max {
		t.Fatalf("after %d rotated credentials: cache entries = %d, want <= %d", rounds, got, max)
	}

	// After the idle timeout, even the entries that are still young must be gone
	// once the process does one more lookup.
	if _, err := getCachedCiphers(cacheTestCredential(rounds+1), now.Add(cacheIdleTimeout+time.Minute)); err != nil {
		t.Fatalf("getCachedCiphers() failed: %v", err)
	}
	if got := cacheEntryCount(); got != 1 {
		t.Fatalf("after the idle timeout: cache entries = %d, want 1", got)
	}
}

// TestBlockCipherCacheKeepsActiveCredential checks that eviction never removes
// a credential that is still in use, which is what keeps healthy sessions from
// paying the key generation cost again.
func TestBlockCipherCacheKeepsActiveCredential(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	now := time.Now()
	active := cacheTestCredential(1)
	if _, err := getCachedCiphers(active, now); err != nil {
		t.Fatalf("getCachedCiphers() failed: %v", err)
	}
	for i := 2; i <= 20; i++ {
		if _, err := getCachedCiphers(cacheTestCredential(i), now); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
	}

	// The active credential is used again, the others become idle.
	evictAt := now.Add(cacheIdleTimeout - time.Minute)
	if _, err := getCachedCiphers(active, evictAt); err != nil {
		t.Fatalf("getCachedCiphers() failed: %v", err)
	}
	evictBlockCipherCache(now.Add(cacheIdleTimeout + time.Second))

	if got := cacheEntryCount(); got != 1 {
		t.Fatalf("cache entries after eviction = %d, want 1", got)
	}
	if _, ok := blockCipherCache.Load(active); !ok {
		t.Fatal("the active credential was evicted")
	}
}

// TestBlockCipherCacheEvictionKeepsCiphersUsable checks that eviction does not
// disturb a session that already holds a cipher, and that a regenerated entry
// still interoperates with the previous one.
func TestBlockCipherCacheEvictionKeepsCiphersUsable(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	now := time.Now()
	credential := cacheTestCredential(1)
	sender, err := BlockCipherFromPassword([]byte(credential), false)
	if err != nil {
		t.Fatalf("BlockCipherFromPassword() failed: %v", err)
	}
	decryptor, err := NewStatelessDecryptor([]byte(credential))
	if err != nil {
		t.Fatalf("NewStatelessDecryptor() failed: %v", err)
	}

	plaintext := []byte("eviction must not disturb a live session")
	ciphertext := make([]byte, sender.NonceSize()+len(plaintext)+sender.Overhead())
	if err := sender.Encrypt(ciphertext[:0], plaintext); err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	// The session decrypts once before the eviction, so it holds its cipher list.
	if _, _, err := decryptor.TryDecrypt(ciphertext, nil); err != nil {
		t.Fatalf("TryDecrypt() before eviction failed: %v", err)
	}

	// Evict everything, then decrypt with the cipher the session already holds.
	evictBlockCipherCache(now.Add(cacheIdleTimeout + time.Minute))
	if got := cacheEntryCount(); got != 0 {
		t.Fatalf("cache entries after eviction = %d, want 0", got)
	}
	if _, _, err := decryptor.TryDecrypt(ciphertext, nil); err != nil {
		t.Fatalf("TryDecrypt() after eviction failed: %v", err)
	}

	// The regenerated entry must still decrypt what the old one encrypted.
	regenerated, err := BlockCipherFromPassword([]byte(credential), false)
	if err != nil {
		t.Fatalf("BlockCipherFromPassword() after eviction failed: %v", err)
	}
	ciphertext2 := make([]byte, regenerated.NonceSize()+len(plaintext)+regenerated.Overhead())
	if err := regenerated.Encrypt(ciphertext2[:0], plaintext); err != nil {
		t.Fatalf("Encrypt() after eviction failed: %v", err)
	}
	if _, _, err := decryptor.TryDecrypt(ciphertext2, nil); err != nil {
		t.Fatalf("TryDecrypt() of the regenerated cipher failed: %v", err)
	}
}

// TestBlockCipherCacheCapacityLimit checks the hard admission ceiling that stops a process seeing
// an unbounded number of distinct credentials from growing without bound, even when every
// credential is used at the same instant. It also checks the per-sweep trim cap: the sweep may only
// move the cache toward the retention budget in cacheTrimBatch-sized steps.
func TestBlockCipherCacheCapacityLimit(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	now := time.Now()
	const rounds = cacheEntriesCeiling + cacheTrimBatch + 32
	for i := 1; i <= rounds; i++ {
		if _, err := getCachedCiphers(cacheTestCredential(i), now); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
	}
	// The publication lock refuses a new key at the ceiling, so the burst can never hold more
	// than cacheEntriesCeiling entries no matter how many credentials it touches.
	if got := cacheEntryCount(); got > cacheEntriesCeiling {
		t.Fatalf("cache entries = %d, want <= %d", got, cacheEntriesCeiling)
	}
	// The newest credential must survive the capacity eviction: a capacity sweep removes the oldest
	// observed values, and the burst's tail was admitted after the last batch was trimmed.
	if _, ok := blockCipherCache.Load(cacheTestCredential(rounds)); !ok {
		t.Fatal("the most recently used credential was evicted")
	}
	// A sweep at the same instant removes nothing more: the remaining entries are young and the
	// cache is under the ceiling.
	before := cacheEntryCount()
	evictBlockCipherCache(now)
	if got := cacheEntryCount(); got != before {
		t.Fatalf("cache entries after a sweep = %d, want %d", got, before)
	}
}

// TestBlockCipherCacheWithoutEvictionGrows is the negative control for the RETENTION budget: with
// the sweep body disabled nothing ever trims toward cacheRetentionBudget, and the cache grows to
// the hard admission ceiling and stops there. The two bounds are independent: eviction brings the
// cache down to the budget, admission keeps it under the ceiling.
func TestBlockCipherCacheWithoutEvictionGrows(t *testing.T) {
	original := blockCipherCacheEvict
	blockCipherCacheEvict = func(time.Time) bool { return false }
	defer func() { blockCipherCacheEvict = original }()

	clearBlockCipherCache()
	defer clearBlockCipherCache()

	now := time.Now()
	const rounds = cacheEntriesCeiling + cacheTrimBatch + 32
	for i := 1; i <= rounds; i++ {
		if _, err := getCachedCiphers(cacheTestCredential(i), now); err != nil {
			t.Fatalf("getCachedCiphers() failed: %v", err)
		}
	}
	if got := cacheEntryCount(); got != cacheEntriesCeiling {
		t.Fatalf("without eviction: cache entries = %d, want the admission ceiling %d (from %d credentials)",
			got, cacheEntriesCeiling, rounds)
	}
	if got := cacheEntries.Load(); got != int64(cacheEntryCount()) {
		t.Fatalf("cache entry counter = %d, want %d", got, cacheEntryCount())
	}
}

// TestBlockCipherCacheConcurrentAccess checks that sessions running against a
// cache that is being swept concurrently still get working ciphers.
func TestBlockCipherCacheConcurrentAccess(t *testing.T) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	var wg sync.WaitGroup
	// One goroutine evicts every entry while the others keep creating and using
	// ciphers, so deletion races with lookup and regeneration.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			evictBlockCipherCache(time.Now().Add(cacheIdleTimeout * 2))
			runtime.Gosched()
		}
	}()
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				// Goroutine 0 keeps adding new credentials, the others reuse a
				// shared set so their entries stay hot.
				round := i % 64
				if g == 0 {
					round = i
				}
				block, err := BlockCipherFromPassword([]byte(cacheTestCredential(round)), true)
				if err != nil {
					t.Errorf("BlockCipherFromPassword() failed: %v", err)
					return
				}
				plaintext := []byte("concurrent cache access")
				ciphertext := make([]byte, block.NonceSize()+len(plaintext)+block.Overhead())
				if err := block.Encrypt(ciphertext[:0], plaintext); err != nil {
					t.Errorf("Encrypt() failed: %v", err)
					return
				}
				if _, err := block.Decrypt(ciphertext); err != nil {
					t.Errorf("Decrypt() failed: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
