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
	"strconv"
	"testing"
	"time"
)

// BenchmarkBlockCipherCacheHit measures the cache hit path: one map load, one
// expiry check, one monotonic clock read and the sweep due check. It is the
// unit the audit compared between revisions, so it is kept with the same shape.
func BenchmarkBlockCipherCacheHit(b *testing.B) {
	clearBlockCipherCache()
	defer clearBlockCipherCache()

	now := time.Now()
	credential := cacheTestCredential(0)
	if _, err := getCachedCiphers(credential, now); err != nil {
		b.Fatalf("getCachedCiphers() failed: %v", err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := getCachedCiphers(credential, now); err != nil {
			b.Fatalf("getCachedCiphers() failed: %v", err)
		}
	}
}

// BenchmarkBlockCipherDerive measures one cache miss: the three PBKDF2 key
// generations that a miss has to redo.
func BenchmarkBlockCipherDerive(b *testing.B) {
	password := []byte(cacheTestCredential(0))
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := newBlockCipherList(password, now); err != nil {
			b.Fatalf("newBlockCipherList() failed: %v", err)
		}
	}
}

// BenchmarkBlockCipherCacheSweep measures one full sweep over a populated
// cache. The sweep runs at most once a minute on the lookup path of one
// handshake, so this is the worst case added to that handshake.
func BenchmarkBlockCipherCacheSweep(b *testing.B) {
	for _, size := range []int{8192, 16384} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			clearBlockCipherCache()
			defer clearBlockCipherCache()

			now := time.Now()
			for i := 0; i < size; i++ {
				if _, err := getCachedCiphers(cacheTestCredential(i), now); err != nil {
					b.Fatalf("getCachedCiphers() failed: %v", err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				evictBlockCipherCache(now)
			}
		})
	}
}
