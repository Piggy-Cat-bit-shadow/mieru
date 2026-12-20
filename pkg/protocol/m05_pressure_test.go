package protocol

import (
	"bytes"
	"context"
	"io"
	mrand "math/rand"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/metrics"
)

// chaosPacketConn adds deterministic loss, duplication and delayed delivery to
// a real UDP socket. Every delayed copy keeps its own buffer, and Close waits
// for pending delayed writes before closing the socket.
type chaosPacketConn struct {
	net.PacketConn
	stats *chaosPacketStats

	rngMu sync.Mutex
	rng   *mrand.Rand

	stateMu   sync.Mutex
	closed    bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type chaosPacketStats struct {
	writes  atomic.Int64
	drops   atomic.Int64
	dups    atomic.Int64
	delayed atomic.Int64
}

func newChaosPacketConn(conn net.PacketConn, seed int64, stats *chaosPacketStats) *chaosPacketConn {
	return &chaosPacketConn{PacketConn: conn, stats: stats, rng: mrand.New(mrand.NewSource(seed))}
}

func (c *chaosPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.stats.writes.Add(1)
	c.rngMu.Lock()
	drop := false
	if len(p) >= 512 {
		drop = c.rng.Intn(8) == 0 // about 12.5% of data datagrams
	} else {
		drop = c.rng.Intn(40) == 0 // control/ACK datagrams survive more often
	}
	duplicate := !drop && c.rng.Intn(5) == 0
	delay := !drop && c.rng.Intn(6) == 0
	var delayMs int
	if delay {
		delayMs = 1 + c.rng.Intn(3)
	}
	c.rngMu.Unlock()
	if drop {
		c.stats.drops.Add(1)
		return len(p), nil
	}

	if !delay {
		n, err := c.PacketConn.WriteTo(p, addr)
		if err != nil {
			return n, err
		}
		if duplicate {
			c.stats.dups.Add(1)
			copyOf := append([]byte(nil), p...)
			c.startAsync(copyOf, addr, 0)
		}
		return n, nil
	}

	copyOf := append([]byte(nil), p...)
	c.stats.delayed.Add(1)
	if duplicate {
		c.stats.dups.Add(1)
		c.startAsync(append([]byte(nil), p...), addr, 0)
	}
	c.startAsync(copyOf, addr, time.Duration(delayMs)*time.Millisecond)
	return len(p), nil
}

func (c *chaosPacketConn) startAsync(p []byte, addr net.Addr, wait time.Duration) {
	c.stateMu.Lock()
	if c.closed {
		c.stateMu.Unlock()
		return
	}
	c.wg.Add(1)
	c.stateMu.Unlock()
	go func() {
		defer c.wg.Done()
		if wait > 0 {
			time.Sleep(wait)
		}
		_, _ = c.PacketConn.WriteTo(p, addr)
	}()
}

func (c *chaosPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.stateMu.Lock()
		c.closed = true
		c.stateMu.Unlock()
		c.wg.Wait()
		err = c.PacketConn.Close()
	})
	return err
}

type chaosPacketDialer struct {
	baseSeed int64
	nextSeed atomic.Int64
	stats    *chaosPacketStats
}

func (d *chaosPacketDialer) ListenPacket(ctx context.Context, network, laddr, _ string) (net.PacketConn, error) {
	var lc net.ListenConfig
	conn, err := lc.ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, err
	}
	return newChaosPacketConn(conn, d.baseSeed+d.nextSeed.Add(1), d.stats), nil
}

type chaosPacketListenerFactory struct {
	baseSeed int64
	nextSeed atomic.Int64
	stats    *chaosPacketStats
}

func (f *chaosPacketListenerFactory) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	var lc net.ListenConfig
	conn, err := lc.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return newChaosPacketConn(conn, f.baseSeed+f.nextSeed.Add(1), f.stats), nil
}

// TestM05PacketChaosPressureReleasesCounts runs real encrypted Mux packet
// sessions over a deterministic lossy/duplicating/reordering UDP path. It
// asserts complete delivered payloads and that goroutine, session, underlay and
// quota-waiter counts return to their pre-test baselines.
func TestM05PacketChaosPressureReleasesCounts(t *testing.T) {
	if testing.Short() {
		t.Skip("M05 pressure test is slow in -short mode")
	}
	port, err := common.UnusedUDPPort()
	if err != nil {
		t.Fatalf("common.UnusedUDPPort() failed: %v", err)
	}
	address := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}

	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()
	baselineUnderlays := UnderlayCurrEstablished.Load()
	baselineSessions := metrics.CurrEstablished.Load()
	baselineQuotaWaiters := ReceiveQuotaWaiters()
	baselineActiveOpens := UnderlayActiveOpens.Load()
	baselinePassiveOpens := UnderlayPassiveOpens.Load()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	chaosStats := &chaosPacketStats{}

	server := newInsecureLegacyPacketMuxForTest(false).
		SetServerUsers(users).
		SetPacketListenerFactory(&chaosPacketListenerFactory{baseSeed: 1001, stats: chaosStats}).
		SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, common.PacketTransport, address, nil)})
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() failed: %v", err)
	}
	client := newInsecureLegacyPacketMuxForTest(true).
		SetClientUserNamePassword("xiaochitang", cipher.HashPassword([]byte("kuiranbudong"), []byte("xiaochitang"))).
		SetClientMultiplexFactor(2).
		SetPacketDialer(&chaosPacketDialer{baseSeed: 2002, stats: chaosStats}).
		SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, common.PacketTransport, nil, address)})

	const runs = 6
	payload := make([]byte, 64*1024)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	for run := 0; run < runs; run++ {
		acceptedCh := make(chan net.Conn, 1)
		go func() {
			conn, acceptErr := server.Accept()
			if acceptErr == nil {
				acceptedCh <- conn
			}
		}()
		conn, dialErr := client.DialContext(context.Background())
		if dialErr != nil {
			t.Fatalf("run %d DialContext() failed: %v", run, dialErr)
		}
		if n, writeErr := conn.Write(payload); writeErr != nil || n != len(payload) {
			t.Fatalf("run %d Write() = (%d, %v), want (%d, nil)", run, n, writeErr, len(payload))
		}
		if closeErr := conn.Close(); closeErr != nil {
			t.Fatalf("run %d Close() failed: %v", run, closeErr)
		}
		var accepted net.Conn
		select {
		case accepted = <-acceptedCh:
		case <-time.After(20 * time.Second):
			t.Fatalf("run %d timed out waiting for server Accept()", run)
		}
		_ = accepted.SetReadDeadline(time.Now().Add(20 * time.Second))
		got, readErr := io.ReadAll(accepted)
		_ = accepted.Close()
		if readErr != nil {
			t.Fatalf("run %d server ReadAll() failed: %v (got %d bytes)", run, readErr, len(got))
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("run %d server received %d bytes, want %d matching bytes", run, len(got), len(payload))
		}
	}

	_ = client.Close()
	_ = server.Close()

	deadline := time.Now().Add(8 * time.Second)
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baselineGoroutines+2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	finalGoroutines := runtime.NumGoroutine()
	finalUnderlays := UnderlayCurrEstablished.Load()
	finalSessions := metrics.CurrEstablished.Load()
	finalQuotaWaiters := ReceiveQuotaWaiters()
	t.Logf("runs=%d writes=%d drops=%d dups=%d delayed=%d; goroutines baseline=%d final=%d; underlays baseline=%d final=%d; sessions baseline=%d final=%d; quota_waiters baseline=%d final=%d; heap before=%d after=%d; underlay opens active=%d passive=%d; mux underlays client=%d server=%d",
		runs, chaosStats.writes.Load(), chaosStats.drops.Load(), chaosStats.dups.Load(), chaosStats.delayed.Load(),
		baselineGoroutines, finalGoroutines,
		baselineUnderlays, finalUnderlays,
		baselineSessions, finalSessions,
		baselineQuotaWaiters, finalQuotaWaiters,
		before.HeapAlloc, after.HeapAlloc,
		UnderlayActiveOpens.Load()-baselineActiveOpens,
		UnderlayPassiveOpens.Load()-baselinePassiveOpens,
		len(client.underlays), len(server.underlays))

	if finalGoroutines > baselineGoroutines+2 {
		t.Errorf("goroutines after chaos pressure = %d, baseline = %d", finalGoroutines, baselineGoroutines)
	}
	if finalUnderlays != baselineUnderlays {
		t.Errorf("UnderlayCurrEstablished after chaos pressure = %d, baseline = %d", finalUnderlays, baselineUnderlays)
	}
	if finalSessions != baselineSessions {
		t.Errorf("session CurrEstablished after chaos pressure = %d, baseline = %d", finalSessions, baselineSessions)
	}
	if finalQuotaWaiters != baselineQuotaWaiters {
		t.Errorf("ReceiveQuotaWaiters after chaos pressure = %d, baseline = %d", finalQuotaWaiters, baselineQuotaWaiters)
	}
	if after.HeapAlloc > before.HeapAlloc+16<<20 {
		t.Errorf("live heap after chaos pressure = %d, baseline = %d", after.HeapAlloc, before.HeapAlloc)
	}
}
