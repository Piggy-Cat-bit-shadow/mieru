package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

type lifecycleGateDialer struct {
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
	allowOnce sync.Once
}

func (d *lifecycleGateDialer) allow() {
	d.allowOnce.Do(func() { close(d.release) })
}

func (d *lifecycleGateDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.enterOnce.Do(func() { close(d.entered) })
	<-d.release
	server, client := net.Pipe()
	_ = server.Close()
	return client, nil
}

// TestClientDialRacingStopIsRejected parks an SDK dial inside its dialer,
// lets Stop finish (it must not wait for that dial), and only then lets the
// dial succeed. The caller already withdrew when Stop completed; no connection
// may be handed back, not even in handshake_mode no_wait where DialContext
// normally returns an EarlyConn before the SOCKS5 exchange.
func TestClientDialRacingStopIsRejected(t *testing.T) {
	gate := &lifecycleGateDialer{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	defer gate.allow()

	profile := generateClientProfile(t)
	profile.HandshakeMode = pb.HandshakeMode_HANDSHAKE_NO_WAIT.Enum()
	client := NewClient()
	if err := client.Store(&ClientConfig{Profile: profile, Dialer: gate}); err != nil {
		t.Fatalf("Store() failed: %v", err)
	}
	if err := client.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	if !client.IsRunning() {
		t.Fatal("client is not running after Start")
	}

	type dialResult struct {
		conn net.Conn
		err  error
	}
	result := make(chan dialResult, 1)
	go func() {
		conn, err := client.DialContext(context.Background(), &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443})
		result <- dialResult{conn: conn, err: err}
	}()
	select {
	case <-gate.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("DialContext never entered the dialer")
	}

	stopDone := make(chan error, 1)
	go func() { stopDone <- client.Stop() }()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("Stop() failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() blocked on an in-flight dial")
	}
	if client.IsRunning() {
		t.Fatal("client is still running after Stop")
	}

	// The in-flight DialContext took its snapshot before Stop. Let the dialer
	// finish after Stop has already closed the Mux.
	gate.allow()
	select {
	case r := <-result:
		if r.err == nil {
			if r.conn != nil {
				_ = r.conn.Close()
			}
			t.Fatal("DialContext returned success after Stop completed")
		}
		if r.conn != nil {
			_ = r.conn.Close()
			t.Fatal("DialContext returned a connection together with an error")
		}
		if !errors.Is(r.err, ErrClientIsNotRunning) {
			t.Fatalf("DialContext error = %v, want ErrClientIsNotRunning", r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("DialContext did not return after its dialer was released")
	}

	// A stopped client still refuses new dials, and Stop/Close are reentrant.
	if _, err := client.DialContext(context.Background(), &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}); !errors.Is(err, ErrClientIsNotRunning) {
		t.Fatalf("DialContext after Stop error = %v, want ErrClientIsNotRunning", err)
	}
	if err := client.Stop(); err != nil {
		t.Fatalf("second Stop() failed: %v", err)
	}
}

// A running client can lose one stale underlay while the Mux prunes its dead
// session asynchronously. That dial error must stay the underlying error so
// callers can retry it; it is not evidence that the whole client was stopped.
func TestClientRunningClosedUnderlayErrorIsNotReportedAsStopped(t *testing.T) {
	gate := &lifecycleGateDialer{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	gate.allow()
	profile := generateClientProfile(t)
	client := NewClient()
	if err := client.Store(&ClientConfig{Profile: profile, Dialer: gate}); err != nil {
		t.Fatalf("Store() failed: %v", err)
	}
	if err := client.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	defer func() {
		if err := client.Stop(); err != nil {
			t.Errorf("Stop() failed: %v", err)
		}
	}()

	_, err := client.DialContext(context.Background(), &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443})
	if err == nil {
		t.Fatal("DialContext unexpectedly succeeded through the closed underlay")
	}
	if errors.Is(err, ErrClientIsNotRunning) {
		t.Fatalf("a closed stale underlay was misreported as a stopped client: %v", err)
	}
	if !client.IsRunning() {
		t.Fatal("the running client was reported as stopped after one stale underlay failed")
	}
}
