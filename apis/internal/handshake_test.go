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

package internal_test

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/internal"
	"github.com/enfein/mieru/v3/apis/model"
)

func handshakeDestination() model.NetAddrSpec {
	return model.NetAddrSpec{
		AddrSpec: model.AddrSpec{FQDN: "example.com", Port: 80},
		Net:      "tcp",
	}
}

// fakeHandshakeServer reads one SOCKS5 request and either answers it or stays
// silent, depending on the test.
func fakeHandshakeServer(t *testing.T, serverConn net.Conn, reply bool, ready chan<- struct{}) {
	t.Helper()
	defer serverConn.Close()
	var request model.Request
	if err := request.ReadFromSocks5(serverConn); err != nil {
		return
	}
	if ready != nil {
		close(ready)
	}
	if !reply {
		// Hold the connection open without answering: the client must be
		// bounded by its own context, not by the server.
		_, _ = io.Copy(io.Discard, serverConn)
		return
	}
	response := &model.Response{
		Reply:    constant.Socks5ReplySuccess,
		BindAddr: model.AddrSpec{IP: net.IPv4zero, Port: 0},
	}
	_ = response.WriteToSocks5(serverConn)
	_, _ = io.Copy(io.Discard, serverConn)
}

// runPostDialHandshakeWithWatchdog runs the handshake in a goroutine so a
// regression that ignores the context fails the test instead of hanging the
// package (the old implementation had no bound on the request write at all).
func runPostDialHandshakeWithWatchdog(t *testing.T, ctx context.Context, conn net.Conn) (error, time.Duration) {
	t.Helper()
	type result struct {
		err     error
		elapsed time.Duration
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		_, err := internal.PostDialHandshake(ctx, conn, handshakeDestination())
		done <- result{err: err, elapsed: time.Since(start)}
	}()
	select {
	case res := <-done:
		return res.err, res.elapsed
	case <-time.After(5 * time.Second):
		t.Fatal("PostDialHandshake did not return; the handshake is not bounded by the caller's context")
		return nil, 0
	}
}

func TestPostDialHandshakeCompletes(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	serverReady := make(chan struct{})
	go fakeHandshakeServer(t, serverConn, true, serverReady)

	response, err := internal.PostDialHandshake(context.Background(), clientConn, handshakeDestination())
	if err != nil {
		t.Fatalf("PostDialHandshake() failed: %v", err)
	}
	if response.Reply != constant.Socks5ReplySuccess {
		t.Fatalf("PostDialHandshake() reply = %d, want success", response.Reply)
	}
	select {
	case <-serverReady:
	case <-time.After(time.Second):
		t.Fatal("the request was never written to the peer")
	}
}

// A response that never arrives must be bounded by the caller's deadline, and
// the result must still identify the caller as the reason.
func TestPostDialHandshakeResponseWaitIsBoundedByCallerDeadline(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	serverReady := make(chan struct{})
	go fakeHandshakeServer(t, serverConn, false, serverReady)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err, elapsed := runPostDialHandshakeWithWatchdog(t, ctx, clientConn)
	if err == nil {
		t.Fatal("PostDialHandshake() succeeded although the server never answered")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("PostDialHandshake() error = %v, want context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "failed to read socks5 connection response") {
		t.Fatalf("PostDialHandshake() error = %v, want the response-read stage", err)
	}
	if elapsed < 150*time.Millisecond || elapsed > time.Second {
		t.Fatalf("PostDialHandshake() returned in %s, want ~200ms", elapsed)
	}
}

// A cancellation (not a deadline) during the response wait must end the
// handshake promptly and report context.Canceled.
func TestPostDialHandshakeCancelEndsTheResponseWait(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	serverReady := make(chan struct{})
	go fakeHandshakeServer(t, serverConn, false, serverReady)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-serverReady
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	defer cancel()
	err, elapsed := runPostDialHandshakeWithWatchdog(t, ctx, clientConn)
	if err == nil {
		t.Fatal("PostDialHandshake() succeeded although it was cancelled")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("PostDialHandshake() error = %v, want context.Canceled", err)
	}
	if elapsed < 100*time.Millisecond || elapsed > time.Second {
		t.Fatalf("PostDialHandshake() returned in %s, want ~100ms", elapsed)
	}
}

// The request write used to be unbounded: the 10 s clock started only after it
// returned. With a peer that never reads, the write must be bounded by the
// caller's deadline just like the read.
func TestPostDialHandshakeRequestWriteIsBoundedByCallerDeadline(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	// The fake server never reads, so net.Pipe's write cannot complete.

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err, elapsed := runPostDialHandshakeWithWatchdog(t, ctx, clientConn)
	if err == nil {
		t.Fatal("PostDialHandshake() succeeded although the request write never completed")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("PostDialHandshake() error = %v, want context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), "failed to write socks5 connection request") {
		t.Fatalf("PostDialHandshake() error = %v, want the request-write stage", err)
	}
	if elapsed < 150*time.Millisecond || elapsed > time.Second {
		t.Fatalf("PostDialHandshake() returned in %s, want ~200ms", elapsed)
	}
}

// laggingDeadlineContext has the one property a standard context can show
// during the small window between its deadline passing and the timer
// goroutine running: Deadline is already reached while Err still reports nil.
type laggingDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c *laggingDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (c *laggingDeadlineContext) Err() error                  { return nil }

// A caller deadline is the reason for the failed I/O even when the socket
// deadline fires before context.Err() observes the timer. Both stages must
// still report context.DeadlineExceeded rather than a bare i/o timeout.
func TestPostDialHandshakeAttributesDeadlineWhenContextErrLags(t *testing.T) {
	testCases := []struct {
		name      string
		readStage bool
		wantStage string
	}{
		{name: "request write", wantStage: "failed to write socks5 connection request"},
		{name: "response read", readStage: true, wantStage: "failed to read socks5 connection response"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			ctx := &laggingDeadlineContext{
				Context:  context.Background(),
				deadline: time.Now().Add(50 * time.Millisecond),
			}
			if testCase.readStage {
				go fakeHandshakeServer(t, serverConn, false, nil)
			} else {
				defer serverConn.Close()
			}

			err, _ := runPostDialHandshakeWithWatchdog(t, ctx, clientConn)
			if err == nil {
				t.Fatal("PostDialHandshake() succeeded with an expired caller deadline")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("PostDialHandshake() error = %v, want context.DeadlineExceeded", err)
			}
			if !strings.Contains(err.Error(), testCase.wantStage) {
				t.Fatalf("PostDialHandshake() error = %v, want stage %q", err, testCase.wantStage)
			}
		})
	}
}

// A completed handshake must leave no deadline behind: the caller's context may
// expire afterwards (normal for a setup context), and the connection must keep
// working.
func TestPostDialHandshakeClearsItsDeadlineOnSuccess(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	deferHandshake := make(chan struct{})
	go func() {
		var request model.Request
		if request.ReadFromSocks5(serverConn) != nil {
			return
		}
		response := &model.Response{
			Reply:    constant.Socks5ReplySuccess,
			BindAddr: model.AddrSpec{IP: net.IPv4zero, Port: 0},
		}
		if response.WriteToSocks5(serverConn) != nil {
			return
		}
		<-deferHandshake
		_, _ = serverConn.Write([]byte("x"))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, err := internal.PostDialHandshake(ctx, clientConn, handshakeDestination())
	if err != nil {
		t.Fatalf("PostDialHandshake() failed: %v", err)
	}
	// Let the context expire after the handshake completed. A deadline that was
	// not disarmed would fire here and poison the next read.
	time.Sleep(150 * time.Millisecond)
	cancel()
	close(deferHandshake)

	readResult := make(chan error, 1)
	go func() {
		buffer := make([]byte, 1)
		_, readErr := clientConn.Read(buffer)
		readResult <- readErr
	}()
	select {
	case readErr := <-readResult:
		if readErr != nil {
			t.Fatalf("Read() after the handshake failed: %v", readErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read() after the handshake blocked")
	}
}
