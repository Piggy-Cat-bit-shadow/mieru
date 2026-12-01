package protocol

// The regression behind this file: StreamUnderlay.Close() unblocked the reader with a deadline of
// "now", then baseUnderlay.Close() spent time closing sessions. By the time it closed done, the
// reader had already rearmed a fresh readOneSegmentTimeout (60-120 s), and nothing woke it again -
// so the underlying TCP connection stayed open long after Close() had returned. A relay that watches
// the peer's socket therefore saw the connection for another minute or two.
//
// The test is deterministic: it waits until the reader is provably blocked in Read, then closes, and
// requires the socket to be closed within a few seconds. On the unfixed code the close only happens
// after readOneSegmentTimeout, so the assertion fails quickly instead of hanging.

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/cipher"
)

// closeProbeConn records the moments that matter: when a Read actually entered the syscall, and when
// Close was called on the underlying socket.
type closeProbeConn struct {
	net.Conn

	readStarted chan struct{}
	readOnce    sync.Once
	closed      chan struct{}
	closeOnce   sync.Once
}

func (c *closeProbeConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() { close(c.readStarted) })
	return c.Conn.Read(p)
}

func (c *closeProbeConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestStreamUnderlayCloseClosesTheSocketWhileTheReaderIsBlocked(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		peer, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- peer
		}
	}()

	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer := <-accepted
	// The peer stays open on purpose: closing it would feed EOF to the reader and take the fast
	// exit path, which is not the shape under test.
	defer peer.Close()

	probe := &closeProbeConn{
		Conn:        raw,
		readStarted: make(chan struct{}),
		closed:      make(chan struct{}),
	}
	block, err := cipher.BlockCipherFromPassword([]byte("close-probe-password"), false)
	if err != nil {
		t.Fatal(err)
	}
	underlay := &StreamUnderlay{
		baseUnderlay:       *newBaseUnderlay(true, 1400, nil),
		conn:               probe,
		block:              block,
		sessionCleanTicker: time.NewTicker(sessionCleanInterval),
	}
	// One live session is the state e2e teardown runs in: baseUnderlay.Close closes the session and
	// waits for it, which is the window in which the reader rearms its deadline.
	if err := underlay.AddSession(NewSession(7, true, 1400, nil, nil), nil); err != nil {
		t.Fatal(err)
	}

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		_ = underlay.RunEventLoop(context.Background())
	}()

	select {
	case <-probe.readStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("the event loop never entered Read")
	}

	start := time.Now()
	if err := underlay.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	select {
	case <-probe.closed:
		t.Logf("underlying socket closed %v after Close()", time.Since(start))
	case <-time.After(5 * time.Second):
		t.Fatalf("the underlying socket was still open 5s after Close() (readOneSegmentTimeout=%v); "+
			"the reader rearms its deadline during session cleanup and nothing wakes it again",
			readOneSegmentTimeout)
	}

	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the event loop did not return after Close()")
	}
}
