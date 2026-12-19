package protocol

// P3-M04: PacketUnderlay.Close must deliver the abort close request of every
// live session before the transport can be torn down. Wake its reader first
// and a non-timeout read result (for example the reset Windows reports for an
// earlier ICMP error) lets RunEventLoop return while baseUnderlay.Close is
// still writing those frames; its deferred conn.Close then drops all of them.

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/stderror"
)

type m04CloseReadErrorPacketConn struct {
	net.PacketConn

	expedite atomic.Bool

	futureDeadlineOnce sync.Once
	futureDeadline     chan struct{}
	pastDeadline       chan struct{}
	allowClose         chan struct{}
	releaseOnce        sync.Once

	closed    chan struct{}
	closeOnce sync.Once
}

func newM04CloseReadErrorPacketConn(conn net.PacketConn) *m04CloseReadErrorPacketConn {
	return &m04CloseReadErrorPacketConn{
		PacketConn:     conn,
		futureDeadline: make(chan struct{}),
		pastDeadline:   make(chan struct{}),
		allowClose:     make(chan struct{}),
		closed:         make(chan struct{}),
	}
}

func (c *m04CloseReadErrorPacketConn) release() {
	c.releaseOnce.Do(func() { close(c.allowClose) })
}

func (c *m04CloseReadErrorPacketConn) SetReadDeadline(t time.Time) error {
	err := c.PacketConn.SetReadDeadline(t)
	if t.IsZero() {
		return err
	}
	if t.Before(time.Now().Add(time.Second)) {
		c.expedite.Store(true)
		select {
		case <-c.pastDeadline:
		default:
			close(c.pastDeadline)
			<-c.allowClose
		}
		return err
	}
	c.futureDeadlineOnce.Do(func() { close(c.futureDeadline) })
	return err
}

func (c *m04CloseReadErrorPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil && c.expedite.Load() && stderror.IsTimeout(err) {
		// A real UDP read can fail with a queued ICMP error instead of the
		// timeout this deadline would otherwise produce.
		return 0, nil, errors.New("m04 simulated UDP read reset")
	}
	return n, addr, err
}

func (c *m04CloseReadErrorPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

func TestM04PacketUnderlayCloseWritesAbortFramesBeforeReaderCanCloseConn(t *testing.T) {
	block, err := cipher.BlockCipherFromPassword([]byte(t.Name()), true)
	if err != nil {
		t.Fatal(err)
	}
	rawRecv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rawPeer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = rawRecv.Close()
		t.Fatal(err)
	}
	defer rawPeer.Close()

	gated := newM04CloseReadErrorPacketConn(rawRecv)
	defer gated.release()
	defer gated.Close()

	underlay := &PacketUnderlay{
		baseUnderlay:       *newBaseUnderlay(true, 1400, nil),
		conn:               gated,
		serverAddr:         rawPeer.LocalAddr(),
		block:              block.Clone(),
		sessionCleanTicker: time.NewTicker(time.Hour),
	}
	sessionIDs := []uint32{41, 42}
	for _, id := range sessionIDs {
		session := NewSession(id, true, 1400, nil, nil)
		if err := underlay.AddSession(session, rawPeer.LocalAddr()); err != nil {
			t.Fatalf("AddSession(%d) failed: %v", id, err)
		}
		// The client has sent its open request (the state after a real
		// Write); allow the abort close request to be emitted on Close.
		session.openSessionRequestSent.Store(true)
	}

	loopDone := make(chan error, 1)
	go func() { loopDone <- underlay.RunEventLoop(context.Background()) }()
	select {
	case <-gated.futureDeadline:
	case <-time.After(5 * time.Second):
		t.Fatal("the packet reader never armed its read deadline")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- underlay.Close() }()
	select {
	case <-gated.pastDeadline:
	case <-time.After(5 * time.Second):
		t.Fatal("PacketUnderlay.Close never set the wake-up read deadline")
	}
	// Before the fix the event loop's deferred conn.Close runs right here,
	// while Close is still paused before baseUnderlay.Close. With the fix the
	// transport close must wait for PacketUnderlay.Close to finish writing the
	// abort frames first, so no close is expected during this short window.
	select {
	case <-gated.closed:
	case <-time.After(100 * time.Millisecond):
	}
	gated.release()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("PacketUnderlay.Close() failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PacketUnderlay.Close did not return after the reader released")
	}
	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("PacketUnderlay.RunEventLoop did not return")
	}

	seen := make(map[uint32]bool, len(sessionIDs))
	if err := rawPeer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	for len(seen) < len(sessionIDs) {
		n, _, err := rawPeer.ReadFrom(buf)
		if err != nil {
			break
		}
		wire := append([]byte(nil), buf[:n]...)
		meta := decodePacketMetadataForTest(t, block, wire)
		ss, ok := meta.(*sessionStruct)
		if !ok || ss.Protocol() != closeSessionRequest {
			continue
		}
		seen[ss.sessionID] = true
	}
	for _, id := range sessionIDs {
		if !seen[id] {
			t.Fatalf("the peer received no closeSessionRequest for session %d; PacketUnderlay.Close closed the socket before writing its abort frames (seen=%v)", id, seen)
		}
	}
}

type m04FailWritePacketConn struct {
	net.PacketConn
	fail       atomic.Bool
	failed     chan struct{}
	failedOnce sync.Once
}

func (c *m04FailWritePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.fail.Load() {
		c.failedOnce.Do(func() { close(c.failed) })
		return 0, errors.New("m04 simulated transient UDP write failure")
	}
	return c.PacketConn.WriteTo(p, addr)
}

// A datagram for a session that is no longer registered asks the packet
// underlay to send one best-effort closeSessionRequest. A single write error
// on that unrelated reply must not end RunEventLoop and tear down the socket
// used by a healthy sibling session.
func TestM04PacketUnderlayUnknownSessionReplyFailureKeepsSiblingAlive(t *testing.T) {
	block, err := cipher.BlockCipherFromPassword([]byte(t.Name()), true)
	if err != nil {
		t.Fatal(err)
	}
	rawRecv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rawPeer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = rawRecv.Close()
		t.Fatal(err)
	}
	defer rawPeer.Close()
	conn := &m04FailWritePacketConn{PacketConn: rawRecv, failed: make(chan struct{})}
	underlay := &PacketUnderlay{
		baseUnderlay:       *newBaseUnderlay(true, 1400, nil),
		conn:               conn,
		serverAddr:         rawPeer.LocalAddr(),
		block:              block.Clone(),
		sessionCleanTicker: time.NewTicker(time.Hour),
	}
	defer underlay.Close()

	sibling := NewSession(22, true, 1400, nil, nil)
	if err := underlay.AddSession(sibling, rawPeer.LocalAddr()); err != nil {
		t.Fatalf("AddSession() failed: %v", err)
	}
	peer := &PacketUnderlay{
		baseUnderlay: *newBaseUnderlay(false, 1400, nil),
		conn:         rawPeer,
	}
	send := func(seg *segment) {
		t.Helper()
		seg.block = block.Clone()
		if err := peer.writeOneSegment(seg, rawRecv.LocalAddr()); err != nil {
			t.Fatalf("peer.writeOneSegment() failed: %v", err)
		}
	}

	loopDone := make(chan error, 1)
	go func() { loopDone <- underlay.RunEventLoop(context.Background()) }()

	conn.fail.Store(true)
	late := testDataSegment(1, 0, []byte("late-from-removed-session"), common.PacketTransport)
	late.metadata.(*dataAckStruct).protocol = uint8(dataServerToClient)
	send(late)
	select {
	case <-conn.failed:
	case <-time.After(5 * time.Second):
		t.Fatal("the underlay never attempted the unknown-session close reply")
	}
	select {
	case err := <-loopDone:
		t.Fatalf("one failed reply for an unknown session ended the shared packet underlay: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	conn.fail.Store(false)
	payload := []byte("healthy-sibling-still-works")
	healthy := testDataSegment(22, 0, payload, common.PacketTransport)
	healthy.metadata.(*dataAckStruct).protocol = uint8(dataServerToClient)
	send(healthy)
	if err := sibling.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(sibling, got); err != nil {
		t.Fatalf("the healthy sibling could not read after the late reply write failure: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("healthy sibling payload = %q, want %q", got, payload)
	}
	if err := underlay.Close(); err != nil {
		t.Fatalf("PacketUnderlay.Close() failed: %v", err)
	}
	select {
	case err := <-loopDone:
		if err != nil {
			t.Fatalf("PacketUnderlay.RunEventLoop() failed after Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PacketUnderlay.RunEventLoop did not return after Close")
	}
}
