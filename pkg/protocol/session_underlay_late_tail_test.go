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

package protocol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
)

// realUnderlayPair drives one session through a real UDP PacketUnderlay.
//
// The session's underlay owns recvConn and runs PacketUnderlay.RunEventLoop, so
// every segment the session sees was read from a socket by readOneSegment,
// decoded with the underlay block cipher and handed over by
// deliverSegmentToSession. The peer side is a second PacketUnderlay that never
// runs an event loop: it exists only to encode segments with the production
// writeOneSegment, so the test puts exactly the bytes a real mieru server would
// send on the wire instead of calling s.input().
type realUnderlayPair struct {
	underlay *PacketUnderlay // receives and dispatches; the session's conn
	peer     *PacketUnderlay // encoder only

	recvConn net.PacketConn
	peerConn net.PacketConn
	block    cipher.BlockCipher

	ctx      context.Context
	cancel   context.CancelFunc
	loopDone chan struct{}
}

func newRealUnderlayPair(t *testing.T) *realUnderlayPair {
	t.Helper()
	block, err := cipher.BlockCipherFromPassword([]byte(t.Name()), true)
	if err != nil {
		t.Fatalf("BlockCipherFromPassword() failed: %v", err)
	}
	recvConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket() receiver failed: %v", err)
	}
	peerConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		recvConn.Close()
		t.Fatalf("net.ListenPacket() peer failed: %v", err)
	}
	receiver := &PacketUnderlay{
		baseUnderlay:       *newBaseUnderlay(true, 1400, nil),
		conn:               recvConn,
		serverAddr:         peerConn.LocalAddr(),
		block:              block.Clone(),
		sessionCleanTicker: time.NewTicker(time.Hour),
	}
	peer := &PacketUnderlay{
		// Server role: writeOneSegment takes the cipher from the segment, which
		// is what a server underlay does for an established session.
		baseUnderlay: *newBaseUnderlay(false, 1400, nil),
		conn:         peerConn,
	}
	p := &realUnderlayPair{
		underlay: receiver,
		peer:     peer,
		recvConn: recvConn,
		peerConn: peerConn,
		block:    block,
		loopDone: make(chan struct{}),
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	go func() {
		defer close(p.loopDone)
		// An error here is reported by the assertions: without a working read
		// loop the session never sees the segments and the test fails on Read.
		_ = receiver.RunEventLoop(p.ctx)
	}()
	t.Cleanup(func() { p.close(t) })
	return p
}

func (p *realUnderlayPair) close(t *testing.T) {
	t.Helper()
	p.cancel()
	if err := p.underlay.Close(); err != nil {
		t.Errorf("PacketUnderlay.Close() failed: %v", err)
	}
	select {
	case <-p.loopDone:
	case <-time.After(5 * time.Second):
		t.Error("PacketUnderlay.RunEventLoop() did not exit")
	}
	_ = p.recvConn.Close()
	_ = p.peerConn.Close()
}

// attachSession creates a client packet session and attaches it the way the mux
// does: AddSession installs the underlay, sets the transport, moves the session
// to the attached state and starts its input and output loops.
func (p *realUnderlayPair) attachSession(t *testing.T, id uint32) *Session {
	t.Helper()
	s := NewSession(id, true, p.underlay.MTU(), nil, nil)
	if err := p.underlay.AddSession(s, p.peerConn.LocalAddr()); err != nil {
		t.Fatalf("AddSession() failed: %v", err)
	}
	if got := s.transportProtocol; got != common.PacketTransport {
		t.Fatalf("session transport protocol = %v, want %v", got, common.PacketTransport)
	}
	if !s.isState(sessionAttached) {
		t.Fatalf("session state = %v, want %v", sessionState(s.state.Load()), sessionAttached)
	}
	if s.conn != Underlay(p.underlay) {
		t.Fatalf("session conn = %v, want the test PacketUnderlay", s.conn)
	}
	return s
}

// send encodes seg with the production writer and puts it on the wire to the
// session's underlay socket.
func (p *realUnderlayPair) send(t *testing.T, seg *segment) {
	t.Helper()
	// A server-role underlay encodes with the cipher carried by the segment.
	seg.block = p.block.Clone()
	if err := p.peer.writeOneSegment(seg, p.recvConn.LocalAddr()); err != nil {
		t.Fatalf("writeOneSegment(%v) failed: %v", seg, err)
	}
}

// waitForSessionSegment reads from the peer socket until a segment with the
// wanted protocol arrives. It proves the session's answer travelled back
// through the underlay instead of being produced by a direct call.
func (p *realUnderlayPair) waitForSessionSegment(t *testing.T, want protocolType) {
	t.Helper()
	buf := make([]byte, 1500)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := p.peerConn.SetReadDeadline(deadline); err != nil {
			t.Fatalf("SetReadDeadline() failed: %v", err)
		}
		n, _, err := p.peerConn.ReadFrom(buf)
		if err != nil {
			t.Fatalf("waiting for %v from the session failed: %v", want, err)
		}
		meta := decodePacketMetadataForTest(t, p.block, append([]byte(nil), buf[:n]...))
		if meta.Protocol() == want {
			return
		}
	}
}

// waitForSessionCondition polls until cond is true or the test fails.
func waitForSessionCondition(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// readSessionUntilEOF reads the session to EOF in its own goroutine, so a lost
// tail or a missing close cannot hang the test process.
func readSessionUntilEOF(t *testing.T, s *Session, timeout time.Duration) ([]byte, error) {
	t.Helper()
	type readResult struct {
		data []byte
		err  error
	}
	resultCh := make(chan readResult, 1)
	go func() {
		var out bytes.Buffer
		buf := make([]byte, 64)
		for {
			n, err := s.Read(buf)
			out.Write(buf[:n])
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				resultCh <- readResult{data: out.Bytes(), err: err}
				return
			}
		}
	}()
	select {
	case res := <-resultCh:
		return res.data, res.err
	case <-time.After(timeout):
		return nil, fmt.Errorf("timed out reading the session")
	}
}

// TestPacketSessionDeliversLateTailThroughRealUnderlay closes the gap the
// existing close-drain fixtures leave open: TestSessionReadDrainsQueuedDataOnConcurrentClose
// and TestPacketReceiverSequenceAwareClose call s.input() directly, so the
// underlay receive path - the socket read, the segment decode and the delivery
// into the session's receive channel - was never part of the close acceptance.
//
// Here a real PacketUnderlay reads a data segment and a closeSessionRequest from
// a real loopback UDP socket. Reading the session must return the whole tail
// payload and then EOF, every receive accounting counter must be back to zero,
// and the session's closeSessionResponse must be observed on the peer socket as
// proof that the close request was accepted by the underlay rather than by a
// direct call.
func TestPacketSessionDeliversLateTailThroughRealUnderlay(t *testing.T) {
	const sessionID = 1
	payload := []byte("tail-underlay")

	tests := []struct {
		name string
		// closeFirst makes the underlay read the closeSessionRequest before the
		// tail, so the tail genuinely arrives after the session saw the close
		// and the remote close negotiation has to keep the receive path open
		// for it.
		closeFirst bool
	}{
		{name: "tail before close"},
		{name: "late tail after close", closeFirst: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p := newRealUnderlayPair(t)
			s := p.attachSession(t, sessionID)

			tail := testServerDataSegment(0, payload)
			closeReq := testSessionSegment(closeSessionRequest, sessionID, common.PacketTransport)
			// The close carries the sequence after the tail, so from the
			// session's point of view the tail is the only segment still owed.
			closeReq.metadata.(*sessionStruct).seq = 1

			if test.closeFirst {
				p.send(t, closeReq)
				// Wait until the session has accepted the close request and
				// started its grace period. nextRecv is still 0, so the tail
				// has provably not been received yet when it is sent.
				waitForSessionCondition(t, func() bool { return s.remoteCloseRequested.Load() }, "the session to accept closeSessionRequest")
				if got := s.nextRecv.Load(); got != 0 {
					t.Fatalf("nextRecv = %d before the tail was sent, want 0", got)
				}
				if s.remoteCloseDone.Load() {
					t.Fatal("the session finished the remote close before the tail arrived")
				}
				// The tail is sent inside the remote close grace period, so a
				// truncated read below is a real drop of the late segment and
				// not a slow test.
				t.Logf("sending the late tail %v before the remote close grace deadline",
					time.Duration(s.remoteCloseDeadline.Load()-s.clock.Now().UnixMicro())*time.Microsecond)
				p.send(t, tail)
			} else {
				p.send(t, tail)
				p.send(t, closeReq)
			}

			got, err := readSessionUntilEOF(t, s, 10*time.Second)
			if err != nil {
				t.Fatalf("Read() through the real underlay failed: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("read payload = %q, want %q", got, payload)
			}

			// The data really went through the socket: the underlay counts the
			// datagrams only after readOneSegment accepted them.
			if inBytes := p.underlay.InBytes(); inBytes < int64(2*packetNonHeaderPosition) {
				t.Fatalf("underlay read %d bytes from the socket, want at least two segments", inBytes)
			}
			// The close request really was accepted by the underlay: the
			// session answered it over the same socket.
			p.waitForSessionSegment(t, closeSessionResponse)

			waitForSessionCondition(t, func() bool {
				select {
				case <-s.closedChan:
					return true
				default:
					return false
				}
			}, "the session to reach the closed state")

			// Accounting is back to zero: the tail was published and read, and
			// no receive container keeps payload or accounting after the close.
			if got := s.UnreadPayloadBytes(); got != 0 {
				t.Fatalf("UnreadPayloadBytes() = %d, want 0 after the tail was read", got)
			}
			if got := len(s.recvChan); got != 0 {
				t.Fatalf("recvChan length = %d, want 0", got)
			}
			if got := s.recvBuf.Len(); got != 0 {
				t.Fatalf("recvBuf length = %d, want 0", got)
			}
			if got := s.recvQueue.Len(); got != 0 {
				t.Fatalf("recvQueue length = %d, want 0", got)
			}
			if got := len(s.unreadBuf); got != 0 {
				t.Fatalf("unreadBuf length = %d, want 0", got)
			}
			t.Logf("tail %q delivered and drained: InBytes=%d nextRecv=%d UnreadPayloadBytes=%d",
				got, p.underlay.InBytes(), s.nextRecv.Load(), s.UnreadPayloadBytes())
		})
	}
}
