package protocol

import (
	"bytes"
	"errors"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
)

func newWrapPacketSession(t *testing.T) (*Session, net.PacketConn, cipher.BlockCipher) {
	t.Helper()
	s, receiverConn, block := newTestPacketSession(t)
	s.clock.SetTime(time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC))
	s.lastTXTime.Store(s.clock.Now().UnixMicro())
	s.heartbeatJitter = 0
	s.openSessionRequestSent.Store(true)
	close(s.ready)
	return s, receiverConn, block
}

func wrapTestAck(unAckSeq uint32) *segment {
	ack := testServerDataSegment(0, nil)
	ack.metadata.(*dataAckStruct).protocol = uint8(ackServerToClient)
	ack.metadata.(*dataAckStruct).unAckSeq = unAckSeq
	ack.metadata.(*dataAckStruct).windowSize = uint16(segmentTreeCapacity)
	return ack
}

func writeWrapTestFragments(t *testing.T, s *Session) ([]byte, []uint32) {
	t.Helper()
	fragmentSize, err := maxFragmentSize(1400, common.PacketTransport, appctlpb.LowEntropyMode_LOW_ENTROPY_MODE_OFF)
	if err != nil {
		t.Fatalf("maxFragmentSize() failed: %v", err)
	}
	payload := bytes.Repeat([]byte{0x5a}, 3*fragmentSize)
	s.nextSend.Store(math.MaxUint32)
	if err := s.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline() failed: %v", err)
	}
	n, err := s.Write(payload)
	_ = s.SetWriteDeadline(time.Time{})
	if err != nil || n != len(payload) {
		t.Fatalf("Write() across wrap = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	return payload, []uint32{math.MaxUint32, 0, 1}
}

func readWrapTestDataSeqs(t *testing.T, conn net.PacketConn, block cipher.BlockCipher, want []uint32) []*dataAckStruct {
	t.Helper()
	got := make([]*dataAckStruct, 0, len(want))
	for i, wantSeq := range want {
		meta := decodePacketMetadataForTest(t, block, readPacketForTest(t, conn))
		das, ok := meta.(*dataAckStruct)
		if !ok || das.Protocol() != dataClientToServer {
			t.Fatalf("packet %d metadata = %v, want dataClientToServer", i, meta)
		}
		if das.seq != wantSeq {
			t.Fatalf("packet %d seq = %d, want %d", i, das.seq, wantSeq)
		}
		got = append(got, das)
	}
	return got
}

// Session.Read clears its read deadline when a Read call returns. Give every
// call a fresh deadline so an incomplete delivery fails promptly instead of
// waiting forever in a later Read.
func readWrapExact(t *testing.T, s *Session, size int) ([]byte, error) {
	t.Helper()
	got := make([]byte, 0, size)
	buffer := make([]byte, size)
	for len(got) < size {
		_ = s.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, err := s.Read(buffer[:size-len(got)])
		if n > 0 {
			got = append(got, buffer[:n]...)
		}
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// The ARQ's ordered sets must put 0xfffffffe, 0xffffffff, 0, 1 in serial
// order. The old raw-uint32 B-tree put 0 and 1 first.
func TestSegmentTreeOrdersAcrossSequenceWrap(t *testing.T) {
	tree := newSegmentTree(16)
	inserted := []uint32{1, 0, math.MaxUint32, math.MaxUint32 - 1}
	for _, seq := range inserted {
		if !tree.Insert(testDataSegment(1, seq, nil, common.PacketTransport)) {
			t.Fatalf("Insert(seq=%d) failed", seq)
		}
	}
	gotMin, err := tree.MinSeq()
	if err != nil || gotMin != math.MaxUint32-1 {
		t.Fatalf("MinSeq() = (%d, %v), want %d", gotMin, err, uint32(math.MaxUint32-1))
	}
	gotMax, err := tree.MaxSeq()
	if err != nil || gotMax != 1 {
		t.Fatalf("MaxSeq() = (%d, %v), want 1", gotMax, err)
	}
	wantOrder := []uint32{math.MaxUint32 - 1, math.MaxUint32, 0, 1}
	for i, want := range wantOrder {
		seg, ok := tree.DeleteMin()
		if !ok {
			t.Fatalf("DeleteMin %d failed", i)
		}
		seq, _ := seg.Seq()
		if seq != want {
			t.Fatalf("DeleteMin %d seq = %d, want %d", i, seq, want)
		}
	}
}

// Reordered data around 0xffffffff→0 must be delivered in sequence order, and
// duplicate/old segments must not be delivered or accounted again.
func TestPacketReceiverOrdersDuplicateAndStaleAcrossSequenceWrap(t *testing.T) {
	s, _, _ := newWrapPacketSession(t)
	s.nextRecv.Store(math.MaxUint32)

	// seq 0 is ahead of the expected 0xffffffff and must be buffered, not
	// mistaken for a duplicate because raw 0 <= 0xffffffff.
	if err := s.input(testServerDataSegment(0, []byte("zero"))); err != nil {
		t.Fatalf("input(seq 0) failed: %v", err)
	}
	if s.nextRecv.Load() != math.MaxUint32 {
		t.Fatalf("nextRecv after out-of-order seq 0 = %d, want %d", s.nextRecv.Load(), uint32(math.MaxUint32))
	}
	if err := s.input(testServerDataSegment(math.MaxUint32, []byte("max"))); err != nil {
		t.Fatalf("input(seq max) failed: %v", err)
	}
	if err := s.input(testServerDataSegment(1, []byte("one"))); err != nil {
		t.Fatalf("input(seq 1) failed: %v", err)
	}

	want := []byte("maxzeroone")
	got, err := readWrapExact(t, s, len(want))
	if err != nil {
		t.Fatalf("read across wrap failed: %v (got %q)", err, got)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadFull() = %q, want %q", got, want)
	}

	// Duplicate of already delivered seq 1 and a stale pre-wrap seq
	// 0xfffffffe must both be discarded without adding payload/quota.
	if err := s.input(testServerDataSegment(1, []byte("duplicate"))); err != nil {
		t.Fatalf("input(duplicate seq 1) failed: %v", err)
	}
	if err := s.input(testServerDataSegment(math.MaxUint32-1, []byte("stale"))); err != nil {
		t.Fatalf("input(stale seq max-1) failed: %v", err)
	}
	if s.recvQueue.Len() != 0 || s.recvBuf.Len() != 0 {
		t.Fatalf("duplicate/stale segments remained queued: recvQueue=%d recvBuf=%d", s.recvQueue.Len(), s.recvBuf.Len())
	}
	if unread := s.UnreadPayloadBytes(); unread != 0 {
		t.Fatalf("unread payload after duplicate/stale = %d, want 0", unread)
	}
}

// The wrap-aware comparator is only a total order inside the bounded receive
// window. A far-future or genuinely old packet must be rejected before it can
// enter the B-tree at all.
func TestPacketRejectsSequencesOutsideWrappedReceiveWindow(t *testing.T) {
	s, _, _ := newWrapPacketSession(t)
	s.nextRecv.Store(math.MaxUint32)
	for _, seq := range []uint32{math.MaxUint32 - 1, 0x7ffffffe} {
		if err := s.input(testServerDataSegment(seq, []byte("outside"))); err != nil {
			t.Fatalf("input(outside seq %d) failed: %v", seq, err)
		}
		if s.recvBuf.Len() != 0 || s.recvQueue.Len() != 0 {
			t.Fatalf("outside-window seq %d entered receive state: recvBuf=%d recvQueue=%d", seq, s.recvBuf.Len(), s.recvQueue.Len())
		}
		if unread := s.UnreadPayloadBytes(); unread != 0 {
			t.Fatalf("outside-window seq %d left unread payload %d", seq, unread)
		}
		if s.nextRecv.Load() != math.MaxUint32 {
			t.Fatalf("outside-window seq %d advanced nextRecv to %d", seq, s.nextRecv.Load())
		}
	}
}

func TestPacketSenderSendsAndRetransmitsAcrossSequenceWrap(t *testing.T) {
	s, receiverConn, block := newWrapPacketSession(t)
	_, wantSeqs := writeWrapTestFragments(t, s)
	s.runOutputOncePacket()
	readWrapTestDataSeqs(t, receiverConn, block, wantSeqs)
	expectNoPacketForTest(t, receiverConn)

	s.clock.Advance(4 * time.Second)
	s.runOutputOncePacket()
	readWrapTestDataSeqs(t, receiverConn, block, wantSeqs)
	expectNoPacketForTest(t, receiverConn)
}

func TestPacketACKDeletesAndRetransmitsAcrossSequenceWrap(t *testing.T) {
	s, receiverConn, block := newWrapPacketSession(t)
	_, wantSeqs := writeWrapTestFragments(t, s)
	s.runOutputOncePacket()
	readWrapTestDataSeqs(t, receiverConn, block, wantSeqs)

	// ACK up to (not including) seq 1 acknowledges 0xffffffff and 0.
	if err := s.input(wrapTestAck(1)); err != nil {
		t.Fatalf("input(ack unAckSeq=1) failed: %v", err)
	}
	if s.sendBuf.Len() != 1 {
		t.Fatalf("sendBuf length after wrap ACK = %d, want 1", s.sendBuf.Len())
	}
	if seq, err := s.sendBuf.MinSeq(); err != nil || seq != 1 {
		t.Fatalf("sendBuf MinSeq after wrap ACK = (%d, %v), want 1", seq, err)
	}

	// Only unacknowledged seq 1 may retransmit.
	s.clock.Advance(4 * time.Second)
	s.runOutputOncePacket()
	readWrapTestDataSeqs(t, receiverConn, block, []uint32{1})
	expectNoPacketForTest(t, receiverConn)

	if err := s.input(wrapTestAck(2)); err != nil {
		t.Fatalf("input(ack unAckSeq=2) failed: %v", err)
	}
	if s.sendBuf.Len() != 0 {
		t.Fatalf("sendBuf length after final wrap ACK = %d, want 0", s.sendBuf.Len())
	}
}

func TestPacketStaleACKDoesNotAcknowledgeWrappedData(t *testing.T) {
	s, receiverConn, block := newWrapPacketSession(t)
	_, wantSeqs := writeWrapTestFragments(t, s)
	s.runOutputOncePacket()
	readWrapTestDataSeqs(t, receiverConn, block, wantSeqs)

	// An old ACK from before the wrap (unAckSeq=0xfffffffe) acknowledges none
	// of 0xffffffff, 0, 1. Raw comparison previously deleted 0 and 1.
	if err := s.input(wrapTestAck(math.MaxUint32 - 1)); err != nil {
		t.Fatalf("input(stale ack) failed: %v", err)
	}
	if s.sendBuf.Len() != len(wantSeqs) {
		t.Fatalf("sendBuf length after stale ACK = %d, want %d", s.sendBuf.Len(), len(wantSeqs))
	}
	if seq, err := s.sendBuf.MinSeq(); err != nil || seq != math.MaxUint32 {
		t.Fatalf("sendBuf MinSeq after stale ACK = (%d, %v), want %d", seq, err, uint32(math.MaxUint32))
	}
}

func TestPacketRemoteCloseWaitsAcrossSequenceWrap(t *testing.T) {
	t.Run("delivers missing wrapped tail and returns EOF", func(t *testing.T) {
		s, _, _ := newWrapPacketSession(t)
		s.nextRecv.Store(math.MaxUint32)

		closeReq := testSessionSegment(closeSessionRequest, 1, common.PacketTransport)
		closeReq.metadata.(*sessionStruct).seq = 1 // after data seq 0xffffffff and 0
		if err := s.input(closeReq); err != nil {
			t.Fatalf("input(closeSessionRequest seq 1) failed: %v", err)
		}
		select {
		case <-s.closedChan:
			t.Fatal("session closed at 0xffffffff while seq 0xffffffff/0 were still missing")
		default:
		}
		if err := s.input(testServerDataSegment(0, []byte("zero"))); err != nil {
			t.Fatalf("input(seq 0) failed: %v", err)
		}
		if err := s.input(testServerDataSegment(math.MaxUint32, []byte("max"))); err != nil {
			t.Fatalf("input(seq max) failed: %v", err)
		}
		_ = s.SetReadDeadline(time.Now().Add(time.Second))
		got, err := io.ReadAll(s)
		if err != nil {
			t.Fatalf("ReadAll() across wrapped close failed: %v (got %q)", err, got)
		}
		if string(got) != "maxzero" {
			t.Fatalf("ReadAll() = %q, want maxzero", got)
		}
	})

	t.Run("grace period still reports truncation across wrap", func(t *testing.T) {
		s, _, _ := newWrapPacketSession(t)
		s.nextRecv.Store(math.MaxUint32 - 1)
		if err := s.input(testServerDataSegment(math.MaxUint32-1, []byte("x"))); err != nil {
			t.Fatalf("input(seq max-1) failed: %v", err)
		}
		if s.nextRecv.Load() != math.MaxUint32 {
			t.Fatalf("nextRecv = %d, want %d", s.nextRecv.Load(), uint32(math.MaxUint32))
		}
		closeReq := testSessionSegment(closeSessionRequest, 1, common.PacketTransport)
		closeReq.metadata.(*sessionStruct).seq = 1 // missing 0xffffffff and 0
		if err := s.input(closeReq); err != nil {
			t.Fatalf("input(closeSessionRequest seq 1) failed: %v", err)
		}
		s.clock.Advance(s.remoteCloseGracePeriod())
		s.runOutputOncePacket()

		_ = s.SetReadDeadline(time.Now().Add(time.Second))
		got, err := io.ReadAll(s)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ReadAll() error = %v, want io.ErrUnexpectedEOF (got %q)", err, got)
		}
		if string(got) != "x" {
			t.Fatalf("ReadAll() = %q, want x", got)
		}
	})
}
