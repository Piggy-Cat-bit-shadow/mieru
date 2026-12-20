package protocol

import (
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/common"
)

// TestAuditR26PacketRetransmissionBackoffFollowsHelper pins the packet ARQ
// retransmission schedule to packetTxTimeout: transmission 1 waits 1 RTO and
// transmission n waits RTO * 1.5^(n-1), with the fractional multiplier applied
// before converting to a Duration.
func TestAuditR26PacketRetransmissionBackoffFollowsHelper(t *testing.T) {
	s, receiverConn, _ := newTestPacketSession(t)
	s.clock.SetTime(time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC))
	s.lastTXTime.Store(s.clock.Now().UnixMicro())
	s.heartbeatJitter = 0

	seg := testDataSegment(1, 0, []byte("backoff"), common.PacketTransport)
	if !s.sendQueue.Insert(seg) {
		t.Fatal("failed to queue segment")
	}
	s.runOutputOncePacket()
	readPacketForTest(t, receiverConn)
	rto := s.rttStat.RTO()
	if got, want := seg.txTimeout, packetTxTimeout(rto, 1); got != want {
		t.Fatalf("first transmission timeout = %v, want %v", got, want)
	}

	// First retransmission (txCount 2) must wait 1.5 * RTO, not 2 * RTO.
	s.clock.Advance(seg.txTimeout)
	s.runOutputOncePacket()
	readPacketForTest(t, receiverConn)
	if seg.txCount != 2 {
		t.Fatalf("txCount after first timeout = %d, want 2", seg.txCount)
	}
	if got, want := seg.txTimeout, packetTxTimeout(rto, 2); got != want {
		t.Fatalf("first retransmission timeout = %v, want %v (2 * RTO would mean a truncated/off-by-one backoff)", got, want)
	}
	if got, want := seg.txTimeout, 3*time.Second; got != want {
		t.Fatalf("first retransmission timeout = %v, want %v", got, want)
	}

	// Second retransmission (txCount 3) must wait 2.25 * RTO.
	s.clock.Advance(seg.txTimeout)
	s.runOutputOncePacket()
	readPacketForTest(t, receiverConn)
	if seg.txCount != 3 {
		t.Fatalf("txCount after second timeout = %d, want 3", seg.txCount)
	}
	if got, want := seg.txTimeout, packetTxTimeout(rto, 3); got != want {
		t.Fatalf("second retransmission timeout = %v, want %v", got, want)
	}
	if got, want := seg.txTimeout, 4500*time.Millisecond; got != want {
		t.Fatalf("second retransmission timeout = %v, want %v", got, want)
	}
}

// TestAuditR26RTTIgnoresRetransmittedSamples checks Karn's rule: an ACK for a
// segment that was retransmitted is ambiguous, so it must not be used as an
// RTT sample. Without this, the sample from the retransmission's txTime can
// shrink the RTO by orders of magnitude.
func TestAuditR26RTTIgnoresRetransmittedSamples(t *testing.T) {
	s, receiverConn, _ := newTestPacketSession(t)
	s.clock.SetTime(time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC))
	s.lastTXTime.Store(s.clock.Now().UnixMicro())
	s.heartbeatJitter = 0

	seg := testDataSegment(1, 0, []byte("ambiguous"), common.PacketTransport)
	if !s.sendQueue.Insert(seg) {
		t.Fatal("failed to queue segment")
	}
	s.runOutputOncePacket()
	readPacketForTest(t, receiverConn)

	s.clock.Advance(seg.txTimeout)
	s.runOutputOncePacket()
	readPacketForTest(t, receiverConn)
	if seg.txCount != 2 {
		t.Fatalf("txCount = %d, want 2", seg.txCount)
	}

	// This ACK could belong to the original transmission (RTT ~ 2s) or the
	// retransmission (RTT ~ 0s). The one sample would claim a smoothed RTT of
	// 5ms, collapsing the RTO for every later segment.
	s.clock.Advance(5 * time.Millisecond)
	if err := s.input(wrapTestAck(1)); err != nil {
		t.Fatalf("input(ACK) failed: %v", err)
	}
	if s.sendBuf.Len() != 0 {
		t.Fatalf("sendBuf length after ACK = %d, want 0", s.sendBuf.Len())
	}
	if got := s.rttStat.SmoothedRTT(); got != 0 {
		t.Fatalf("RTT sample from a retransmitted segment changed SmoothedRTT to %v, want no measurement", got)
	}
}

// TestAuditR26ReceiveWindowWrapExactBoundaries checks that the receive window
// is the half-open serial range [nextRecv, nextRecv+4096), including at the
// uint32 wrap point. The lower bound is inclusive and the upper bound is
// exclusive.
func TestAuditR26ReceiveWindowWrapExactBoundaries(t *testing.T) {
	nextValues := []uint32{0, 1, 0xfff, 0xfffff000, 0xfffffffe, 0xffffffff}
	for _, next := range nextValues {
		next := next
		for _, delta := range []uint32{0, 1, 4095, 4096, 4097, 0x7fffffff} {
			seq := next + delta
			t.Run("", func(t *testing.T) {
				s, _, _ := newWrapPacketSession(t)
				s.nextRecv.Store(next)
				if err := s.input(testServerDataSegment(seq, []byte("x"))); err != nil {
					t.Fatalf("input(next=%d seq=%d) failed: %v", next, seq, err)
				}
				wantAccepted := delta < segmentTreeCapacity
				gotAccepted := s.recvBuf.Len()+s.recvQueue.Len() > 0
				if gotAccepted != wantAccepted {
					t.Fatalf("nextRecv=%d seq=next+%d accepted=%v, want %v", next, delta, gotAccepted, wantAccepted)
				}
				if unread := s.UnreadPayloadBytes(); (unread > 0) != wantAccepted {
					t.Fatalf("nextRecv=%d seq=next+%d unread=%d, accepted=%v", next, delta, unread, wantAccepted)
				}
			})
		}
	}
}
