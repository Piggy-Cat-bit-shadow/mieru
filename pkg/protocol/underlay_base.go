// Copyright (C) 2023  mieru authors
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
// along with this program.  If not, see <https://www.gnu.org/licenses/>

package protocol

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/metrics"
	"github.com/enfein/mieru/v3/pkg/rng"
	"github.com/enfein/mieru/v3/pkg/stderror"
)

const (
	// Number of ready sessions before they are consumed by Accept().
	sessionChanCapacity = 64

	sessionCleanInterval = 5 * time.Second
)

var (
	readOneSegmentTimeout = time.Duration(60+rng.FixedIntVH(61)) * time.Second
)

// baseUnderlay contains a partial implementation of underlay.
type baseUnderlay struct {
	isClient bool
	mtu      int
	done     chan struct{} // if the underlay is closed

	// exclusive is true when the underlay is known to carry at most one
	// session. Only such an underlay may pause its reader for a session's
	// receive byte quota: on a shared underlay the same pause would stall the
	// control and data frames of every other session.
	exclusive bool
	// recvQuota is the per-session payload byte receive quota copied to
	// sessions attached to this underlay. 0 disables the quota.
	recvQuota atomic.Int64

	sessionMap     sync.Map      // Map<sessionID, *Session>
	readySessions  chan *Session // sessions that completed handshake and ready for consume
	trafficPattern *appctlpb.TrafficPattern
	// allowLegacyPacketNonce permits the shared metadata/payload AEAD nonce
	// for packet sessions that did not negotiate the separate-nonce
	// capability. Mux sets this to false by default; standalone test
	// underlays retain the legacy-compatible default.
	allowLegacyPacketNonce bool

	sendMutex  sync.Mutex // protect writing data to the connection
	closeMutex sync.Mutex // protect closing the connection

	inBytes  atomic.Int64
	outBytes atomic.Int64

	// ---- client fields ----
	scheduler *ScheduleController
}

var (
	_ Underlay = &baseUnderlay{}
)

// receiveQuotaSetter is implemented by underlays whose live sessions accept a
// runtime receive byte quota update.
type receiveQuotaSetter interface {
	setReceiveByteQuota(int64)
}

func newBaseUnderlay(isClient bool, mtu int, trafficPattern *appctlpb.TrafficPattern) *baseUnderlay {
	return &baseUnderlay{
		isClient:               isClient,
		mtu:                    mtu,
		done:                   make(chan struct{}),
		readySessions:          make(chan *Session, sessionChanCapacity),
		trafficPattern:         trafficPattern,
		allowLegacyPacketNonce: true,
		scheduler:              &ScheduleController{},
	}
}

// Accept implements net.Listener interface.
func (b *baseUnderlay) Accept() (net.Conn, error) {
	select {
	case session := <-b.readySessions:
		return session, nil
	case <-b.done:
		return nil, io.ErrClosedPipe
	}
}

// Close implements net.Listener interface. The caller must hold closeMutex lock.
func (b *baseUnderlay) Close() error {
	select {
	case <-b.done:
		return nil
	default:
	}

	b.sessionMap.Range(func(k, v any) bool {
		s := v.(*Session)
		s.closeWithError(io.ErrClosedPipe)
		s.wg.Wait()
		return true
	})
	close(b.done)
	UnderlayCurrEstablished.Add(-1)
	return nil
}

// Addr implements net.Listener interface.
func (b *baseUnderlay) Addr() net.Addr {
	return common.NilNetAddr()
}

func (b *baseUnderlay) MTU() int {
	return b.mtu
}

func (b *baseUnderlay) TransportProtocol() common.TransportProtocol {
	return common.UnknownTransport
}

func (b *baseUnderlay) LocalAddr() net.Addr {
	return common.NilNetAddr()
}

func (b *baseUnderlay) RemoteAddr() net.Addr {
	return common.NilNetAddr()
}

func (b *baseUnderlay) AddSession(s *Session, remoteAddr net.Addr) error {
	b.closeMutex.Lock()
	defer b.closeMutex.Unlock()
	return b.addSessionLocked(s, remoteAddr)
}

// addSessionLocked attaches a session while the caller holds closeMutex.
//
// The lock is what makes the closed check and the attachment one decision. A teardown can run
// between Mux.DialContext picking an existing underlay and this attach - the pick returns a
// reference, and Close does not revoke it - so without the lock a new session lands on an object
// whose transport is already closed and the flow fails later, typically as a SOCKS EOF, instead of
// being refused at the hand-out. The wrapper underlays hold the same mutex across their own
// post-attach setup, which is the other half: a session whose attach won the race must be fully
// started before Close can observe it in the map and wait for it.
func (b *baseUnderlay) addSessionLocked(s *Session, remoteAddr net.Addr) error {
	if s == nil {
		return stderror.ErrNullPointer
	}
	if s.id == 0 {
		return fmt.Errorf("session ID can't be 0")
	}
	if s.isStateAfter(sessionAttached, true) {
		return fmt.Errorf("session %d is already attached to a underlay", s.id)
	}
	if b.isClient && !s.isClient {
		return fmt.Errorf("can't add a server session to a client underlay")
	}
	if !b.isClient && s.isClient {
		return fmt.Errorf("can't add a client session to a server underlay")
	}
	select {
	case <-b.done:
		return io.ErrClosedPipe
	default:
	}
	if _, loaded := b.sessionMap.LoadOrStore(s.id, s); loaded {
		return stderror.ErrAlreadyExist
	}
	s.conn = b
	s.remoteAddr = remoteAddr
	s.setReceiveByteQuota(b.recvQuota.Load())

	if s.isClient {
		metrics.ActiveOpens.Add(1)
	} else {
		metrics.PassiveOpens.Add(1)
	}
	currEst := metrics.CurrEstablished.Add(1)
	maxConn := metrics.MaxConn.Load()
	if currEst > maxConn {
		metrics.MaxConn.Store(currEst)
	}
	return nil
}

func (b *baseUnderlay) RemoveSession(s *Session) error {
	if s == nil {
		return stderror.ErrNullPointer
	}
	if s.isStateBefore(sessionAttached, false) {
		return fmt.Errorf("session %d is not attached to this underlay", s.id)
	}

	b.sessionMap.Delete(s.id)
	s.closeWithError(io.ErrClosedPipe)
	s.wg.Wait()
	// The input loop has stopped. Drain anything that was still parked so a
	// removed session does not retain receive payload or accounting.
	s.closeReceive()
	return nil
}

func (b *baseUnderlay) SessionCount() int {
	n := 0
	b.sessionMap.Range(func(k, v any) bool {
		n++
		return true
	})
	return n
}

// liveSessionCount returns the number of sessions that have not reached their
// terminal closed state.
//
// It is deliberately not part of the exported Underlay interface: the reclaim
// path asks for it as an optional capability and falls back to SessionCount().
// The distinction matters because a session that the application closed stays
// in sessionMap until the underlay's cleanSessions pass observes closedChan,
// and that pass runs between blocking reads - so SessionCount() can stay at 1
// for up to readOneSegmentTimeout after the session is already dead. Reclaim
// based on SessionCount() would either close nothing or wait for traffic. A
// session that is merely closing keeps its slot here until finalizeClose, so
// aborting its close handshake is never the reclaim's doing.
func (b *baseUnderlay) liveSessionCount() int {
	n := 0
	b.sessionMap.Range(func(k, v any) bool {
		s := v.(*Session)
		select {
		case <-s.closedChan:
		default:
			n++
		}
		return true
	})
	return n
}

func (b *baseUnderlay) SessionInfos() []*appctlpb.SessionInfo {
	res := make([]*appctlpb.SessionInfo, 0)
	b.sessionMap.Range(func(k, v any) bool {
		s := v.(*Session)
		res = append(res, s.ToSessionInfo())
		return true
	})
	return res
}

func (b *baseUnderlay) InBytes() int64 {
	return b.inBytes.Load()
}

func (b *baseUnderlay) OutBytes() int64 {
	return b.outBytes.Load()
}

func (b *baseUnderlay) RunEventLoop(ctx context.Context) error {
	return stderror.ErrUnsupported
}

func (b *baseUnderlay) Scheduler() *ScheduleController {
	return b.scheduler
}

func (b *baseUnderlay) Done() chan struct{} {
	return b.done
}

// setReceiveByteQuota updates the receive quota of this underlay and of every
// session attached to it. A live change wakes parked receive admissions, which
// re-check the new quota.
func (b *baseUnderlay) setReceiveByteQuota(n int64) {
	b.recvQuota.Store(n)
	b.sessionMap.Range(func(k, v any) bool {
		v.(*Session).setReceiveByteQuota(n)
		return true
	})
}

// deliverSegmentToSession hands seg to the session's input loop and transfers
// the payload accounting to the session.
//
// The session's receive channel is a bounded per-session queue. On an exclusive
// underlay a full queue may pause the reader: the underlay carries at most one
// session, so the wait is that session's own receive back pressure and the
// quota relies on it. A shared underlay has a single reader for all of its
// sessions, and the same wait would stall the control and data frames of every
// other session (head-of-line blocking), so there a full queue fails the one
// session instead: its queued payload stays readable, its remaining reads end,
// the peer is told to stop, and the reader returns without waiting. The
// delivery returns when the session or underlay has been closed in both modes.
// It never holds recvMu while waiting, so Read, Close and quota admission stay
// independent.
func (b *baseUnderlay) deliverSegmentToSession(s *Session, seg *segment) bool {
	if s == nil {
		releaseSegmentPayload(seg)
		return false
	}
	// A session that has already announced it is closing must not take new
	// payload into its accounting, because that payload will not be published to
	// the application (see inputData) and counting it first is what let a
	// closing session hold more than the receive quota it declared. The packet
	// transport keeps draining retransmits during close negotiation, so the
	// question is answered by the session, not by the underlay.
	if s.refusesLatePayload() {
		releaseSegmentPayload(seg)
		return false
	}
	// Count the payload at the ownership transfer. A segment that was already
	// admitted against the byte quota is already accounted, and
	// accountSegmentPayload is then a no-op.
	s.accountSegmentPayload(seg)
	for {
		s.recvMu.Lock()
		if s.recvClosed {
			s.recvMu.Unlock()
			releaseSegmentPayload(seg)
			return false
		}
		select {
		case s.recvChan <- seg:
			s.recvMu.Unlock()
			return true
		default:
		}
		s.recvMu.Unlock()
		if !b.exclusive {
			// One session's full queue may not stall the reader that every
			// other session on this underlay depends on.
			s.failReceiveOverflow()
			releaseSegmentPayload(seg)
			return false
		}
		select {
		case <-s.recvChanSpace:
			// The input loop took a segment out of recvChan.
		case <-s.closingChan:
			// Close() or shutdown started. See waitReceivePayload: the old
			// close path closed closedChan when the close was initiated, while
			// the upstream state machine closes it at terminal teardown only.
			// Release under recvMu so this cannot interleave with
			// closeReceive's drain of the same segment ownership state.
			s.recvMu.Lock()
			releaseSegmentPayload(seg)
			s.recvMu.Unlock()
			return false
		case <-s.closedChan:
			releaseSegmentPayload(seg)
			return false
		case <-b.done:
			releaseSegmentPayload(seg)
			return false
		}
	}
}

// validateNewServerSessionSegment enforces the only protocol that may create a
// server session.
func validateNewServerSessionSegment(seg *segment) error {
	if seg == nil || seg.metadata == nil {
		return fmt.Errorf("new server session segment is nil")
	}
	ss, ok := seg.metadata.(*sessionStruct)
	if !ok || ss.Protocol() != openSessionRequest {
		return fmt.Errorf("protocol %v can't create a server session", seg.metadata.Protocol())
	}
	if ss.sessionID == 0 {
		return fmt.Errorf("reserved session ID %d is used", ss.sessionID)
	}
	return nil
}

// validateServerSegmentDirection rejects protocols that can only be sent by a
// server.
func validateServerSegmentDirection(seg *segment) error {
	if seg == nil || seg.metadata == nil {
		return fmt.Errorf("server segment is nil")
	}
	switch seg.metadata.Protocol() {
	case openSessionRequest,
		closeSessionRequest,
		closeSessionResponse,
		dataClientToServer,
		dataClientToServerLowEntropy,
		ackClientToServer:
		return nil
	default:
		return fmt.Errorf("protocol %v has the wrong direction for a server", seg.metadata.Protocol())
	}
}

// encodeLowEntropyEncryptedPayload encodes the ciphertext body with
// low entropy padding. The trailing AEAD tag is not changed.
func encodeLowEntropyEncryptedPayload(encryptedPayload []byte, das *dataAckStruct) ([]byte, error) {
	if das == nil {
		return nil, stderror.ErrNullPointer
	}
	extractedPayloadLen := int(das.extractedPayloadLen)
	expectedEncryptedLen := extractedPayloadLen + cipher.DefaultOverhead
	if len(encryptedPayload) != expectedEncryptedLen {
		return nil, fmt.Errorf("encrypted payload length is %d, want %d", len(encryptedPayload), expectedEncryptedLen)
	}
	encodedBody, err := encodeLowEntropyPayload(
		encryptedPayload[:extractedPayloadLen],
		appctlpb.LowEntropyMode(das.lowEntropyMode),
		das.lowEntropyMask,
		appctlpb.LowEntropyMaskRotation(das.lowEntropyMaskRotation),
	)
	if err != nil {
		return nil, err
	}
	if len(encodedBody) != int(das.payloadLen) {
		return nil, fmt.Errorf("encoded payload length is %d, want %d", len(encodedBody), das.payloadLen)
	}
	wirePayload := make([]byte, 0, len(encodedBody)+cipher.DefaultOverhead)
	wirePayload = append(wirePayload, encodedBody...)
	wirePayload = append(wirePayload, encryptedPayload[extractedPayloadLen:]...)
	return wirePayload, nil
}

// decodeLowEntropyEncryptedPayload removes low entropy padding from the
// encrypted payload body and appends the original AEAD tag unchanged.
func decodeLowEntropyEncryptedPayload(encryptedPayload []byte, das *dataAckStruct) ([]byte, error) {
	if das == nil {
		return nil, stderror.ErrNullPointer
	}
	if err := validateLowEntropyDataAckMetadata(das); err != nil {
		return nil, err
	}
	wirePayloadLen := int(das.payloadLen) + cipher.DefaultOverhead
	if len(encryptedPayload) != wirePayloadLen {
		return nil, fmt.Errorf("low entropy encrypted payload length is %d, want %d", len(encryptedPayload), wirePayloadLen)
	}

	decodedBody, err := decodeLowEntropyPayload(
		encryptedPayload[:das.payloadLen],
		int(das.extractedPayloadLen),
		appctlpb.LowEntropyMode(das.lowEntropyMode),
		das.lowEntropyMask,
		appctlpb.LowEntropyMaskRotation(das.lowEntropyMaskRotation),
	)
	if err != nil {
		return nil, err
	}
	reconstructed := make([]byte, 0, len(decodedBody)+cipher.DefaultOverhead)
	reconstructed = append(reconstructed, decodedBody...)
	reconstructed = append(reconstructed, encryptedPayload[das.payloadLen:]...)
	return reconstructed, nil
}

// prepareLowEntropyDataAckForSend verifies the stable per-segment metadata and
// generates the fresh half-mask used by this wire transmission.
func prepareLowEntropyDataAckForSend(das *dataAckStruct, plaintextPayloadLen int) error {
	if das == nil {
		return stderror.ErrNullPointer
	}
	if !isLowEntropyProtocol(das.Protocol()) {
		return fmt.Errorf("protocol %d is not low entropy data", das.Protocol())
	}
	if plaintextPayloadLen != int(das.extractedPayloadLen) {
		return fmt.Errorf("plaintext payload length is %d, want %d", plaintextPayloadLen, das.extractedPayloadLen)
	}
	mode := appctlpb.LowEntropyMode(das.lowEntropyMode)
	expectedPayloadLen, err := lowEntropyEncodedPayloadLen(plaintextPayloadLen, mode)
	if err != nil {
		return err
	}
	if das.payloadLen != expectedPayloadLen {
		return fmt.Errorf("low entropy payload length is %d, want %d", das.payloadLen, expectedPayloadLen)
	}
	rotation := appctlpb.LowEntropyMaskRotation(das.lowEntropyMaskRotation)
	if !isValidLowEntropyRotation(rotation) {
		return fmt.Errorf("invalid low entropy mask rotation %d", rotation)
	}
	das.lowEntropyMask, err = newLowEntropyHalfMask(mode)
	if err != nil {
		return err
	}
	return validateLowEntropyDataAckMetadata(das)
}
