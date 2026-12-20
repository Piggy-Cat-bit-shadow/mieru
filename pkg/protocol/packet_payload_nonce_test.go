package protocol

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
)

func deriveTestPayloadNonce(nonce []byte) []byte {
	derived := append([]byte(nil), nonce...)
	for i := len(derived) - 1; i >= 0; i-- {
		derived[i]++
		if derived[i] != 0 {
			break
		}
	}
	return derived
}

func preparePacketOpeningSessionForTest(t *testing.T) (*Session, net.PacketConn, cipher.BlockCipher) {
	t.Helper()
	s, receiverConn, block := newTestPacketSession(t)
	s.state.Store(int32(sessionAttached))
	return s, receiverConn, block
}

// writeAndSendOpenRequestForTest starts Write concurrently and runs one packet
// output pass to release the backpressure on the queued open request. Without
// an output loop, Write would wait for its newly queued data to make progress.
func writeAndSendOpenRequestForTest(t *testing.T, s *Session, payload []byte) (int, error) {
	t.Helper()
	type writeResult struct {
		n   int
		err error
	}
	resultCh := make(chan writeResult, 1)
	if err := s.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline() failed: %v", err)
	}
	go func() {
		n, err := s.Write(payload)
		resultCh <- writeResult{n: n, err: err}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for s.sendQueue.Len() == 0 {
		select {
		case res := <-resultCh:
			_ = s.SetWriteDeadline(time.Time{})
			return res.n, res.err
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("Write() did not queue the packet open request")
		}
		time.Sleep(time.Millisecond)
	}
	s.runOutputOncePacket()
	select {
	case res := <-resultCh:
		_ = s.SetWriteDeadline(time.Time{})
		return res.n, res.err
	case <-time.After(2 * time.Second):
		t.Fatal("Write() did not return after the open request made progress")
		return 0, nil
	}
}

func readPacketDataForTest(t *testing.T, receiverConn net.PacketConn, block cipher.BlockCipher) (*dataAckStruct, []byte) {
	t.Helper()
	for i := 0; i < 5; i++ {
		wire := readPacketForTest(t, receiverConn)
		meta := decodePacketMetadataForTest(t, block, wire)
		if das, ok := meta.(*dataAckStruct); ok && isDataProtocol(das.Protocol()) {
			return das, wire
		}
	}
	t.Fatal("did not observe a data packet")
	return nil, nil
}

// TestPacketNegotiatedPayloadNonceIsDistinct verifies the wire property: once
// both peers advertise the capability, metadata and payload use different
// AEAD nonces. It also captures the high-severity keystream leak condition.
func TestPacketNegotiatedPayloadNonceIsDistinct(t *testing.T) {
	s, receiverConn, block := preparePacketOpeningSessionForTest(t)
	payload := []byte("0123456789abcdef0123456789abcdef")
	if n, err := writeAndSendOpenRequestForTest(t, s, payload); err != nil || n != len(payload) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	openWire := readPacketForTest(t, receiverConn)
	openMeta := decodePacketMetadataForTest(t, block, openWire)
	ss, ok := openMeta.(*sessionStruct)
	if !ok || ss.Protocol() != openSessionRequest {
		t.Fatalf("first wire packet = %v, want openSessionRequest", openMeta)
	}
	if ss.payloadLen != 0 {
		t.Fatalf("open request carried payloadLen=%d; packet clients must negotiate before payload", ss.payloadLen)
	}
	if ss.flags&sessionFlagPacketPayloadNonceCapable == 0 {
		t.Fatalf("new packet client did not advertise payload nonce capability: flags=%#x", ss.flags)
	}

	resp := testSessionSegment(openSessionResponse, 1, common.PacketTransport)
	ssResp := resp.metadata.(*sessionStruct)
	ssResp.flags = sessionFlagWriteEndCapable | sessionFlagPacketPayloadNonceCapable
	ssResp.seq = 0
	if err := s.input(resp); err != nil {
		t.Fatalf("input(openSessionResponse) failed: %v", err)
	}
	if !s.peerPayloadNonceCapable.Load() {
		t.Fatal("client did not record the server payload nonce capability")
	}
	s.runOutputOncePacket()
	das, dataWire := readPacketDataForTest(t, receiverConn, block)
	nonce := dataWire[:cipher.DefaultNonceSize]
	payloadStart := packetNonHeaderPosition + int(das.prefixLen)
	payloadEnd := payloadStart + int(das.payloadLen) + cipher.DefaultOverhead
	if payloadEnd > len(dataWire) {
		t.Fatalf("data packet payload range [%d,%d) exceeds wire length %d", payloadStart, payloadEnd, len(dataWire))
	}
	payloadCipher := dataWire[payloadStart:payloadEnd]
	if _, err := block.DecryptWithNonce(payloadCipher, nonce); err == nil {
		t.Fatal("payload decrypts with the metadata nonce: AEAD nonce reuse remains")
	}
	derived := deriveTestPayloadNonce(nonce)
	if bytes.Equal(nonce, derived) {
		t.Fatal("derived payload nonce equals the metadata nonce")
	}
	plain, err := block.DecryptWithNonce(payloadCipher, derived)
	if err != nil {
		t.Fatalf("payload does not decrypt with the derived nonce: %v", err)
	}
	if !bytes.Equal(plain, payload) {
		t.Fatalf("derived-nonce plaintext = %q, want %q", plain, payload)
	}

	// The same rule must hold for an encrypted retransmission: a fresh
	// metadata nonce, a fresh derived payload nonce, and no legacy reuse.
	var dataSeg *segment
	s.sendBuf.Ascend(func(iter *segment) bool {
		if iter.Protocol() == dataClientToServer {
			dataSeg = iter
			return false
		}
		return true
	})
	if dataSeg == nil {
		t.Fatal("data segment missing from sendBuf")
	}
	dataSeg.txTime = time.Now().Add(-time.Second).UnixMicro()
	dataSeg.txTimeout = time.Nanosecond
	s.nextRetransmissionTime.Store(0)
	s.runOutputOncePacket()
	das2, dataWire2 := readPacketDataForTest(t, receiverConn, block)
	nonce2 := dataWire2[:cipher.DefaultNonceSize]
	if bytes.Equal(nonce2, nonce) {
		t.Fatal("retransmission reused the metadata nonce")
	}
	payloadStart2 := packetNonHeaderPosition + int(das2.prefixLen)
	payloadCipher2 := dataWire2[payloadStart2 : payloadStart2+int(das2.payloadLen)+cipher.DefaultOverhead]
	if _, err := block.DecryptWithNonce(payloadCipher2, nonce2); err == nil {
		t.Fatal("retransmitted payload decrypts with the metadata nonce")
	}
	plain2, err := block.DecryptWithNonce(payloadCipher2, deriveTestPayloadNonce(nonce2))
	if err != nil || !bytes.Equal(plain2, payload) {
		t.Fatalf("retransmitted payload derived-nonce decrypt = (%q, %v), want matching payload", plain2, err)
	}
}

// TestPacketLegacyPeerKeepsSharedNonce verifies compatibility: if the peer's
// open response lacks the capability, the new client falls back to the
// legacy packet encryption so old servers/peers continue to work.
func TestPacketLegacyPeerKeepsSharedNonce(t *testing.T) {
	for _, peerFlags := range []uint8{0, sessionFlagWriteEndCapable} {
		t.Run(string(rune('0'+peerFlags)), func(t *testing.T) {
			s, receiverConn, block := preparePacketOpeningSessionForTest(t)
			payload := []byte("legacy peer payload 0123456789abcdef")
			if n, err := writeAndSendOpenRequestForTest(t, s, payload); err != nil || n != len(payload) {
				t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(payload))
			}
			openWire := readPacketForTest(t, receiverConn)
			openMeta := decodePacketMetadataForTest(t, block, openWire)
			ss, ok := openMeta.(*sessionStruct)
			if !ok || ss.Protocol() != openSessionRequest || ss.payloadLen != 0 || ss.flags&sessionFlagPacketPayloadNonceCapable == 0 {
				t.Fatalf("new client open request = %v, want capability with no payload", openMeta)
			}

			resp := testSessionSegment(openSessionResponse, 1, common.PacketTransport)
			ssResp := resp.metadata.(*sessionStruct)
			ssResp.flags = peerFlags
			ssResp.seq = 0
			if err := s.input(resp); err != nil {
				t.Fatalf("input(legacy openSessionResponse) failed: %v", err)
			}
			if s.peerPayloadNonceCapable.Load() {
				t.Fatal("legacy open response incorrectly enabled payload nonce derivation")
			}
			s.runOutputOncePacket()
			dataWire := readPacketForTest(t, receiverConn)
			meta := decodePacketMetadataForTest(t, block, dataWire)
			das, ok := meta.(*dataAckStruct)
			if !ok || !isDataProtocol(das.Protocol()) {
				t.Fatalf("legacy fallback packet = %v, want data", meta)
			}
			nonce := dataWire[:cipher.DefaultNonceSize]
			payloadStart := packetNonHeaderPosition + int(das.prefixLen)
			payloadCipher := dataWire[payloadStart : payloadStart+int(das.payloadLen)+cipher.DefaultOverhead]
			plain, err := block.DecryptWithNonce(payloadCipher, nonce)
			if err != nil || !bytes.Equal(plain, payload) {
				t.Fatalf("legacy peer payload not decryptable with metadata nonce: plain=%q err=%v", plain, err)
			}
			if _, err := block.DecryptWithNonce(payloadCipher, deriveTestPayloadNonce(nonce)); err == nil {
				t.Fatal("legacy fallback unexpectedly used the derived nonce")
			}
		})
	}
}

func TestPacketNegotiatedLowEntropyPayloadNonce(t *testing.T) {
	s, receiverConn, block := preparePacketOpeningSessionForTest(t)
	s.trafficPattern = testLowEntropyTrafficPattern(
		appctlpb.LowEntropyMode_LOW_ENTROPY_MODE_32,
		appctlpb.LowEntropyMaskRotation_LOW_ENTROPY_MASK_ROTATE_LEFT_3,
	)
	payload := []byte("low entropy negotiated payload 0123456789")
	if n, err := writeAndSendOpenRequestForTest(t, s, payload); err != nil || n != len(payload) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	openWire := readPacketForTest(t, receiverConn)
	openMeta := decodePacketMetadataForTest(t, block, openWire)
	if ss, ok := openMeta.(*sessionStruct); !ok || ss.payloadLen != 0 || ss.flags&sessionFlagPacketPayloadNonceCapable == 0 {
		t.Fatalf("low entropy open request = %v, want capability with no payload", openMeta)
	}
	resp := testSessionSegment(openSessionResponse, 1, common.PacketTransport)
	ssResp := resp.metadata.(*sessionStruct)
	ssResp.flags = sessionFlagWriteEndCapable | sessionFlagPacketPayloadNonceCapable
	ssResp.seq = 0
	if err := s.input(resp); err != nil {
		t.Fatalf("input(openSessionResponse) failed: %v", err)
	}
	s.runOutputOncePacket()
	das, dataWire := readPacketDataForTest(t, receiverConn, block)
	if !isLowEntropyProtocol(das.Protocol()) {
		t.Fatalf("protocol = %v, want low entropy data", das.Protocol())
	}
	nonce := dataWire[:cipher.DefaultNonceSize]
	payloadStart := packetNonHeaderPosition + int(das.prefixLen)
	wirePayload := dataWire[payloadStart : payloadStart+int(das.payloadLen)+cipher.DefaultOverhead]
	encryptedPayload, err := decodeLowEntropyEncryptedPayload(wirePayload, das)
	if err != nil {
		t.Fatalf("decodeLowEntropyEncryptedPayload() failed: %v", err)
	}
	if _, err := block.DecryptWithNonce(encryptedPayload, nonce); err == nil {
		t.Fatal("low entropy payload decrypts with the metadata nonce")
	}
	plain, err := block.DecryptWithNonce(encryptedPayload, deriveTestPayloadNonce(nonce))
	if err != nil || !bytes.Equal(plain, payload) {
		t.Fatalf("low entropy derived-nonce decrypt = (%q, %v), want matching payload", plain, err)
	}

	var dataSeg *segment
	s.sendBuf.Ascend(func(iter *segment) bool {
		if iter.Protocol() == dataClientToServerLowEntropy {
			dataSeg = iter
			return false
		}
		return true
	})
	if dataSeg == nil {
		t.Fatal("low entropy data segment missing from sendBuf")
	}
	dataSeg.txTime = time.Now().Add(-time.Second).UnixMicro()
	dataSeg.txTimeout = time.Nanosecond
	s.nextRetransmissionTime.Store(0)
	s.runOutputOncePacket()
	das2, dataWire2 := readPacketDataForTest(t, receiverConn, block)
	nonce2 := dataWire2[:cipher.DefaultNonceSize]
	if bytes.Equal(nonce2, nonce) {
		t.Fatal("low entropy retransmission reused the metadata nonce")
	}
	payloadStart2 := packetNonHeaderPosition + int(das2.prefixLen)
	wirePayload2 := dataWire2[payloadStart2 : payloadStart2+int(das2.payloadLen)+cipher.DefaultOverhead]
	encryptedPayload2, err := decodeLowEntropyEncryptedPayload(wirePayload2, das2)
	if err != nil {
		t.Fatalf("decodeLowEntropyEncryptedPayload(retransmit) failed: %v", err)
	}
	if _, err := block.DecryptWithNonce(encryptedPayload2, nonce2); err == nil {
		t.Fatal("low entropy retransmission decrypts with the metadata nonce")
	}
	plain2, err := block.DecryptWithNonce(encryptedPayload2, deriveTestPayloadNonce(nonce2))
	if err != nil || !bytes.Equal(plain2, payload) {
		t.Fatalf("low entropy retransmission derived-nonce decrypt = (%q, %v), want matching payload", plain2, err)
	}
}

// TestPacketNegotiatedPayloadNonceMuxIntegration drives the real Mux/Session
// loopback so both peers process the capability flags and encrypt/decrypt data
// through the normal PacketUnderlay read path.
func TestPacketNegotiatedPayloadNonceMuxIntegration(t *testing.T) {
	port, err := common.UnusedUDPPort()
	if err != nil {
		t.Fatalf("common.UnusedUDPPort() failed: %v", err)
	}
	address := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	server := newInsecureLegacyPacketMuxForTest(false).SetServerUsers(users).
		SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, common.PacketTransport, address, nil)})
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() failed: %v", err)
	}
	defer server.Close()
	client := newInsecureLegacyPacketMuxForTest(true).
		SetClientUserNamePassword("xiaochitang", cipher.HashPassword([]byte("kuiranbudong"), []byte("xiaochitang"))).
		SetClientMultiplexFactor(0).
		SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, common.PacketTransport, nil, address)})
	defer client.Close()

	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext() failed: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("client Write() failed: %v", err)
	}
	accepted, err := server.Accept()
	if err != nil {
		t.Fatalf("Accept() failed: %v", err)
	}
	if _, err := accepted.Write([]byte("pong")); err != nil {
		t.Fatalf("server Write() failed: %v", err)
	}
	reply := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "pong" {
		t.Fatalf("client read = (%q, %v), want pong", reply, err)
	}
	cs, ok := conn.(*Session)
	if !ok || !cs.peerPayloadNonceCapable.Load() {
		t.Fatal("client session did not negotiate packet payload nonce capability")
	}
	ss, ok := accepted.(*Session)
	if !ok || !ss.peerPayloadNonceCapable.Load() {
		t.Fatal("server session did not negotiate packet payload nonce capability")
	}
	_ = accepted.Close()
	_ = conn.Close()
}
