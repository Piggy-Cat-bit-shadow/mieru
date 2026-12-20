package protocol

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/cipher"
	"github.com/enfein/mieru/v3/pkg/common"
)

type countingPacketDialer struct {
	calls atomic.Int64
}

func (d *countingPacketDialer) ListenPacket(context.Context, string, string, string) (net.PacketConn, error) {
	d.calls.Add(1)
	return nil, fmt.Errorf("unexpected packet dial")
}

func TestServerRejectsPacketOnlyEndpointByDefault(t *testing.T) {
	port, err := common.UnusedUDPPort()
	if err != nil {
		t.Fatalf("common.UnusedUDPPort() failed: %v", err)
	}
	address := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	server := NewMux(false).SetServerUsers(users).
		SetEndpoints([]UnderlayProperties{NewUnderlayProperties(1400, common.PacketTransport, address, nil)})
	err = server.Start()
	if err == nil || !strings.Contains(err.Error(), "UDP packet transport is disabled by default") {
		t.Fatalf("Start() error = %v, want default UDP-disabled error", err)
	}
	pc, err := net.ListenPacket("udp", address.String())
	if err != nil {
		t.Fatalf("default-disabled server bound UDP port: %v", err)
	}
	_ = pc.Close()
	_ = server.Close()
}

func TestServerMixedEndpointStartsOnlyTCPAndHotAddRejectsUDP(t *testing.T) {
	tcpPort, err := common.UnusedTCPPort()
	if err != nil {
		t.Fatalf("common.UnusedTCPPort() failed: %v", err)
	}
	udpPort, err := common.UnusedUDPPort()
	if err != nil {
		t.Fatalf("common.UnusedUDPPort() failed: %v", err)
	}
	tcpAddress := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: tcpPort}
	udpAddress := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort}
	tcpEndpoint := NewUnderlayProperties(1400, common.StreamTransport, tcpAddress, nil)
	udpEndpoint := NewUnderlayProperties(1400, common.PacketTransport, udpAddress, nil)

	server := NewMux(false).SetServerUsers(users).SetEndpoints([]UnderlayProperties{tcpEndpoint})
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() with mixed endpoints failed: %v", err)
	}
	defer server.Close()
	server.mu.Lock()
	for _, underlay := range server.underlays {
		if underlay.TransportProtocol() == common.PacketTransport {
			server.mu.Unlock()
			t.Fatal("default-disabled server started a packet underlay for a mixed endpoint")
		}
	}
	before := len(server.underlays)
	server.mu.Unlock()

	// Adding a new UDP endpoint to a running (hot-reloaded) server must not
	// create a packet listener. TCP endpoints remain unaffected.
	err = server.UpdateEndpoints([]UnderlayProperties{tcpEndpoint, udpEndpoint})
	if err == nil || !strings.Contains(err.Error(), "UDP packet transport is disabled by default") {
		t.Fatalf("UpdateEndpoints() error = %v, want default UDP-disabled error", err)
	}
	server.mu.Lock()
	after := len(server.underlays)
	server.mu.Unlock()
	if after != before {
		t.Fatalf("UpdateEndpoints() added %d underlays, want unchanged %d", after, before)
	}
	pc, err := net.ListenPacket("udp", udpAddress.String())
	if err != nil {
		t.Fatalf("default-disabled server hot-added a UDP listener: %v", err)
	}
	_ = pc.Close()
	_ = server.Close()

	// A fresh mixed-endpoint configuration (for example after a hot reload
	// rebuilds the Mux) also starts only TCP.
	server2 := NewMux(false).SetServerUsers(users).SetEndpoints([]UnderlayProperties{tcpEndpoint, udpEndpoint})
	if err := server2.Start(); err != nil {
		t.Fatalf("mixed server.Start() failed after reload: %v", err)
	}
	defer server2.Close()
	server2.mu.Lock()
	for _, underlay := range server2.underlays {
		if underlay.TransportProtocol() == common.PacketTransport {
			server2.mu.Unlock()
			t.Fatal("fresh mixed-endpoint server started a packet underlay")
		}
	}
	server2.mu.Unlock()
}

func TestClientDefaultsToTCPAndNeverDialsUDP(t *testing.T) {
	udpPort, err := common.UnusedUDPPort()
	if err != nil {
		t.Fatalf("common.UnusedUDPPort() failed: %v", err)
	}
	tcpPort, err := common.UnusedTCPPort()
	if err != nil {
		t.Fatalf("common.UnusedTCPPort() failed: %v", err)
	}
	udpEndpoint := NewUnderlayProperties(1400, common.PacketTransport, nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort})
	client := NewMux(true).
		SetClientUserNamePassword("xiaochitang", cipher.HashPassword([]byte("kuiranbudong"), []byte("xiaochitang"))).
		SetEndpoints([]UnderlayProperties{udpEndpoint})
	dialerCalls := &countingPacketDialer{}
	client.SetPacketDialer(dialerCalls)
	if _, err := client.DialContext(context.Background()); err == nil || !strings.Contains(err.Error(), "UDP packet transport is disabled by default") {
		t.Fatalf("DialContext(UDP-only) error = %v, want default UDP-disabled error", err)
	}
	if dialerCalls.calls.Load() != 0 {
		t.Fatalf("default-disabled client called packet dialer %d times", dialerCalls.calls.Load())
	}

	// A mixed endpoint list must still choose TCP (never the packet dialer),
	// even when the TCP attempt fails. This pins the automatic transport
	// selection path against accidentally reaching the legacy UDP carrier.
	tcpEndpoint := NewUnderlayProperties(1400, common.StreamTransport, nil, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: tcpPort})
	client.SetEndpoints([]UnderlayProperties{tcpEndpoint, udpEndpoint})
	for i := 0; i < 8; i++ {
		if _, err := client.DialContext(context.Background()); err == nil {
			t.Fatal("DialContext() succeeded without a TCP server")
		}
	}
	if dialerCalls.calls.Load() != 0 {
		t.Fatalf("mixed default-disabled client fell back to packet dialer %d times", dialerCalls.calls.Load())
	}
	client.mu.Lock()
	for _, underlay := range client.underlays {
		if underlay.TransportProtocol() == common.PacketTransport {
			client.mu.Unlock()
			t.Fatal("default-disabled mixed client created a packet underlay")
		}
	}
	client.mu.Unlock()
	_ = client.Close()
}

func TestDefaultMixedMuxStillCarriesTrafficOverTCP(t *testing.T) {
	tcpPort, err := common.UnusedTCPPort()
	if err != nil {
		t.Fatalf("common.UnusedTCPPort() failed: %v", err)
	}
	udpPort, err := common.UnusedUDPPort()
	if err != nil {
		t.Fatalf("common.UnusedUDPPort() failed: %v", err)
	}
	server := NewMux(false).SetServerUsers(users).SetEndpoints([]UnderlayProperties{
		NewUnderlayProperties(1400, common.StreamTransport, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: tcpPort}, nil),
		NewUnderlayProperties(1400, common.PacketTransport, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort}, nil),
	})
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() failed: %v", err)
	}
	defer server.Close()
	client := NewMux(true).
		SetClientUserNamePassword("xiaochitang", cipher.HashPassword([]byte("kuiranbudong"), []byte("xiaochitang"))).
		SetEndpoints([]UnderlayProperties{
			NewUnderlayProperties(1400, common.StreamTransport, nil, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: tcpPort}),
			NewUnderlayProperties(1400, common.PacketTransport, nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort}),
		})
	defer client.Close()
	conn, err := client.DialContext(context.Background())
	if err != nil {
		t.Fatalf("default mixed DialContext() failed: %v", err)
	}
	if _, err := conn.Write([]byte("tcp-only")); err != nil {
		t.Fatalf("client Write() failed: %v", err)
	}
	accepted, err := server.Accept()
	if err != nil {
		t.Fatalf("server.Accept() failed: %v", err)
	}
	got := make([]byte, len("tcp-only"))
	_ = accepted.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(accepted, got); err != nil {
		t.Fatalf("server read failed: %v", err)
	}
	if string(got) != "tcp-only" {
		t.Fatalf("server read = %q, want tcp-only", got)
	}
	_ = accepted.Close()
	_ = conn.Close()
}
