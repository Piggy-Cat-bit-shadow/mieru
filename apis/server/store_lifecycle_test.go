package server

import (
	"errors"
	"net"
	"testing"
)

func TestStoreAfterSuccessfulStartIsRejected(t *testing.T) {
	factory := &listenFactory{addresses: make(chan net.Addr, 8)}
	server := NewServer()
	t.Cleanup(func() { _ = server.Stop() })
	first := &ServerConfig{
		Config:                         listenConfig("127.0.0.1"),
		StreamListenerFactory:          factory,
		PacketListenerFactory:          factory,
		AllowInsecureLegacyPacketNonce: true,
	}
	if err := server.Store(first); err != nil {
		t.Fatalf("initial Store() failed: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	replacement := &ServerConfig{
		Config:                         listenConfig("127.0.0.1"),
		StreamListenerFactory:          factory,
		PacketListenerFactory:          factory,
		AllowInsecureLegacyPacketNonce: true,
	}
	if err := server.Store(replacement); !errors.Is(err, ErrStoreServerConfigAfterStart) {
		t.Fatalf("Store() while running = %v, want ErrStoreServerConfigAfterStart", err)
	}
	if err := server.Stop(); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	if err := server.Store(replacement); !errors.Is(err, ErrStoreServerConfigAfterStart) {
		t.Fatalf("Store() after Stop = %v, want ErrStoreServerConfigAfterStart", err)
	}
}
