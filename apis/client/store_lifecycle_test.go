package client

import (
	"errors"
	"testing"
)

func TestStoreAfterSuccessfulStartIsRejected(t *testing.T) {
	client := NewClient()
	if err := client.Store(&ClientConfig{Profile: generateClientProfile(t)}); err != nil {
		t.Fatalf("initial Store() failed: %v", err)
	}
	if err := client.Start(); err != nil {
		t.Fatalf("Start() failed: %v", err)
	}
	replacement := &ClientConfig{Profile: generateClientProfile(t)}
	if err := client.Store(replacement); !errors.Is(err, ErrStoreClientConfigAfterStart) {
		t.Fatalf("Store() while running = %v, want ErrStoreClientConfigAfterStart", err)
	}
	if err := client.Stop(); err != nil {
		t.Fatalf("Stop() failed: %v", err)
	}
	if err := client.Store(replacement); !errors.Is(err, ErrStoreClientConfigAfterStart) {
		t.Fatalf("Store() after Stop = %v, want ErrStoreClientConfigAfterStart", err)
	}
}
