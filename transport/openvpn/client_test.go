package openvpn

import "testing"

func TestNewClientInitializesWriteSemaphore(t *testing.T) {
	client, err := NewClient(&ClientConfig{}, newControlledPacketIO())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if client.writeSem == nil {
		t.Fatal("write semaphore is nil")
	}
	if !client.writeSem.TryAcquire(1) {
		t.Fatal("write semaphore should allow one concurrent data writer")
	}
	client.writeSem.Release(1)
}
