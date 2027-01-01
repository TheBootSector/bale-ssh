package sshx

import (
	"bytes"
	"testing"
	"time"
)

func TestGenerateAndVaultLifecycle(t *testing.T) {
	vault := NewKeyVault(100 * time.Millisecond)

	k1, created, err := vault.GetOrCreate(9000000000001)
	if err != nil || !created {
		t.Fatalf("expected created key, got created=%v err=%v", created, err)
	}
	if len(k1.AuthorizedLine) < 20 || k1.Fingerprint == "" {
		t.Fatalf("unexpected key formatting: %+v", k1)
	}

	k2, created, err := vault.GetOrCreate(9000000000001)
	if err != nil || created || k2.ID != k1.ID {
		t.Fatalf("expected cached key for same user")
	}

	// Different user must get a distinct keypair.
	kOther, created, err := vault.GetOrCreate(9000000000002)
	if err != nil || !created || kOther.ID == k1.ID {
		t.Fatalf("expected isolated keypair per user")
	}

	signer, cleanup, err := k1.Signer()
	if err != nil || signer == nil {
		t.Fatalf("Signer failed: %v", err)
	}
	cleanup()

	if !vault.Clear(9000000000001) {
		t.Fatalf("expected Clear to remove key")
	}
	if _, _, err := k1.Signer(); err == nil {
		t.Fatalf("expected wiped key to reject Signer()")
	}

	// Idle TTL reaping
	time.Sleep(150 * time.Millisecond)
	reaped := vault.ReapExpired(time.Now())
	if reaped != 1 {
		t.Fatalf("expected 1 reaped key, got %d", reaped)
	}
}

func TestZeroBytes(t *testing.T) {
	secret := []byte("super-secret-password")
	ZeroBytes(secret)
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatalf("expected buffer zeroed, got %q", secret)
	}
}
