package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testSSHPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return sshPub
}

func TestKnownHostsTOFUAndIsolation(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "known_hosts.json")
	store, err := NewKnownHostsStore(storePath)
	if err != nil {
		t.Fatalf("NewKnownHostsStore: %v", err)
	}

	k1 := testSSHPubKey(t)
	k2 := testSSHPubKey(t)
	hp := NormalizeHostPort("Example.COM", 22)

	// First connect -> unknown error.
	err = store.Check(100, hp, k1, "")
	var unk *HostKeyUnknownError
	if !errors.As(err, &unk) {
		t.Fatalf("expected HostKeyUnknownError, got %v", err)
	}

	// Wrong confirmation fingerprint -> mismatch error (fail closed).
	err = store.Check(100, hp, k2, unk.Base64Key)
	var mm *HostKeyMismatchError
	if !errors.As(err, &mm) {
		t.Fatalf("expected HostKeyMismatchError on confirmation swap, got %v", err)
	}

	// Matching confirmation -> pins key.
	if err := store.Check(100, hp, k1, unk.Base64Key); err != nil {
		t.Fatalf("expected confirmation to succeed, got %v", err)
	}

	// Subsequent check with same key -> OK.
	if err := store.Check(100, hp, k1, ""); err != nil {
		t.Fatalf("expected pinned key accepted, got %v", err)
	}

	// Different user is isolated and still sees unknown.
	if err := store.Check(200, hp, k1, ""); !errors.As(err, &unk) {
		t.Fatalf("expected per-user isolation, got %v", err)
	}

	// Changed host key for user 100 -> hard-fail mismatch.
	if err := store.Check(100, hp, k2, ""); !errors.As(err, &mm) {
		t.Fatalf("expected HostKeyMismatchError on changed key, got %v", err)
	}

	// Reload from disk verifies persistence of public host keys only.
	reloaded, err := NewKnownHostsStore(storePath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := reloaded.Check(100, hp, k1, ""); err != nil {
		t.Fatalf("expected persisted key trusted after reload, got %v", err)
	}

	forgot, err := reloaded.Forget(100, hp)
	if err != nil || !forgot {
		t.Fatalf("Forget failed: %v, %v", forgot, err)
	}
	if err := reloaded.Check(100, hp, k1, ""); !errors.As(err, &unk) {
		t.Fatalf("expected unknown after Forget, got %v", err)
	}

	entries, err := os.ReadDir(filepath.Dir(storePath))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "known_hosts.json" {
		t.Fatalf("expected no leftover temp files, got %v", entries)
	}

	corruptPath := filepath.Join(t.TempDir(), "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{bad json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := NewKnownHostsStore(corruptPath); err == nil {
		t.Fatalf("expected corrupt known_hosts JSON rejected")
	}
}
