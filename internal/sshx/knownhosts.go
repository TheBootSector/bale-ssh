package sshx

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostKeyEntry stores a pinned server public key (never a user credential).
type HostKeyEntry struct {
	KeyType     string    `json:"key_type"`
	Base64Key   string    `json:"base64_key"`
	Fingerprint string    `json:"fingerprint"`
	FirstSeen   time.Time `json:"first_seen"`
}

// HostKeyUnknownError signals first-time TOFU connection requiring user approval.
type HostKeyUnknownError struct {
	HostPort    string
	KeyType     string
	Base64Key   string
	Fingerprint string
}

func (e *HostKeyUnknownError) Error() string {
	return fmt.Sprintf("unknown host key for %s (%s %s)", e.HostPort, e.KeyType, e.Fingerprint)
}

// HostKeyMismatchError signals a changed host key (potential MITM) and hard-fails.
type HostKeyMismatchError struct {
	HostPort            string
	ExpectedFingerprint string
	ActualFingerprint   string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("HOST KEY MISMATCH for %s: expected %s, got %s", e.HostPort, e.ExpectedFingerprint, e.ActualFingerprint)
}

// NormalizeHostPort canonicalizes host casing and joins host:port.
func NormalizeHostPort(host string, port int) string {
	return net.JoinHostPort(strings.ToLower(strings.TrimSpace(host)), strconv.Itoa(port))
}

// KnownHostsStore pins server host keys per (user_id, host:port).
// Strictly RAM-only unless persistPath is explicitly set (stores public host keys only).
type KnownHostsStore struct {
	mu          sync.RWMutex
	entries     map[string]HostKeyEntry
	persistPath string
}

// NewKnownHostsStore constructs a per-user TOFU host key store.
func NewKnownHostsStore(persistPath string) (*KnownHostsStore, error) {
	s := &KnownHostsStore{
		entries:     make(map[string]HostKeyEntry),
		persistPath: strings.TrimSpace(persistPath),
	}
	if s.persistPath != "" {
		if err := s.load(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func storeKey(userID int64, hostPort string) string {
	return fmt.Sprintf("%d|%s", userID, strings.ToLower(strings.TrimSpace(hostPort)))
}

// Check verifies key against the pinned entry for (userID, hostPort).
// If expectedB64 is non-empty (user just approved TOFU), the server key must match it
// verbatim before pinning; otherwise the handshake fails closed.
func (s *KnownHostsStore) Check(userID int64, hostPort string, key ssh.PublicKey, expectedB64 string) error {
	actualRaw := key.Marshal()
	actualB64 := base64.StdEncoding.EncodeToString(actualRaw)
	actualFP := ssh.FingerprintSHA256(key)
	k := storeKey(userID, hostPort)

	if expectedB64 != "" {
		expectedRaw, err := base64.StdEncoding.DecodeString(expectedB64)
		if err != nil || subtle.ConstantTimeCompare(actualRaw, expectedRaw) != 1 {
			return &HostKeyMismatchError{
				HostPort:            hostPort,
				ExpectedFingerprint: "user-confirmed fingerprint",
				ActualFingerprint:   actualFP,
			}
		}
		return s.Trust(userID, hostPort, key.Type(), actualB64, actualFP)
	}

	s.mu.RLock()
	entry, ok := s.entries[k]
	s.mu.RUnlock()

	if !ok {
		return &HostKeyUnknownError{
			HostPort:    hostPort,
			KeyType:     key.Type(),
			Base64Key:   actualB64,
			Fingerprint: actualFP,
		}
	}

	pinnedRaw, err := base64.StdEncoding.DecodeString(entry.Base64Key)
	if err != nil || subtle.ConstantTimeCompare(actualRaw, pinnedRaw) != 1 {
		return &HostKeyMismatchError{
			HostPort:            hostPort,
			ExpectedFingerprint: entry.Fingerprint,
			ActualFingerprint:   actualFP,
		}
	}

	return nil
}

// Trust pins a verified server public key for (userID, hostPort).
func (s *KnownHostsStore) Trust(userID int64, hostPort, keyType, base64Key, fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.entries[storeKey(userID, hostPort)] = HostKeyEntry{
		KeyType:     keyType,
		Base64Key:   base64Key,
		Fingerprint: fingerprint,
		FirstSeen:   time.Now().UTC(),
	}
	return s.saveLocked()
}

// Forget removes a pinned host key for (userID, hostPort).
func (s *KnownHostsStore) Forget(userID int64, hostPort string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	k := storeKey(userID, hostPort)
	if _, ok := s.entries[k]; !ok {
		return false, nil
	}
	delete(s.entries, k)
	return true, s.saveLocked()
}

// HostKeyCallback returns an ssh.HostKeyCallback enforcing per-(user_id, host:port) TOFU.
func (s *KnownHostsStore) HostKeyCallback(userID int64, hostPort string, expectedB64 string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		return s.Check(userID, hostPort, key, expectedB64)
	}
}

func (s *KnownHostsStore) load() error {
	data, err := os.ReadFile(filepath.Clean(s.persistPath))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read known_hosts file: %w", err)
	}
	if len(data) == 0 {
		return nil
	}
	var parsed map[string]HostKeyEntry
	if err := json.Unmarshal(data, &parsed); err != nil {
		return fmt.Errorf("decode known_hosts file: %w", err)
	}
	if parsed != nil {
		s.entries = parsed
	}
	return nil
}

func (s *KnownHostsStore) saveLocked() error {
	if s.persistPath == "" {
		return nil
	}
	dir := filepath.Dir(s.persistPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create known_hosts dir: %w", err)
	}
	data, err := json.MarshalIndent(s.entries, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal known_hosts: %w", err)
	}
	tmpFile, err := os.CreateTemp(dir, ".known_hosts-*.tmp")
	if err != nil {
		return fmt.Errorf("create known_hosts temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return fmt.Errorf("chmod known_hosts temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return fmt.Errorf("write known_hosts temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return fmt.Errorf("sync known_hosts temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanupTmp()
		return fmt.Errorf("close known_hosts temp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.persistPath); err != nil {
		cleanupTmp()
		return fmt.Errorf("replace known_hosts file: %w", err)
	}
	return nil
}
