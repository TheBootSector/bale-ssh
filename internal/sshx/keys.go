package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// ZeroBytes overwrites sensitive byte slices in RAM.
func ZeroBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// EphemeralKey is a RAM-only Ed25519 keypair generated for a single user.
type EphemeralKey struct {
	ID             string
	AuthorizedLine string
	Fingerprint    string
	CreatedAt      time.Time
	LastUsed       time.Time

	mu   sync.Mutex
	seed []byte
}

// Signer creates an ssh.Signer from the RAM-only seed.
// The returned cleanup function wipes the derived key copy.
func (k *EphemeralKey) Signer() (ssh.Signer, func(), error) {
	k.mu.Lock()
	if len(k.seed) != ed25519.SeedSize {
		k.mu.Unlock()
		return nil, func() {}, errors.New("ephemeral key has been wiped")
	}
	priv := ed25519.NewKeyFromSeed(k.seed)
	k.mu.Unlock()

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		ZeroBytes(priv)
		return nil, func() {}, fmt.Errorf("create signer: %w", err)
	}
	cleanup := func() {
		ZeroBytes(priv)
	}
	return signer, cleanup, nil
}

// Wipe zeroes the private key seed in RAM.
func (k *EphemeralKey) Wipe() {
	k.mu.Lock()
	ZeroBytes(k.seed)
	k.seed = nil
	k.mu.Unlock()
}

// GenerateEd25519 creates a fresh RAM-only Ed25519 keypair formatted for authorized_keys.
func GenerateEd25519() (*EphemeralKey, error) {
	var idBytes [4]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("generate key id: %w", err)
	}
	id := hex.EncodeToString(idBytes[:])

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	defer ZeroBytes(priv)

	seed := make([]byte, ed25519.SeedSize)
	copy(seed, priv.Seed())

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		ZeroBytes(seed)
		return nil, fmt.Errorf("marshal ssh public key: %w", err)
	}

	comment := "bale-ssh-" + id
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + comment
	now := time.Now()
	return &EphemeralKey{
		ID:             id,
		AuthorizedLine: authLine,
		Fingerprint:    ssh.FingerprintSHA256(sshPub),
		CreatedAt:      now,
		LastUsed:       now,
		seed:           seed,
	}, nil
}

// ParseUploadedPrivateKey parses a user-uploaded OpenSSH/PEM private key in RAM.
// Callers must call ZeroBytes on raw and passphrase immediately after this returns.
func ParseUploadedPrivateKey(raw, passphrase []byte) (ssh.Signer, string, error) {
	var (
		signer ssh.Signer
		err    error
	)
	if len(passphrase) > 0 {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(raw, passphrase)
	} else {
		signer, err = ssh.ParsePrivateKey(raw)
	}
	if err != nil {
		return nil, "", err
	}
	return signer, ssh.FingerprintSHA256(signer.PublicKey()), nil
}

const maxVaultKeys = 10000

// ErrKeyVaultFull indicates the RAM key vault hit its multi-tenant entry limit.
var ErrKeyVaultFull = errors.New("ephemeral key vault capacity reached")

// KeyVault stores ephemeral per-user Ed25519 keypairs strictly in RAM.
type KeyVault struct {
	mu   sync.Mutex
	keys map[int64]*EphemeralKey
	ttl  time.Duration
}

// NewKeyVault constructs a RAM-only per-user key vault.
func NewKeyVault(ttl time.Duration) *KeyVault {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &KeyVault{
		keys: make(map[int64]*EphemeralKey),
		ttl:  ttl,
	}
}

// GetOrCreate returns the user's active ephemeral key or generates a new one.
func (v *KeyVault) GetOrCreate(userID int64) (*EphemeralKey, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	if k, ok := v.keys[userID]; ok {
		if now.Sub(k.LastUsed) <= v.ttl {
			k.LastUsed = now
			return k, false, nil
		}
		k.Wipe()
		delete(v.keys, userID)
	}

	if len(v.keys) >= maxVaultKeys {
		for uid, ek := range v.keys {
			if now.Sub(ek.LastUsed) > v.ttl {
				ek.Wipe()
				delete(v.keys, uid)
			}
		}
		if len(v.keys) >= maxVaultKeys {
			return nil, false, ErrKeyVaultFull
		}
	}

	k, err := GenerateEd25519()
	if err != nil {
		return nil, false, err
	}
	v.keys[userID] = k
	return k, true, nil
}

// Get returns the user's active ephemeral key if present and unexpired.
func (v *KeyVault) Get(userID int64) (*EphemeralKey, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()

	k, ok := v.keys[userID]
	if !ok {
		return nil, false
	}
	if time.Since(k.LastUsed) > v.ttl {
		k.Wipe()
		delete(v.keys, userID)
		return nil, false
	}
	k.LastUsed = time.Now()
	return k, true
}

// Clear wipes and deletes the user's ephemeral key immediately.
func (v *KeyVault) Clear(userID int64) bool {
	v.mu.Lock()
	defer v.mu.Unlock()

	k, ok := v.keys[userID]
	if !ok {
		return false
	}
	k.Wipe()
	delete(v.keys, userID)
	return true
}

// ReapExpired wipes all keys that have exceeded the idle TTL.
func (v *KeyVault) ReapExpired(now time.Time) int {
	v.mu.Lock()
	defer v.mu.Unlock()

	reaped := 0
	for uid, k := range v.keys {
		if now.Sub(k.LastUsed) > v.ttl {
			k.Wipe()
			delete(v.keys, uid)
			reaped++
		}
	}
	return reaped
}

// WipeAll zeroes and removes every key in the vault (used on shutdown).
func (v *KeyVault) WipeAll() {
	v.mu.Lock()
	defer v.mu.Unlock()

	for uid, k := range v.keys {
		k.Wipe()
		delete(v.keys, uid)
	}
}
