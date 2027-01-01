package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ProtocolVersion is the current encrypted relay envelope version.
	ProtocolVersion = 1

	// FramePrefix marks a complete single-message encrypted relay frame.
	FramePrefix = "BSSH1:"
	// ChunkPrefix marks one part of a multi-message encrypted relay frame.
	ChunkPrefix = "BSSH1P:"

	// MaxFrameBytes stays comfortably beneath Bale's 4,096-character message limit.
	MaxFrameBytes = 3600
	// MaxChunks bounds how many messages can belong to a single reassembled envelope.
	MaxChunks = 32
	// MaxEnvelopeBytes caps total serialized envelope size accepted by the reassembler.
	MaxEnvelopeBytes = 128 << 10
	// MaxPendingTransfers caps simultaneous partial chunk transfers in RAM.
	MaxPendingTransfers = 16
	// DefaultTransferTTL expires incomplete chunked transfers cleanly.
	DefaultTransferTTL = 60 * time.Second

	hkdfSalt = "bale-ssh-relay-v1"
)

// Direction identifies the sender-to-receiver direction bound into HKDF and GCM AAD
// to prevent reflection attacks.
type Direction string

const (
	DirClientToGateway Direction = "c2g"
	DirGatewayToClient Direction = "g2c"
)

var (
	// ErrInvalidFrame indicates a message is not a valid relay frame or chunk.
	ErrInvalidFrame = errors.New("invalid relay frame")
	// ErrAuthFailed indicates AES-256-GCM decryption or header binding failed.
	ErrAuthFailed = errors.New("relay authentication failed")
	// ErrReplay indicates a duplicate nonce or stale/future timestamp was rejected.
	ErrReplay = errors.New("relay replay rejected")
)

// Envelope is the outer authenticated JSON structure carried inside a Bale message.
type Envelope struct {
	Version    int       `json:"v"`
	KeyID      string    `json:"kid"`
	Dir        Direction `json:"dir"`
	ChatID     int64     `json:"chat"`
	Timestamp  int64     `json:"ts"`
	Nonce      string    `json:"n"`
	Ciphertext string    `json:"ct"`
}

// Cipher provides HKDF-SHA256 directional key derivation, AES-256-GCM authenticated
// encryption, header/chat AAD binding, and bounded nonce replay detection.
type Cipher struct {
	keyID      string
	chatID     int64
	maxSkew    time.Duration
	maxSeen    int
	aeadC2G    cipher.AEAD
	aeadG2C    cipher.AEAD
	replayMu   sync.Mutex
	seen       map[string]time.Time
	seenOrder  []seenEntry
	seenOffset int
}

type seenEntry struct {
	key     string
	expires time.Time
}

// NewCipher derives directional AES-256-GCM subkeys from a 32-byte PSK via HKDF-SHA256.
// Callers should zero psk after NewCipher returns; internal derived key buffers are cleared immediately.
func NewCipher(psk []byte, keyID string, chatID int64, maxSkew time.Duration, replayWindow int) (*Cipher, error) {
	if len(psk) != 32 {
		return nil, fmt.Errorf("relay PSK must be exactly 32 bytes (got %d)", len(psk))
	}
	if keyID == "" || len(keyID) > 32 || strings.ContainsAny(keyID, "| \t\r\n") {
		return nil, errors.New("relay key ID must be 1-32 non-whitespace characters without '|'")
	}
	if chatID == 0 {
		return nil, errors.New("relay chat ID must be non-zero")
	}
	if maxSkew <= 0 {
		maxSkew = 2 * time.Minute
	}
	if replayWindow <= 0 {
		replayWindow = 1024
	}

	c2g, err := deriveAEAD(psk, keyID, DirClientToGateway)
	if err != nil {
		return nil, err
	}
	g2c, err := deriveAEAD(psk, keyID, DirGatewayToClient)
	if err != nil {
		return nil, err
	}

	return &Cipher{
		keyID:   keyID,
		chatID:  chatID,
		maxSkew: maxSkew,
		maxSeen: replayWindow,
		aeadC2G: c2g,
		aeadG2C: g2c,
		seen:    make(map[string]time.Time),
	}, nil
}

func deriveAEAD(psk []byte, keyID string, dir Direction) (cipher.AEAD, error) {
	info := string(dir) + ":" + keyID
	subkey, err := hkdf.Key(sha256.New, psk, []byte(hkdfSalt), info, 32)
	if err != nil {
		return nil, fmt.Errorf("derive %s key: %w", dir, err)
	}
	defer clear(subkey)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return aead, nil
}

func (c *Cipher) aeadFor(dir Direction) (cipher.AEAD, error) {
	switch dir {
	case DirClientToGateway:
		return c.aeadC2G, nil
	case DirGatewayToClient:
		return c.aeadG2C, nil
	default:
		return nil, fmt.Errorf("%w: unknown direction", ErrAuthFailed)
	}
}

func buildAAD(env Envelope) []byte {
	return []byte(fmt.Sprintf("bssh-relay|v=%d|kid=%s|dir=%s|chat=%d|ts=%d",
		env.Version, env.KeyID, env.Dir, env.ChatID, env.Timestamp))
}

// Seal encrypts plaintext into a single BSSH1:{...} authenticated envelope.
func (c *Cipher) Seal(dir Direction, plaintext []byte, now time.Time) (string, error) {
	aead, err := c.aeadFor(dir)
	if err != nil {
		return "", err
	}
	if now.IsZero() {
		now = time.Now()
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	env := Envelope{
		Version:   ProtocolVersion,
		KeyID:     c.keyID,
		Dir:       dir,
		ChatID:    c.chatID,
		Timestamp: now.Unix(),
		Nonce:     base64.RawURLEncoding.EncodeToString(nonce),
	}
	ct := aead.Seal(nil, nonce, plaintext, buildAAD(env))
	env.Ciphertext = base64.RawURLEncoding.EncodeToString(ct)

	encoded, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("marshal envelope: %w", err)
	}
	return FramePrefix + string(encoded), nil
}

// Open verifies header bindings, timestamp freshness, nonce uniqueness, and AES-256-GCM tag.
func (c *Cipher) Open(expectedDir Direction, frame string, now time.Time) ([]byte, error) {
	if !strings.HasPrefix(frame, FramePrefix) {
		return nil, ErrInvalidFrame
	}
	if len(frame) > MaxEnvelopeBytes+len(FramePrefix) {
		return nil, fmt.Errorf("%w: envelope exceeds limit", ErrInvalidFrame)
	}
	if now.IsZero() {
		now = time.Now()
	}

	var env Envelope
	if err := json.Unmarshal([]byte(strings.TrimPrefix(frame, FramePrefix)), &env); err != nil {
		return nil, fmt.Errorf("%w: malformed JSON envelope", ErrInvalidFrame)
	}
	if env.Version != ProtocolVersion || env.KeyID != c.keyID || env.Dir != expectedDir || env.ChatID != c.chatID {
		return nil, fmt.Errorf("%w: envelope binding mismatch", ErrAuthFailed)
	}

	skew := int64(c.maxSkew.Seconds())
	if skew <= 0 {
		skew = 120
	}
	nowUnix := now.Unix()
	if env.Timestamp <= 0 || env.Timestamp < nowUnix-skew || env.Timestamp > nowUnix+skew {
		return nil, fmt.Errorf("%w: timestamp outside allowed skew", ErrReplay)
	}

	aead, err := c.aeadFor(expectedDir)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("%w: invalid nonce", ErrInvalidFrame)
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ct) < aead.Overhead() {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrInvalidFrame)
	}

	plaintext, err := aead.Open(nil, nonce, ct, buildAAD(env))
	if err != nil {
		return nil, ErrAuthFailed
	}

	// Only record the nonce after GCM verification succeeds so unauthenticated spam
	// cannot pollute or evict the replay table.
	if !c.recordNonce(string(expectedDir)+":"+env.Nonce, now) {
		clear(plaintext)
		return nil, fmt.Errorf("%w: duplicate nonce", ErrReplay)
	}
	return plaintext, nil
}

func (c *Cipher) recordNonce(key string, now time.Time) bool {
	c.replayMu.Lock()
	defer c.replayMu.Unlock()

	// Evict expired entries from the head of the FIFO queue.
	for c.seenOffset < len(c.seenOrder) && !c.seenOrder[c.seenOffset].expires.After(now) {
		old := c.seenOrder[c.seenOffset]
		if exp, ok := c.seen[old.key]; ok && !exp.After(now) {
			delete(c.seen, old.key)
		}
		c.seenOffset++
	}
	if c.seenOffset > 0 && c.seenOffset*2 >= len(c.seenOrder) {
		c.seenOrder = append([]seenEntry(nil), c.seenOrder[c.seenOffset:]...)
		c.seenOffset = 0
	}

	if exp, exists := c.seen[key]; exists && exp.After(now) {
		return false
	}

	// Enforce hard entry cap by dropping the oldest tracked nonce.
	for len(c.seen) >= c.maxSeen && c.seenOffset < len(c.seenOrder) {
		old := c.seenOrder[c.seenOffset]
		c.seenOffset++
		delete(c.seen, old.key)
	}

	expires := now.Add(2 * c.maxSkew)
	c.seen[key] = expires
	c.seenOrder = append(c.seenOrder, seenEntry{key: key, expires: expires})
	return true
}

// IsRelayFrame reports whether text starts with a relay single-frame or chunk prefix.
func IsRelayFrame(text string) bool {
	return strings.HasPrefix(text, FramePrefix) || strings.HasPrefix(text, ChunkPrefix)
}

// SplitFrames returns frame as-is if it fits within MaxFrameBytes, otherwise splits it
// into BSSH1P:<tid>:<idx>/<total>:<slice> frames each <= MaxFrameBytes.
func SplitFrames(frame string) ([]string, error) {
	if len(frame) <= MaxFrameBytes {
		return []string{frame}, nil
	}
	if len(frame) > MaxEnvelopeBytes+len(FramePrefix) {
		return nil, errors.New("relay frame exceeds maximum envelope size")
	}

	var tidBytes [8]byte
	if _, err := rand.Read(tidBytes[:]); err != nil {
		return nil, fmt.Errorf("generate transfer id: %w", err)
	}
	tid := hex.EncodeToString(tidBytes[:])

	// Reserve maximum header budget: "BSSH1P:" (7) + tid (16) + ":" (1) + "32/32" (5) + ":" (1) = 30 bytes.
	const maxHeaderLen = 32
	chunkSize := MaxFrameBytes - maxHeaderLen
	total := (len(frame) + chunkSize - 1) / chunkSize
	if total > MaxChunks {
		return nil, fmt.Errorf("relay frame requires %d chunks (max %d)", total, MaxChunks)
	}

	out := make([]string, 0, total)
	for i := 0; i < total; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(frame) {
			end = len(frame)
		}
		out = append(out, fmt.Sprintf("%s%s:%d/%d:%s", ChunkPrefix, tid, i+1, total, frame[start:end]))
	}
	return out, nil
}

type pendingTransfer struct {
	total     int
	parts     map[int]string
	size      int
	expiresAt time.Time
}

// Reassembler reassembles chunked BSSH1P frames in a bounded, TTL-expiring RAM map.
type Reassembler struct {
	mu      sync.Mutex
	pending map[string]*pendingTransfer
	ttl     time.Duration
}

// NewReassembler constructs a bounded chunk reassembler.
func NewReassembler(ttl time.Duration) *Reassembler {
	if ttl <= 0 {
		ttl = DefaultTransferTTL
	}
	return &Reassembler{
		pending: make(map[string]*pendingTransfer),
		ttl:     ttl,
	}
}

// Push accepts either a complete BSSH1 frame or a BSSH1P chunk frame.
// It returns (completeFrame, true, nil) once all parts are available, or ("", false, nil)
// while awaiting additional chunks.
func (r *Reassembler) Push(text string, now time.Time) (string, bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if strings.HasPrefix(text, FramePrefix) {
		if len(text) > MaxEnvelopeBytes+len(FramePrefix) {
			return "", false, fmt.Errorf("%w: frame too large", ErrInvalidFrame)
		}
		return text, true, nil
	}
	if !strings.HasPrefix(text, ChunkPrefix) {
		return "", false, ErrInvalidFrame
	}

	tid, idx, total, part, err := parseChunk(text)
	if err != nil {
		return "", false, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for k, tr := range r.pending {
		if !tr.expiresAt.After(now) {
			delete(r.pending, k)
		}
	}

	tr, exists := r.pending[tid]
	if !exists {
		if len(r.pending) >= MaxPendingTransfers {
			return "", false, errors.New("too many concurrent chunked relay transfers")
		}
		tr = &pendingTransfer{
			total:     total,
			parts:     make(map[int]string, total),
			expiresAt: now.Add(r.ttl),
		}
		r.pending[tid] = tr
	} else if tr.total != total {
		delete(r.pending, tid)
		return "", false, fmt.Errorf("%w: conflicting chunk total", ErrInvalidFrame)
	}

	if existing, dup := tr.parts[idx]; dup {
		if existing != part {
			delete(r.pending, tid)
			return "", false, fmt.Errorf("%w: conflicting duplicate chunk", ErrInvalidFrame)
		}
	} else {
		if tr.size+len(part) > MaxEnvelopeBytes+len(FramePrefix) {
			delete(r.pending, tid)
			return "", false, fmt.Errorf("%w: reassembled envelope exceeds limit", ErrInvalidFrame)
		}
		tr.parts[idx] = part
		tr.size += len(part)
	}

	if len(tr.parts) < tr.total {
		return "", false, nil
	}

	var b strings.Builder
	b.Grow(tr.size)
	for i := 1; i <= tr.total; i++ {
		chunk, ok := tr.parts[i]
		if !ok {
			delete(r.pending, tid)
			return "", false, fmt.Errorf("%w: missing chunk %d", ErrInvalidFrame, i)
		}
		b.WriteString(chunk)
	}
	delete(r.pending, tid)
	return b.String(), true, nil
}

func parseChunk(text string) (tid string, idx, total int, part string, err error) {
	rest := strings.TrimPrefix(text, ChunkPrefix)
	firstColon := strings.IndexByte(rest, ':')
	if firstColon <= 0 {
		return "", 0, 0, "", fmt.Errorf("%w: missing transfer id", ErrInvalidFrame)
	}
	tid = rest[:firstColon]
	if len(tid) < 8 || len(tid) > 32 || !isHexString(tid) {
		return "", 0, 0, "", fmt.Errorf("%w: invalid transfer id", ErrInvalidFrame)
	}

	rest = rest[firstColon+1:]
	secondColon := strings.IndexByte(rest, ':')
	if secondColon <= 0 {
		return "", 0, 0, "", fmt.Errorf("%w: missing chunk index", ErrInvalidFrame)
	}
	indexSpec := rest[:secondColon]
	part = rest[secondColon+1:]
	if len(part) == 0 || len(text) > MaxFrameBytes {
		return "", 0, 0, "", fmt.Errorf("%w: invalid chunk length", ErrInvalidFrame)
	}

	slash := strings.IndexByte(indexSpec, '/')
	if slash <= 0 || slash == len(indexSpec)-1 {
		return "", 0, 0, "", fmt.Errorf("%w: invalid chunk range", ErrInvalidFrame)
	}
	idx, err = strconv.Atoi(indexSpec[:slash])
	if err != nil {
		return "", 0, 0, "", fmt.Errorf("%w: invalid chunk index", ErrInvalidFrame)
	}
	total, err = strconv.Atoi(indexSpec[slash+1:])
	if err != nil || total < 2 || total > MaxChunks || idx < 1 || idx > total {
		return "", 0, 0, "", fmt.Errorf("%w: chunk index out of range", ErrInvalidFrame)
	}
	return tid, idx, total, part, nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}
