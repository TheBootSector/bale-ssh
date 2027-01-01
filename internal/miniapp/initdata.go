package miniapp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxInitDataBytes caps raw initData length to guard against oversized auth payloads.
	MaxInitDataBytes = 16 << 10
	maxFutureSkew    = 60 * time.Second
)

var (
	// ErrInvalidInitData is returned when initData fails structure or HMAC verification.
	ErrInvalidInitData = errors.New("invalid initData")
	// ErrExpiredInitData is returned when auth_date is stale or excessively far in the future.
	ErrExpiredInitData = errors.New("initData expired")
)

// InitDataUser holds the verified Bale user identity extracted from initData.
// ID is int64 because Bale user IDs can exceed 32-bit integers.
type InitDataUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
}

// InitData holds the verified fields extracted from Bale.WebApp.initData.
type InitData struct {
	User         InitDataUser
	AuthDate     time.Time
	QueryID      string
	StartParam   string
	ChatInstance string
	ChatType     string
}

// ValidateInitData verifies Bale.WebApp.initData using HMAC-SHA256:
//
//	secret_key = HMAC-SHA256(key="WebAppData", msg=botToken)
//	expected   = HMAC-SHA256(key=secret_key, msg=sorted_key_value_lines)
//
// It uses constant-time comparison, rejects duplicate query keys, enforces auth_date
// freshness against maxAge, and never leaks botToken or hash values in errors.
func ValidateInitData(raw, botToken string, maxAge time.Duration, now time.Time) (*InitData, error) {
	if botToken == "" {
		return nil, errors.New("bot token is required for initData verification")
	}
	if raw == "" || len(raw) > MaxInitDataBytes {
		return nil, fmt.Errorf("%w: empty or oversized payload", ErrInvalidInitData)
	}
	if maxAge <= 0 {
		maxAge = 15 * time.Minute
	}
	if now.IsZero() {
		now = time.Now()
	}

	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed query string", ErrInvalidInitData)
	}

	// Reject duplicate keys to prevent parameter pollution ambiguity.
	for k, v := range values {
		if len(v) != 1 {
			return nil, fmt.Errorf("%w: duplicate key %q", ErrInvalidInitData, k)
		}
	}

	hashHex := values.Get("hash")
	if len(hashHex) != sha256.Size*2 {
		return nil, fmt.Errorf("%w: missing or malformed hash", ErrInvalidInitData)
	}
	gotHash, err := hex.DecodeString(hashHex)
	if err != nil || len(gotHash) != sha256.Size {
		return nil, fmt.Errorf("%w: invalid hash encoding", ErrInvalidInitData)
	}

	keys := make([]string, 0, len(values))
	for k := range values {
		if k == "hash" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(values.Get(k))
	}

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	secretMAC.Write([]byte(botToken))
	secretKey := secretMAC.Sum(nil)

	checkMAC := hmac.New(sha256.New, secretKey)
	checkMAC.Write([]byte(b.String()))
	expectedHash := checkMAC.Sum(nil)
	clear(secretKey)

	if !hmac.Equal(gotHash, expectedHash) {
		return nil, fmt.Errorf("%w: signature mismatch", ErrInvalidInitData)
	}

	rawAuthDate := values.Get("auth_date")
	if rawAuthDate == "" {
		return nil, fmt.Errorf("%w: missing auth_date", ErrInvalidInitData)
	}
	authUnix, err := strconv.ParseInt(rawAuthDate, 10, 64)
	if err != nil || authUnix <= 0 {
		return nil, fmt.Errorf("%w: invalid auth_date", ErrInvalidInitData)
	}
	authDate := time.Unix(authUnix, 0)
	if authDate.After(now.Add(maxFutureSkew)) {
		return nil, fmt.Errorf("%w: auth_date is in the future", ErrExpiredInitData)
	}
	if now.Sub(authDate) > maxAge {
		return nil, fmt.Errorf("%w: auth_date older than %s", ErrExpiredInitData, maxAge)
	}

	rawUser := values.Get("user")
	if rawUser == "" {
		return nil, fmt.Errorf("%w: missing user", ErrInvalidInitData)
	}
	var user InitDataUser
	if err := json.Unmarshal([]byte(rawUser), &user); err != nil || user.ID <= 0 {
		return nil, fmt.Errorf("%w: invalid user payload", ErrInvalidInitData)
	}

	return &InitData{
		User:         user,
		AuthDate:     authDate,
		QueryID:      values.Get("query_id"),
		StartParam:   values.Get("start_param"),
		ChatInstance: values.Get("chat_instance"),
		ChatType:     values.Get("chat_type"),
	}, nil
}
