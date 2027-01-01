package miniapp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func signTestInitData(botToken string, fields map[string]string) string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	q := url.Values{}
	for _, k := range keys {
		lines = append(lines, k+"="+fields[k])
		q.Set(k, fields[k])
	}
	secret := hmac.New(sha256.New, []byte("WebAppData"))
	secret.Write([]byte(botToken))
	check := hmac.New(sha256.New, secret.Sum(nil))
	check.Write([]byte(strings.Join(lines, "\n")))
	q.Set("hash", hex.EncodeToString(check.Sum(nil)))
	return q.Encode()
}

func TestValidateInitDataValidAndInt64(t *testing.T) {
	now := time.Unix(1700000500, 0)
	token := "999999:SUPER_SECRET_BOT_TOKEN"
	raw := signTestInitData(token, map[string]string{
		"auth_date":   strconv.FormatInt(now.Add(-30*time.Second).Unix(), 10),
		"query_id":    "AAE123",
		"start_param": "sid_1",
		"user":        `{"id":9000000000123,"first_name":"Ali","username":"ali_dev"}`,
	})

	parsed, err := ValidateInitData(raw, token, 5*time.Minute, now)
	if err != nil {
		t.Fatalf("ValidateInitData failed: %v", err)
	}
	if parsed.User.ID != 9000000000123 || parsed.User.Username != "ali_dev" || parsed.StartParam != "sid_1" {
		t.Fatalf("unexpected parsed initData: %+v", parsed)
	}
}

func TestValidateInitDataRejections(t *testing.T) {
	now := time.Unix(1700000500, 0)
	token := "999999:SUPER_SECRET_BOT_TOKEN"
	valid := signTestInitData(token, map[string]string{
		"auth_date": strconv.FormatInt(now.Unix(), 10),
		"user":      `{"id":42}`,
	})

	// Wrong token must fail without leaking token.
	if _, err := ValidateInitData(valid, "other-token", 5*time.Minute, now); !errors.Is(err, ErrInvalidInitData) || strings.Contains(err.Error(), "other-token") {
		t.Fatalf("expected ErrInvalidInitData without token leak, got %v", err)
	}

	// Tampered field.
	tampered := strings.Replace(valid, "42", "43", 1)
	if _, err := ValidateInitData(tampered, token, 5*time.Minute, now); !errors.Is(err, ErrInvalidInitData) {
		t.Fatalf("expected ErrInvalidInitData for tampered user, got %v", err)
	}

	// Duplicate query key.
	if _, err := ValidateInitData(valid+"&user=%7B%22id%22%3A1%7D", token, 5*time.Minute, now); !errors.Is(err, ErrInvalidInitData) {
		t.Fatalf("expected ErrInvalidInitData for duplicate key, got %v", err)
	}

	// Expired auth_date.
	expired := signTestInitData(token, map[string]string{
		"auth_date": strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10),
		"user":      `{"id":42}`,
	})
	if _, err := ValidateInitData(expired, token, 5*time.Minute, now); !errors.Is(err, ErrExpiredInitData) {
		t.Fatalf("expected ErrExpiredInitData, got %v", err)
	}

	// Future auth_date beyond skew.
	future := signTestInitData(token, map[string]string{
		"auth_date": strconv.FormatInt(now.Add(5*time.Minute).Unix(), 10),
		"user":      `{"id":42}`,
	})
	if _, err := ValidateInitData(future, token, 5*time.Minute, now); !errors.Is(err, ErrExpiredInitData) {
		t.Fatalf("expected ErrExpiredInitData for future date, got %v", err)
	}
}
