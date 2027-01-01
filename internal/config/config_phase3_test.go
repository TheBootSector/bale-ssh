package config

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestPhase3MiniAppConfig(t *testing.T) {
	base := map[string]string{
		"BALE_BOT_TOKEN":    "123:ABC",
		"MINIAPP_ENABLED":   "true",
		"MINIAPP_URL":       "https://bot.example.com/terminal/",
		"MINIAPP_BASE_PATH": "terminal/",
	}
	cfg, err := LoadFrom(func(k string) (string, bool) {
		v, ok := base[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("LoadFrom failed: %v", err)
	}
	if !cfg.MiniAppEnabled || cfg.MiniAppBasePath != "/terminal" {
		t.Fatalf("unexpected MiniApp config: enabled=%v basePath=%q", cfg.MiniAppEnabled, cfg.MiniAppBasePath)
	}
	if cfg.MiniAppURL != "https://bot.example.com/terminal" {
		t.Fatalf("expected trimmed MiniAppURL, got %q", cfg.MiniAppURL)
	}
	if cfg.MiniAppInitDataMaxAge != 15*time.Minute || cfg.MiniAppMaxPTYPerUser != 1 {
		t.Fatalf("unexpected MiniApp defaults")
	}

	// Reject non-HTTPS, query string, and path traversal.
	badCases := []map[string]string{
		{"BALE_BOT_TOKEN": "123:ABC", "MINIAPP_ENABLED": "true"},
		{"BALE_BOT_TOKEN": "123:ABC", "MINIAPP_ENABLED": "true", "MINIAPP_URL": "http://bot.example.com/terminal"},
		{"BALE_BOT_TOKEN": "123:ABC", "MINIAPP_ENABLED": "true", "MINIAPP_URL": "https://bot.example.com/terminal?x=1"},
		{"BALE_BOT_TOKEN": "123:ABC", "MINIAPP_ENABLED": "true", "MINIAPP_URL": "https://bot.example.com/terminal", "MINIAPP_BASE_PATH": "/../etc"},
	}
	for i, tc := range badCases {
		if _, err := LoadFrom(func(k string) (string, bool) {
			v, ok := tc[k]
			return v, ok
		}); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestPhase3RelayConfigAndWipe(t *testing.T) {
	psk := bytes.Repeat([]byte{0x42}, 32)
	env := map[string]string{
		"BALE_BOT_TOKEN":      "123:ABC",
		"ALLOWED_USER_IDS":    "90000000001",
		"RELAY_ENABLED":       "true",
		"RELAY_PSK_BASE64":    base64.StdEncoding.EncodeToString(psk),
		"RELAY_KEY_ID":        "k2",
		"RELAY_CHAT_ID":       "-100555666777",
		"RELAY_OWNER_USER_ID": "90000000001",
	}
	cfg, err := LoadFrom(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("LoadFrom failed: %v", err)
	}
	if !cfg.RelayEnabled || cfg.RelayAllowExec {
		t.Fatalf("expected RelayEnabled=true and RelayAllowExec=false by default")
	}
	if !bytes.Equal(cfg.RelayPSK, psk) {
		t.Fatalf("decoded PSK mismatch")
	}
	cfg.WipeSecrets()
	if cfg.RelayPSK != nil {
		t.Fatalf("expected RelayPSK cleared after WipeSecrets")
	}

	// Raw base64 without padding must also decode cleanly.
	env["RELAY_PSK_BASE64"] = base64.RawStdEncoding.EncodeToString(psk)
	cfg2, err := LoadFrom(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("raw base64 PSK rejected: %v", err)
	}
	cfg2.WipeSecrets()

	// Reject short PSK, bad key ID, zero chat ID, owner outside allowlist.
	bad := []struct {
		key string
		val string
		msg string
	}{
		{"RELAY_PSK_BASE64", base64.StdEncoding.EncodeToString([]byte("short")), "32 bytes"},
		{"RELAY_KEY_ID", "bad|id", "RELAY_KEY_ID"},
		{"RELAY_CHAT_ID", "0", "RELAY_CHAT_ID"},
		{"RELAY_OWNER_USER_ID", "42", "ALLOWED_USER_IDS"},
	}
	for _, tc := range bad {
		copyEnv := make(map[string]string, len(env))
		for k, v := range env {
			copyEnv[k] = v
		}
		copyEnv[tc.key] = tc.val
		_, err := LoadFrom(func(k string) (string, bool) {
			v, ok := copyEnv[k]
			return v, ok
		})
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Fatalf("expected error containing %q for %s=%q, got %v", tc.msg, tc.key, tc.val, err)
		}
	}
}
