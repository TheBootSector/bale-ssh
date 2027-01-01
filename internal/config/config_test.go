package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN": "123456:TESTTOKEN_abcdefghijklmnopqrstuvwxyz",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.APIBase != DefaultAPIBase {
		t.Fatalf("APIBase = %q", cfg.APIBase)
	}
	if cfg.UpdateMode != "polling" {
		t.Fatalf("UpdateMode = %q", cfg.UpdateMode)
	}
	if cfg.AllowPrivateLAN {
		t.Fatalf("AllowPrivateLAN must default to false")
	}
	if cfg.EditDebounce < MinEditDebounce {
		t.Fatalf("EditDebounce = %v < %v", cfg.EditDebounce, MinEditDebounce)
	}
	if !cfg.ForceIPv4 {
		t.Fatalf("ForceIPv4 must default to true")
	}
}

func TestLoadClampsEditDebounce(t *testing.T) {
	cfg, err := LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN": "123456:TESTTOKEN_abcdefghijklmnopqrstuvwxyz",
		"EDIT_DEBOUNCE":  "100ms",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.EditDebounce != MinEditDebounce {
		t.Fatalf("expected EditDebounce clamped to %v, got %v", MinEditDebounce, cfg.EditDebounce)
	}
}

func TestLoadWebhookSecurity(t *testing.T) {
	tok := "123456:SECRET_BOT_TOKEN_1234567890abcdef"
	cfg, err := LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN":   tok,
		"UPDATE_MODE":      "webhook",
		"WEBHOOK_BASE_URL": "https://bot.example.com",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(cfg.WebhookPath, "/wh/") || len(cfg.WebhookPath) < 60 {
		t.Fatalf("expected high-entropy webhook path, got %q", cfg.WebhookPath)
	}
	if strings.Contains(cfg.WebhookPath, tok) {
		t.Fatalf("webhook path must not contain bot token")
	}

	_, err = LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN":   tok,
		"UPDATE_MODE":      "webhook",
		"WEBHOOK_BASE_URL": "https://bot.example.com",
		"WEBHOOK_PATH":     "/hook/" + tok,
	}))
	if err == nil {
		t.Fatalf("expected error when WEBHOOK_PATH contains bot token")
	}

	_, err = LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN":   tok,
		"UPDATE_MODE":      "webhook",
		"WEBHOOK_BASE_URL": "http://bot.example.com",
	}))
	if err == nil {
		t.Fatalf("expected error when WEBHOOK_BASE_URL is not https")
	}
}

func TestLoadAllowedUserIDsInt64(t *testing.T) {
	cfg, err := LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN":   "123456:TESTTOKEN_abcdefghijklmnopqrstuvwxyz",
		"ALLOWED_USER_IDS": "9223372036854775800, 42",
		"IDLE_TIMEOUT":     "10m",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.IsUserAllowed(9223372036854775800) || !cfg.IsUserAllowed(42) || cfg.IsUserAllowed(99) {
		t.Fatalf("unexpected allowlist behavior")
	}
	if cfg.IdleTimeout != 10*time.Minute {
		t.Fatalf("IdleTimeout = %v", cfg.IdleTimeout)
	}
}

func TestLoadRejectsMissingTokenAndBadProxy(t *testing.T) {
	if _, err := LoadFrom(envMap(map[string]string{})); err == nil {
		t.Fatalf("expected error for missing token")
	}
	if _, err := LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN": "123456:TESTTOKEN_abcdefghijklmnopqrstuvwxyz",
		"PROXY_URL":      "ftp://127.0.0.1:21",
	})); err == nil {
		t.Fatalf("expected error for unsupported proxy scheme")
	}
}

func TestParseDotEnvAndFloatValidation(t *testing.T) {
	parsed := parseDotEnv("# comment\r\n" +
		"export BALE_BOT_TOKEN=\"123:abc\\\"def\\\\ghi\"\r\n" +
		"SINGLE='val # keep'\r\n" +
		"PLAIN=hello # inline comment\r\n" +
		"BADLINE\r\n" +
		"EMPTY=\r\n")
	if parsed["BALE_BOT_TOKEN"] != `123:abc"def\ghi` {
		t.Fatalf("unexpected token: %q", parsed["BALE_BOT_TOKEN"])
	}
	if parsed["SINGLE"] != "val # keep" {
		t.Fatalf("unexpected single-quoted value: %q", parsed["SINGLE"])
	}
	if parsed["PLAIN"] != "hello" {
		t.Fatalf("unexpected plain value: %q", parsed["PLAIN"])
	}
	if _, ok := parsed["BADLINE"]; ok {
		t.Fatalf("malformed line should be ignored")
	}
	if parsed["EMPTY"] != "" {
		t.Fatalf("expected empty value, got %q", parsed["EMPTY"])
	}

	for _, bad := range []string{"NaN", "+Inf", "-Inf", "0", "-1"} {
		if _, err := LoadFrom(envMap(map[string]string{
			"BALE_BOT_TOKEN":      "123456:TESTTOKEN_abcdefghijklmnopqrstuvwxyz",
			"GLOBAL_RATE_PER_SEC": bad,
		})); err == nil {
			t.Fatalf("expected error for GLOBAL_RATE_PER_SEC=%q", bad)
		}
	}

	bomParsed := parseDotEnv("\ufeffQUOTED=\"val # inside\" # trailing comment\nSINGLE='s # keep' # comment\nUNQUOTED=a#b # real comment\n")
	if bomParsed["QUOTED"] != "val # inside" {
		t.Fatalf("QUOTED = %q", bomParsed["QUOTED"])
	}
	if bomParsed["SINGLE"] != "s # keep" {
		t.Fatalf("SINGLE = %q", bomParsed["SINGLE"])
	}
	if bomParsed["UNQUOTED"] != "a#b" {
		t.Fatalf("UNQUOTED = %q", bomParsed["UNQUOTED"])
	}

	tok := "123456:SECRET_TOKEN_1234567890"
	badPaths := []string{
		"/wh/abcdefghijklmnopqrstuvwxyz?x=1",
		"/wh/abcdefghijklmnopqrstuvwxyz#frag",
		"/wh/../abcdefghijklmnopqrstuvwxyz",
		"/wh/abcdefghijklmnopqrstuvwxyz%20extra",
		"/wh/123456%3ASECRET_TOKEN_1234567890",
	}
	for _, wp := range badPaths {
		if _, err := LoadFrom(envMap(map[string]string{
			"BALE_BOT_TOKEN":   tok,
			"UPDATE_MODE":      "webhook",
			"WEBHOOK_BASE_URL": "https://bot.example.com",
			"WEBHOOK_PATH":     wp,
		})); err == nil {
			t.Fatalf("expected error for WEBHOOK_PATH=%q", wp)
		}
	}
	if _, err := LoadFrom(envMap(map[string]string{
		"BALE_BOT_TOKEN":   tok,
		"UPDATE_MODE":      "webhook",
		"WEBHOOK_BASE_URL": "https://bot.example.com?foo=bar",
	})); err == nil {
		t.Fatalf("expected error for WEBHOOK_BASE_URL with query")
	}

	// Verify readDotEnv handles missing files and parses real files on disk.
	dir := t.TempDir()
	if m, err := readDotEnv(filepath.Join(dir, "missing.env")); err != nil || m != nil {
		t.Fatalf("expected (nil, nil) for missing .env, got %v, %v", m, err)
	}
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("\ufeffBALE_BOT_TOKEN=\"123:FILE_TOK\"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	m, err := readDotEnv(envPath)
	if err != nil || m["BALE_BOT_TOKEN"] != "123:FILE_TOK" {
		t.Fatalf("readDotEnv failed: m=%v err=%v", m, err)
	}
}
