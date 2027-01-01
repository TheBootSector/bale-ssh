package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAPIBase       = "https://tapi.bale.ai"
	DefaultUpdateMode    = "polling"
	DefaultListenAddr    = ":8443"
	DefaultMaxPerUser    = 2
	DefaultMaxTotal      = 100
	DefaultIdleTimeout   = 15 * time.Minute
	DefaultConnectTimout = 15 * time.Second
	DefaultCmdTimeout    = 60 * time.Second
	DefaultMaxOutput     = 1 << 20  // 1 MiB
	DefaultMaxUpload     = 20 << 20 // 20 MiB
	DefaultMaxDownload   = 20 << 20 // 20 MiB
	DefaultMaxKeyUpload  = 64 << 10 // 64 KiB
	DefaultEditDebounce  = 1200 * time.Millisecond
	DefaultGlobalRate    = 20.0
	DefaultPerUserRate   = 1.0
	DefaultPerUserBurst  = 3
	MinEditDebounce      = 1200 * time.Millisecond
)

// Config holds runtime configuration for the bale-ssh gateway.
type Config struct {
	BotToken          string
	APIBase           string
	UpdateMode        string // "polling" or "webhook"
	WebhookBaseURL    string
	WebhookListenAddr string
	WebhookPath       string
	ProxyURL          string
	AllowPrivateLAN   bool
	AllowedUserIDs    map[int64]struct{}
	MaxSessionsUser   int
	MaxTotalSessions  int
	IdleTimeout       time.Duration
	ConnectTimeout    time.Duration
	CmdTimeout        time.Duration
	MaxOutputBytes    int
	MaxUploadBytes    int64
	MaxDownloadBytes  int64
	MaxKeyUploadBytes int64
	EditDebounce      time.Duration
	GlobalRatePerSec  float64
	PerUserRatePerSec float64
	PerUserBurst      int
	KnownHostsFile    string
	ForceIPv4         bool
}

// Load loads an optional .env file (without overriding existing environment variables),
// reads configuration from the environment, and validates invariants.
func Load() (*Config, error) {
	fileEnv, err := readDotEnv(".env")
	if err != nil {
		return nil, err
	}
	return LoadFrom(func(key string) (string, bool) {
		if v, ok := os.LookupEnv(key); ok {
			return v, true
		}
		v, ok := fileEnv[key]
		return v, ok
	})
}

func readDotEnv(filename string) (map[string]string, error) {
	data, err := os.ReadFile(filepath.Clean(filename))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", filename, err)
	}
	return parseDotEnv(string(data)), nil
}

func parseDotEnv(content string) map[string]string {
	content = strings.TrimPrefix(content, "\ufeff")
	out := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 1 && (val[0] == '"' || val[0] == '\'') {
			val = parseQuotedDotEnvValue(val)
		} else if idx := strings.Index(val, " #"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		} else if idx := strings.Index(val, "\t#"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

func parseQuotedDotEnvValue(val string) string {
	quote := val[0]
	var b strings.Builder
	for i := 1; i < len(val); i++ {
		ch := val[i]
		if quote == '"' && ch == '\\' && i+1 < len(val) {
			i++
			switch val[i] {
			case '"', '\\':
				b.WriteByte(val[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(val[i])
			}
			continue
		}
		if ch == quote {
			rest := strings.TrimSpace(val[i+1:])
			if rest == "" || strings.HasPrefix(rest, "#") {
				return b.String()
			}
			return val
		}
		b.WriteByte(ch)
	}
	return val
}

// LoadFrom reads configuration using the provided lookup function (useful for tests).
func LoadFrom(lookup func(string) (string, bool)) (*Config, error) {
	get := func(key, fallback string) string {
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return fallback
	}

	token := get("BALE_BOT_TOKEN", "")
	if token == "" {
		return nil, errors.New("BALE_BOT_TOKEN is required")
	}

	apiBase := strings.TrimRight(get("BALE_API_BASE", DefaultAPIBase), "/")
	u, err := url.Parse(apiBase)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid BALE_API_BASE: %q", apiBase)
	}

	mode := strings.ToLower(get("UPDATE_MODE", DefaultUpdateMode))
	if mode != "polling" && mode != "webhook" {
		return nil, fmt.Errorf("invalid UPDATE_MODE %q: must be polling or webhook", mode)
	}

	cfg := &Config{
		BotToken:          token,
		APIBase:           apiBase,
		UpdateMode:        mode,
		WebhookBaseURL:    strings.TrimRight(get("WEBHOOK_BASE_URL", ""), "/"),
		WebhookListenAddr: get("WEBHOOK_LISTEN_ADDR", DefaultListenAddr),
		WebhookPath:       get("WEBHOOK_PATH", ""),
		ProxyURL:          get("PROXY_URL", ""),
		AllowPrivateLAN:   false,
		AllowedUserIDs:    make(map[int64]struct{}),
		MaxSessionsUser:   DefaultMaxPerUser,
		MaxTotalSessions:  DefaultMaxTotal,
		IdleTimeout:       DefaultIdleTimeout,
		ConnectTimeout:    DefaultConnectTimout,
		CmdTimeout:        DefaultCmdTimeout,
		MaxOutputBytes:    DefaultMaxOutput,
		MaxUploadBytes:    DefaultMaxUpload,
		MaxDownloadBytes:  DefaultMaxDownload,
		MaxKeyUploadBytes: DefaultMaxKeyUpload,
		EditDebounce:      DefaultEditDebounce,
		GlobalRatePerSec:  DefaultGlobalRate,
		PerUserRatePerSec: DefaultPerUserRate,
		PerUserBurst:      DefaultPerUserBurst,
		KnownHostsFile:    get("KNOWN_HOSTS_FILE", ""),
		ForceIPv4:         true,
	}

	if cfg.ProxyURL != "" {
		pu, err := url.Parse(cfg.ProxyURL)
		if err != nil || pu.Host == "" {
			return nil, errors.New("invalid PROXY_URL")
		}
		switch strings.ToLower(pu.Scheme) {
		case "socks5", "socks5h", "http", "https":
		default:
			return nil, fmt.Errorf("unsupported PROXY_URL scheme %q", pu.Scheme)
		}
	}

	if v := get("ALLOW_PRIVATE_LAN", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ALLOW_PRIVATE_LAN: %w", err)
		}
		cfg.AllowPrivateLAN = b
	}

	if v := get("FORCE_IPV4", ""); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid FORCE_IPV4: %w", err)
		}
		cfg.ForceIPv4 = b
	}

	if rawIDs := get("ALLOWED_USER_IDS", ""); rawIDs != "" {
		for _, part := range strings.Split(rawIDs, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				return nil, fmt.Errorf("invalid ALLOWED_USER_IDS entry %q", part)
			}
			cfg.AllowedUserIDs[id] = struct{}{}
		}
	}

	if v, err := parsePosInt(get("MAX_SESSIONS_PER_USER", ""), DefaultMaxPerUser, "MAX_SESSIONS_PER_USER"); err != nil {
		return nil, err
	} else {
		cfg.MaxSessionsUser = v
	}
	if v, err := parsePosInt(get("MAX_TOTAL_SESSIONS", ""), DefaultMaxTotal, "MAX_TOTAL_SESSIONS"); err != nil {
		return nil, err
	} else {
		cfg.MaxTotalSessions = v
	}
	if v, err := parsePosInt(get("MAX_OUTPUT_BYTES", ""), DefaultMaxOutput, "MAX_OUTPUT_BYTES"); err != nil {
		return nil, err
	} else {
		cfg.MaxOutputBytes = v
	}
	if v, err := parsePosInt64(get("MAX_UPLOAD_BYTES", ""), DefaultMaxUpload, "MAX_UPLOAD_BYTES"); err != nil {
		return nil, err
	} else {
		cfg.MaxUploadBytes = v
	}
	if v, err := parsePosInt64(get("MAX_DOWNLOAD_BYTES", ""), DefaultMaxDownload, "MAX_DOWNLOAD_BYTES"); err != nil {
		return nil, err
	} else {
		cfg.MaxDownloadBytes = v
	}
	if v, err := parsePosInt64(get("MAX_KEY_UPLOAD_BYTES", ""), DefaultMaxKeyUpload, "MAX_KEY_UPLOAD_BYTES"); err != nil {
		return nil, err
	} else {
		cfg.MaxKeyUploadBytes = v
	}
	if v, err := parseDuration(get("IDLE_TIMEOUT", ""), DefaultIdleTimeout, "IDLE_TIMEOUT"); err != nil {
		return nil, err
	} else {
		cfg.IdleTimeout = v
	}
	if v, err := parseDuration(get("CONNECT_TIMEOUT", ""), DefaultConnectTimout, "CONNECT_TIMEOUT"); err != nil {
		return nil, err
	} else {
		cfg.ConnectTimeout = v
	}
	if v, err := parseDuration(get("CMD_TIMEOUT", ""), DefaultCmdTimeout, "CMD_TIMEOUT"); err != nil {
		return nil, err
	} else {
		cfg.CmdTimeout = v
	}
	if v, err := parseDuration(get("EDIT_DEBOUNCE", ""), DefaultEditDebounce, "EDIT_DEBOUNCE"); err != nil {
		return nil, err
	} else {
		if v < MinEditDebounce {
			v = MinEditDebounce
		}
		cfg.EditDebounce = v
	}
	if v, err := parsePosFloat(get("GLOBAL_RATE_PER_SEC", ""), DefaultGlobalRate, "GLOBAL_RATE_PER_SEC"); err != nil {
		return nil, err
	} else {
		cfg.GlobalRatePerSec = v
	}
	if v, err := parsePosFloat(get("PER_USER_RATE_PER_SEC", ""), DefaultPerUserRate, "PER_USER_RATE_PER_SEC"); err != nil {
		return nil, err
	} else {
		cfg.PerUserRatePerSec = v
	}
	if v, err := parsePosInt(get("PER_USER_BURST", ""), DefaultPerUserBurst, "PER_USER_BURST"); err != nil {
		return nil, err
	} else {
		cfg.PerUserBurst = v
	}

	if cfg.UpdateMode == "webhook" {
		wu, err := url.Parse(cfg.WebhookBaseURL)
		if err != nil || wu.Scheme != "https" || wu.Host == "" || wu.RawQuery != "" || wu.Fragment != "" {
			return nil, errors.New("WEBHOOK_BASE_URL must be a valid https:// URL without query/fragment when UPDATE_MODE=webhook")
		}
		if cfg.WebhookPath == "" {
			p, err := GenerateWebhookPath()
			if err != nil {
				return nil, err
			}
			cfg.WebhookPath = p
		}
		if !strings.HasPrefix(cfg.WebhookPath, "/") {
			cfg.WebhookPath = "/" + cfg.WebhookPath
		}
		if len(cfg.WebhookPath) < 24 {
			return nil, errors.New("WEBHOOK_PATH must be at least 24 characters of high-entropy randomness")
		}
		if strings.ContainsAny(cfg.WebhookPath, "?# \t\r\n\\") || strings.Contains(cfg.WebhookPath, "..") {
			return nil, errors.New("WEBHOOK_PATH contains disallowed characters")
		}
		unescapedPath, err := url.PathUnescape(cfg.WebhookPath)
		if err != nil {
			return nil, errors.New("WEBHOOK_PATH contains invalid percent-encoding")
		}
		if strings.ContainsAny(unescapedPath, "?# \t\r\n\\") || strings.Contains(unescapedPath, "..") || strings.ContainsRune(unescapedPath, 0) {
			return nil, errors.New("WEBHOOK_PATH contains disallowed characters")
		}
		if strings.Contains(cfg.WebhookPath, cfg.BotToken) || strings.Contains(unescapedPath, cfg.BotToken) {
			return nil, errors.New("WEBHOOK_PATH must not contain BALE_BOT_TOKEN")
		}
	}

	return cfg, nil
}

// IsUserAllowed returns true when no allowlist is configured or userID is listed.
func (c *Config) IsUserAllowed(userID int64) bool {
	if len(c.AllowedUserIDs) == 0 {
		return true
	}
	_, ok := c.AllowedUserIDs[userID]
	return ok
}

// GenerateWebhookPath returns a random high-entropy path with 256 bits of entropy.
func GenerateWebhookPath() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate webhook path: %w", err)
	}
	return "/wh/" + hex.EncodeToString(buf[:]), nil
}

func parsePosInt(raw string, fallback int, name string) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid %s: must be a positive integer", name)
	}
	return v, nil
}

func parsePosInt64(raw string, fallback int64, name string) (int64, error) {
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid %s: must be a positive integer", name)
	}
	return v, nil
}

func parsePosFloat(raw string, fallback float64, name string) (float64, error) {
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0, fmt.Errorf("invalid %s: must be a positive finite number", name)
	}
	return v, nil
}

func parseDuration(raw string, fallback time.Duration, name string) (time.Duration, error) {
	if raw == "" {
		return fallback, nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid %s: must be a positive Go duration", name)
	}
	return v, nil
}
