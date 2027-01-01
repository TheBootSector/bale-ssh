package redact

import (
	"path"
	"regexp"
	"strings"
)

const placeholder = "[REDACTED]"

// All expressions use Go's RE2 engine, guaranteeing linear-time matching (no ReDoS).
var (
	ansiOSCRe    = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiCSIRe    = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiSingleRe = regexp.MustCompile(`\x1b[@-Z\\-_]`)

	// Closed and unclosed (truncated) PEM/PGP private key blocks.
	pemClosedRe   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemUnclosedRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*$`)

	// Common cloud, VCS, SaaS, AI, and messaging tokens.
	awsAccessKeyRe = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)
	awsSecretRe    = regexp.MustCompile(`(?i)\b(aws_secret_access_key|aws_session_token)([ \t]*[:=][ \t]*)(?:'[^']*'|"[^"]*"|[^\s'",;]+)`)
	githubTokenRe  = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`)
	gitlabTokenRe  = regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`)
	slackTokenRe   = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`)
	googleKeyRe    = regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)
	skTokenRe      = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b|\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b`)
	botTokenRe     = regexp.MustCompile(`\b\d{6,12}:[A-Za-z0-9_\-]{30,50}\b`)
	jwtRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)

	// HTTP Authorization header credentials.
	authHeaderRe = regexp.MustCompile(`(?i)\b(authorization[ \t]*:[ \t]*(?:bearer|basic|token)[ \t]+)([^\s'",;]+)`)

	// Database / broker / transfer / HTTP URLs with embedded credentials.
	urlCredsRe     = regexp.MustCompile(`(?i)\b((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|ftp|sftp)://[^:/@\s]+:)([^@\s]+)(@)`)
	httpURLCredsRe = regexp.MustCompile(`(?i)\b((?:https?|smtps?|ldaps?)://[^:/@\s]+:)([^/@\s]+)(@)`)

	// .env / config key-value assignments containing sensitive key names.
	envSecretRe = regexp.MustCompile(`(?im)^([ \t]*(?:export[ \t]+)?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_SECRET|AUTH_KEY|DB_PASS|CREDENTIALS?)[A-Za-z0-9_]*[ \t]*[:=][ \t]*)([^\r\n#]+)`)
)

// StripANSI removes ANSI escape sequences and normalizes CRLF line endings.
func StripANSI(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = ansiOSCRe.ReplaceAllString(s, "")
	s = ansiCSIRe.ReplaceAllString(s, "")
	s = ansiSingleRe.ReplaceAllString(s, "")
	// Strip bare CR overwrite artifacts from progress bars.
	if strings.ContainsRune(s, '\r') {
		lines := strings.Split(s, "\n")
		for i, line := range lines {
			if idx := strings.LastIndexByte(line, '\r'); idx >= 0 {
				lines[i] = line[idx+1:]
			}
		}
		s = strings.Join(lines, "\n")
	}
	return s
}

// Redact masks known credential patterns, private keys, JWTs, tokens, and .env secrets.
func Redact(s string) string {
	if s == "" {
		return ""
	}
	s = pemClosedRe.ReplaceAllString(s, "-----BEGIN PRIVATE KEY-----\n"+placeholder+"\n-----END PRIVATE KEY-----")
	s = pemUnclosedRe.ReplaceAllString(s, "-----BEGIN PRIVATE KEY-----\n"+placeholder)
	s = urlCredsRe.ReplaceAllString(s, "${1}"+placeholder+"${3}")
	s = httpURLCredsRe.ReplaceAllString(s, "${1}"+placeholder+"${3}")
	s = authHeaderRe.ReplaceAllString(s, "${1}"+placeholder)
	s = awsSecretRe.ReplaceAllString(s, "${1}${2}"+placeholder)
	s = awsAccessKeyRe.ReplaceAllString(s, placeholder)
	s = githubTokenRe.ReplaceAllString(s, placeholder)
	s = gitlabTokenRe.ReplaceAllString(s, placeholder)
	s = slackTokenRe.ReplaceAllString(s, placeholder)
	s = googleKeyRe.ReplaceAllString(s, placeholder)
	s = skTokenRe.ReplaceAllString(s, placeholder)
	s = botTokenRe.ReplaceAllString(s, placeholder)
	s = jwtRe.ReplaceAllString(s, placeholder)
	s = envSecretRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := envSecretRe.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		val := strings.TrimSpace(parts[2])
		if val == "" || val == `""` || val == `''` || val == placeholder {
			return match
		}
		return parts[1] + placeholder
	})
	return s
}

// RedactEnvFile aggressively redacts all non-empty KEY=VALUE assignments in .env files.
var anyEnvKVRe = regexp.MustCompile(`(?m)^([ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)([^\r\n#]+)`)

// RedactEnvContent masks every assigned value in a .env-style file, preserving keys.
func RedactEnvContent(s string) string {
	s = Redact(s)
	return anyEnvKVRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := anyEnvKVRe.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		val := strings.TrimSpace(parts[2])
		if val == "" || val == `""` || val == `''` || val == placeholder {
			return match
		}
		return parts[1] + placeholder
	})
}

// Sanitize strips ANSI sequences and redacts secrets before sending text to Bale.
func Sanitize(s string) string {
	return Redact(StripANSI(s))
}

// IsEnvFilename reports whether a file path looks like a dotenv file.
func IsEnvFilename(p string) bool {
	base := strings.ToLower(path.Base(p))
	return base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env")
}

// IsPrivateKeyFilename reports whether a file path looks like a private key, keystore, or credential file.
func IsPrivateKeyFilename(p string) bool {
	base := strings.ToLower(path.Base(p))
	switch base {
	case "id_rsa", "id_ed25519", "id_ed25519_sk", "id_ecdsa", "id_ecdsa_sk", "id_dsa", "id_xmss",
		"authorized_keys_priv", "shadow", "gshadow", ".pgpass", ".netrc", ".htpasswd":
		return true
	}
	ext := path.Ext(base)
	switch ext {
	case ".pem", ".key", ".p12", ".pfx", ".pkcs12", ".jks", ".ppk", ".kdbx", ".ovpn":
		return true
	}
	return false
}
