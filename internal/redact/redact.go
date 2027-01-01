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
	npmTokenRe     = regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)
	hfTokenRe      = regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)
	botURLTokenRe  = regexp.MustCompile(`(/bot)\d{6,12}:[A-Za-z0-9_\-]{20,60}`)
	botTokenRe     = regexp.MustCompile(`\b\d{6,12}:[A-Za-z0-9_\-]{30,50}\b`)
	jwtRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)

	// HTTP Authorization and API key header credentials.
	authHeaderRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization[ \t]*:[ \t]*(?:bearer|basic|token)[ \t]+)([^\s'",;]+)`)
	xApiHeaderRe = regexp.MustCompile(`(?i)\b(x-(?:api-key|auth-token|access-token)[ \t]*:[ \t]*)([^\s'",;]+)`)

	// Database / broker / transfer / HTTP URLs with embedded credentials.
	urlCredsRe     = regexp.MustCompile(`(?i)\b((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|ftp|sftp)://[^:/@\s]+:)([^@\s]+)(@)`)
	httpURLCredsRe = regexp.MustCompile(`(?i)\b((?:https?|smtps?|ldaps?)://[^:/@\s]+:)([^/@\s]+)(@)`)

	// .env / YAML / JSON key-value assignments containing sensitive key names.
	envSecretRe = regexp.MustCompile(`(?im)^([ \t]*(?:export[ \t]+)?["']?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_SECRET|AUTH_KEY|DB_PASS|CREDENTIALS?)[A-Za-z0-9_]*["']?[ \t]*[:=][ \t]*)([^\r\n]+)`)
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
	s = xApiHeaderRe.ReplaceAllString(s, "${1}"+placeholder)
	s = awsSecretRe.ReplaceAllString(s, "${1}${2}"+placeholder)
	s = awsAccessKeyRe.ReplaceAllString(s, placeholder)
	s = githubTokenRe.ReplaceAllString(s, placeholder)
	s = gitlabTokenRe.ReplaceAllString(s, placeholder)
	s = slackTokenRe.ReplaceAllString(s, placeholder)
	s = googleKeyRe.ReplaceAllString(s, placeholder)
	s = skTokenRe.ReplaceAllString(s, placeholder)
	s = npmTokenRe.ReplaceAllString(s, placeholder)
	s = hfTokenRe.ReplaceAllString(s, placeholder)
	s = botURLTokenRe.ReplaceAllString(s, "${1}"+placeholder)
	s = botTokenRe.ReplaceAllString(s, placeholder)
	s = jwtRe.ReplaceAllString(s, placeholder)
	s = envSecretRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := envSecretRe.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		return parts[1] + maskKVValue(parts[2])
	})
	return s
}

func maskKVValue(raw string) string {
	trimmed := strings.TrimLeft(raw, " \t")
	leadingWS := raw[:len(raw)-len(trimmed)]
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return raw
	}

	// Quoted value: keep quotes and any trailing inline comment or comma outside them.
	if trimmed[0] == '"' || trimmed[0] == '\'' {
		quote := trimmed[0]
		end := -1
		for i := 1; i < len(trimmed); i++ {
			if quote == '"' && trimmed[i] == '\\' && i+1 < len(trimmed) {
				i++
				continue
			}
			if trimmed[i] == quote {
				end = i
				break
			}
		}
		if end > 0 {
			inner := trimmed[1:end]
			if inner == "" || inner == placeholder {
				return raw
			}
			rest := trimmed[end+1:]
			return leadingWS + string(quote) + placeholder + string(quote) + rest
		}
		return leadingWS + placeholder
	}

	// Unquoted value: only whitespace followed by '#' starts an inline comment.
	val := trimmed
	suffix := ""
	for i := 0; i < len(trimmed); i++ {
		if (trimmed[i] == ' ' || trimmed[i] == '\t') && i+1 < len(trimmed) {
			j := i
			for j < len(trimmed) && (trimmed[j] == ' ' || trimmed[j] == '\t') {
				j++
			}
			if j < len(trimmed) && trimmed[j] == '#' {
				val = trimmed[:i]
				suffix = trimmed[i:]
				break
			}
		}
	}
	valTrim := strings.TrimRight(val, " \t")
	wsAfter := val[len(valTrim):]
	if strings.HasSuffix(valTrim, ",") {
		wsAfter = "," + wsAfter
		valTrim = strings.TrimRight(strings.TrimSuffix(valTrim, ","), " \t")
	}
	if valTrim == "" || valTrim == placeholder {
		return raw
	}
	return leadingWS + placeholder + wsAfter + suffix
}

// RedactEnvFile aggressively redacts all non-empty KEY=VALUE assignments in .env files.
var anyEnvKVRe = regexp.MustCompile(`(?m)^([ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)([^\r\n]+)`)

// RedactEnvContent masks every assigned value in a .env-style file, preserving keys.
func RedactEnvContent(s string) string {
	s = Redact(s)
	return anyEnvKVRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := anyEnvKVRe.FindStringSubmatch(match)
		if len(parts) < 3 {
			return match
		}
		return parts[1] + maskKVValue(parts[2])
	})
}

// Sanitize strips ANSI sequences and redacts secrets before sending text to Bale.
func Sanitize(s string) string {
	return Redact(StripANSI(s))
}

// SanitizeTail sanitizes the trailing window of a large streaming buffer without
// re-scanning the entire buffer on every tick, falling back to full Sanitize when
// a private key marker is present or no clean line boundary exists in the window.
func SanitizeTail(raw string, maxTailBytes int) string {
	if maxTailBytes <= 0 || len(raw) <= maxTailBytes {
		return Sanitize(raw)
	}
	// If any private key marker appeared anywhere in the buffer, scan the whole buffer
	// so an unclosed PEM block opened before the tail window is never leaked.
	if strings.Contains(raw, "PRIVATE KEY") {
		return Sanitize(raw)
	}
	start := len(raw) - maxTailBytes
	relNL := strings.IndexByte(raw[start:], '\n')
	if relNL < 0 || start+relNL+1 >= len(raw) {
		return Sanitize(raw)
	}
	return Sanitize(raw[start+relNL+1:])
}

// IsEnvFilename reports whether a file path looks like a dotenv file.
func IsEnvFilename(p string) bool {
	base := strings.ToLower(path.Base(p))
	return base == ".env" || base == ".env~" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env")
}

// IsPrivateKeyFilename reports whether a file path looks like a private key, keystore, or credential file.
func IsPrivateKeyFilename(p string) bool {
	base := strings.ToLower(path.Base(p))
	switch base {
	case "id_rsa", "id_ed25519", "id_ed25519_sk", "id_ecdsa", "id_ecdsa_sk", "id_dsa", "id_xmss",
		"ssh_host_rsa_key", "ssh_host_ed25519_key", "ssh_host_ecdsa_key", "ssh_host_ecdsa_sk_key",
		"ssh_host_ed25519_sk_key", "ssh_host_dsa_key",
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
