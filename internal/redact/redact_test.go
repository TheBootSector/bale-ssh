package redact

import (
	"strings"
	"testing"
)

func TestStripANSI(t *testing.T) {
	in := "\x1b[32mhello\x1b[0m \x1b]0;title\x07world\r\n50%\r100% done"
	got := StripANSI(in)
	want := "hello world\n100% done"
	if got != want {
		t.Fatalf("StripANSI() = %q, want %q", got, want)
	}
}

func TestRedactSecrets(t *testing.T) {
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"aws access key", "key=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"aws secret", "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"},
		{"github classic", "token ghp_1234567890abcdefghijklmnopqrstuvwxyz1234", "ghp_123456"},
		{"github pat", "github_pat_11ABCDEFG_0123456789abcdefghijklmnop", "github_pat_11"},
		{"gitlab", "glpat-1234567890abcdefghij", "glpat-1234567890"},
		{"slack", "xoxb-1234567890-1234567890-abcdef", "xoxb-1234567890"},
		{"google", "AIzaSyDummyKeyValue1234567890abcdefghij", "AIzaSyDummyKey"},
		{"openai", "sk-proj-1234567890abcdefghijklmnopqrstuvwxyz", "sk-proj-1234567890"},
		{"bot token", "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"bot url token", "POST https://tapi.bale.ai/bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij/sendMessage", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "dozjgNryP4J3"},
		{"bearer", "Authorization: Bearer supersecretvalue123", "supersecretvalue123"},
		{"proxy auth", "Proxy-Authorization: Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"},
		{"x-api-key", "X-API-Key: my-header-secret-value", "my-header-secret-value"},
		{"npm token", "npm_1234567890abcdefghijklmnopqrstuvwxyz", "npm_1234567890"},
		{"hf token", "hf_abcdefghijklmnopqrstuvwxyz1234", "hf_abcdefgh"},
		{"postgres url", "postgres://app:mySuperPass@db.internal:5432/prod", "mySuperPass"},
		{"https url creds", "https://deploy:ultraSecret@example.com/api", "ultraSecret"},
		{"sqlserver url", "sqlserver://sa:mssqlPass99@db.local:1433", "mssqlPass99"},
		{"env password", "DB_PASSWORD=correcthorsebatterystaple", "correcthorsebatterystaple"},
		{"env password with hash", "DB_PASSWORD=abc#trailingSecret # comment", "trailingSecret"},
		{"quoted secret with hash", "APP_SECRET=\"abc#insideSecret\" # comment", "insideSecret"},
		{"json secret", `  "api_key": "json#secretValue",`, "json#secretValue"},
		{"export secret", "export APP_SECRET=\"topsecretvalue\"", "topsecretvalue"},
		{"pem block", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXktdjE="},
		{"unclosed pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...", "MIIEowIBAAKCAQEA"},
		{"pgp private block", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGSecretData==\n-----END PGP PRIVATE KEY BLOCK-----", "lQOYBGSecretData"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Redact(tc.input)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("secret leaked in %q", out)
			}
			if !strings.Contains(out, placeholder) {
				t.Fatalf("expected placeholder in %q", out)
			}
		})
	}
}

func TestRedactPreservesHarmlessText(t *testing.T) {
	in := "Linux server 6.8.0 x86_64\nEMPTY_TOKEN=\nCOMMENT=# hello\nhttps://github.com/org/repo@v1.2.3\n"
	out := Redact(in)
	if out != in {
		t.Fatalf("expected harmless text unchanged:\ngot:  %q\nwant: %q", out, in)
	}
}

func TestRedactEnvContent(t *testing.T) {
	in := "# db config\nHOST=db.example.com\nPASS=abc#secret # comment\nQUOTED=\"q#val\" # note\nPORT=5432\nEMPTY=\n"
	out := RedactEnvContent(in)
	if strings.Contains(out, "db.example.com") || strings.Contains(out, "5432") ||
		strings.Contains(out, "secret") || strings.Contains(out, "q#val") {
		t.Fatalf("expected .env values masked, got %q", out)
	}
	if !strings.Contains(out, "HOST=[REDACTED]") || !strings.Contains(out, "PASS=[REDACTED] # comment") ||
		!strings.Contains(out, `QUOTED="[REDACTED]" # note`) || !strings.Contains(out, "PORT=[REDACTED]") ||
		!strings.Contains(out, "EMPTY=") {
		t.Fatalf("expected keys and comments preserved, got %q", out)
	}
}

func TestSanitizeTail(t *testing.T) {
	prefix := strings.Repeat("log line ok\n", 1000)
	tail := "DB_PASSWORD=tailsecret#123\ndone\n"
	got := SanitizeTail(prefix+tail, 256)
	if strings.Contains(got, "tailsecret") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected tail redacted, got %q", got)
	}
	if len(got) > 256 {
		t.Fatalf("expected bounded tail output, got %d bytes", len(got))
	}

	pemRaw := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n" + strings.Repeat("AAAA\n", 2000)
	pemGot := SanitizeTail(pemRaw, 256)
	if strings.Contains(pemGot, "AAAA") || strings.Contains(pemGot, "MIIEow") || !strings.Contains(pemGot, "[REDACTED]") {
		t.Fatalf("expected unclosed PEM spanning tail boundary redacted, got prefix %q", pemGot[:min(80, len(pemGot))])
	}

	oneLine := strings.Repeat("x", 1000) + " ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
	oneGot := SanitizeTail(oneLine, 128)
	if strings.Contains(oneGot, "ghp_") || !strings.Contains(oneGot, "[REDACTED]") {
		t.Fatalf("expected single-line tail fallback redacted")
	}
}

func TestFilenameClassifiers(t *testing.T) {
	if !IsEnvFilename("/app/.env") || !IsEnvFilename("/app/.env~") || !IsEnvFilename("/app/.env.production") || !IsEnvFilename("/app/prod.env") {
		t.Fatalf("expected .env filenames detected")
	}
	if IsEnvFilename("/app/environment.go") {
		t.Fatalf("unexpected .env match")
	}
	if !IsPrivateKeyFilename("/root/.ssh/id_ed25519") || !IsPrivateKeyFilename("/root/.ssh/id_ed25519_sk") ||
		!IsPrivateKeyFilename("/etc/ssh/ssh_host_ed25519_key") || !IsPrivateKeyFilename("/etc/ssh/ssh_host_rsa_key") ||
		!IsPrivateKeyFilename("/etc/ssl/server.key") || !IsPrivateKeyFilename("cert.pem") ||
		!IsPrivateKeyFilename("/root/.pgpass") || !IsPrivateKeyFilename("/etc/shadow") ||
		!IsPrivateKeyFilename("/root/client.ovpn") || !IsPrivateKeyFilename("/home/u/.netrc") {
		t.Fatalf("expected private key/credential filenames detected")
	}
	if IsPrivateKeyFilename("/root/.ssh/id_ed25519.pub") || IsPrivateKeyFilename("/root/.ssh/id_ed25519_sk.pub") {
		t.Fatalf("public key should not be classified as private key")
	}
}
