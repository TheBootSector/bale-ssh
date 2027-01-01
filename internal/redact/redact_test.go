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
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "dozjgNryP4J3"},
		{"bearer", "Authorization: Bearer supersecretvalue123", "supersecretvalue123"},
		{"postgres url", "postgres://app:mySuperPass@db.internal:5432/prod", "mySuperPass"},
		{"https url creds", "https://deploy:ultraSecret@example.com/api", "ultraSecret"},
		{"sqlserver url", "sqlserver://sa:mssqlPass99@db.local:1433", "mssqlPass99"},
		{"env password", "DB_PASSWORD=correcthorsebatterystaple", "correcthorsebatterystaple"},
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
	in := "# db config\nHOST=db.example.com\nPORT=5432\nEMPTY=\n"
	out := RedactEnvContent(in)
	if strings.Contains(out, "db.example.com") || strings.Contains(out, "5432") {
		t.Fatalf("expected .env values masked, got %q", out)
	}
	if !strings.Contains(out, "HOST=[REDACTED]") || !strings.Contains(out, "PORT=[REDACTED]") || !strings.Contains(out, "EMPTY=") {
		t.Fatalf("expected keys preserved, got %q", out)
	}
}

func TestFilenameClassifiers(t *testing.T) {
	if !IsEnvFilename("/app/.env") || !IsEnvFilename("/app/.env.production") || !IsEnvFilename("/app/prod.env") {
		t.Fatalf("expected .env filenames detected")
	}
	if IsEnvFilename("/app/environment.go") {
		t.Fatalf("unexpected .env match")
	}
	if !IsPrivateKeyFilename("/root/.ssh/id_ed25519") || !IsPrivateKeyFilename("/root/.ssh/id_ed25519_sk") ||
		!IsPrivateKeyFilename("/etc/ssl/server.key") || !IsPrivateKeyFilename("cert.pem") ||
		!IsPrivateKeyFilename("/root/.pgpass") || !IsPrivateKeyFilename("/etc/shadow") ||
		!IsPrivateKeyFilename("/root/client.ovpn") || !IsPrivateKeyFilename("/home/u/.netrc") {
		t.Fatalf("expected private key/credential filenames detected")
	}
	if IsPrivateKeyFilename("/root/.ssh/id_ed25519.pub") || IsPrivateKeyFilename("/root/.ssh/id_ed25519_sk.pub") {
		t.Fatalf("public key should not be classified as private key")
	}
}
