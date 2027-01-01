package sshx

import "testing"

func TestBrowserStateTokensAndSanitize(t *testing.T) {
	b := NewBrowserState()
	t1 := b.TokenFor("/var/www/app")
	t2 := b.TokenFor("/var/www/app")
	if t1 != t2 {
		t.Fatalf("expected stable token for same path")
	}
	if p, ok := b.PathFor(t1); !ok || p != "/var/www/app" {
		t.Fatalf("unexpected resolved path: %q (%v)", p, ok)
	}

	if s := b.Sort().Next(); s != SortSize || s.Next() != SortTime || s.Next().Next() != SortName {
		t.Fatalf("unexpected sort cycle")
	}

	if name, err := SanitizeUploadName(`../../etc/passwd`); err != nil || name != "passwd" {
		t.Fatalf("expected basename passwd, got %q (%v)", name, err)
	}
	if _, err := SanitizeUploadName(".."); err == nil {
		t.Fatalf("expected '..' rejected")
	}
	if _, err := SanitizeUploadName("bad\x00name"); err == nil {
		t.Fatalf("expected NUL byte rejected")
	}
	if _, err := SanitizeUploadName("bad\nname"); err == nil {
		t.Fatalf("expected newline rejected")
	}
	if _, err := SanitizeUploadName("bad\x7fname"); err == nil {
		t.Fatalf("expected DEL control char rejected")
	}
}
