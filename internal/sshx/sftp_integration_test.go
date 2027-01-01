package sshx

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/pkg/sftp"
)

func TestListDirectorySortPaginateAndTokens(t *testing.T) {
	// Pair an in-memory SFTP server and client over io.Pipe (OS-independent).
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()

	server := sftp.NewRequestServer(struct {
		io.Reader
		io.WriteCloser
	}{sr, sw}, sftp.InMemHandler())
	go func() {
		_ = server.Serve()
		_ = server.Close()
	}()
	defer func() { _ = server.Close() }()

	client, err := sftp.NewClientPipe(cr, cw)
	if err != nil {
		t.Fatalf("NewClientPipe: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Seed directories and files.
	if err := client.Mkdir("/app"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := client.Mkdir("/app/zeta"); err != nil {
		t.Fatalf("Mkdir zeta: %v", err)
	}
	if err := client.Mkdir("/app/alpha"); err != nil {
		t.Fatalf("Mkdir alpha: %v", err)
	}
	files := map[string][]byte{
		"/app/small.txt": []byte("hi"),
		"/app/large.log": bytes.Repeat([]byte("x"), 500),
		"/app/mid.conf":  bytes.Repeat([]byte("m"), 50),
	}
	for p, data := range files {
		f, err := client.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			t.Fatalf("OpenFile %s: %v", p, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			t.Fatalf("Write %s: %v", p, err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close %s: %v", p, err)
		}
	}

	state := NewBrowserState()
	// Page 0, size 2 -> directories first, sorted by name: alpha, zeta.
	p0, err := ListDirectory(client, "/app", state, 0, 2)
	if err != nil {
		t.Fatalf("ListDirectory page 0: %v", err)
	}
	if p0.TotalItems != 5 || p0.TotalPages != 3 || len(p0.Entries) != 2 {
		t.Fatalf("unexpected pagination: total=%d pages=%d len=%d", p0.TotalItems, p0.TotalPages, len(p0.Entries))
	}
	if !p0.Entries[0].IsDir || p0.Entries[0].Name != "alpha" || p0.Entries[1].Name != "zeta" {
		t.Fatalf("expected dirs first sorted by name, got %+v", p0.Entries)
	}
	if resolved, ok := state.PathFor(p0.Entries[0].Token); !ok || resolved != "/app/alpha" {
		t.Fatalf("unexpected token resolution: %q (%v)", resolved, ok)
	}

	// Sort by size -> dirs still first, then large.log, mid.conf, small.txt.
	state.SetSort(SortSize)
	ps, err := ListDirectory(client, "/app", state, 0, 10)
	if err != nil {
		t.Fatalf("ListDirectory sort size: %v", err)
	}
	if ps.Entries[2].Name != "large.log" || ps.Entries[3].Name != "mid.conf" || ps.Entries[4].Name != "small.txt" {
		t.Fatalf("expected size-descending files after dirs, got %+v", ps.Entries)
	}

	// Verify StatFile and oversized ReadFile short-circuiting.
	sess := &Session{sftpClient: client, Browser: state}
	info, err := sess.StatFile("/app/large.log")
	if err != nil || info.Size() != 500 {
		t.Fatalf("StatFile unexpected: info=%v err=%v", info, err)
	}
	if _, err := sess.StatFile("/app"); err == nil {
		t.Fatalf("expected StatFile to reject directory")
	}
	data, size, truncated, err := sess.ReadFile("/app/large.log", 100)
	if err != nil || !truncated || size != 500 || data != nil {
		t.Fatalf("expected oversized ReadFile short-circuit (nil, 500, true, nil), got len=%d size=%d trunc=%v err=%v", len(data), size, truncated, err)
	}
	data, size, truncated, err = sess.ReadFile("/app/small.txt", 100)
	if err != nil || truncated || size != 2 || string(data) != "hi" {
		t.Fatalf("expected small ReadFile 'hi', got %q size=%d trunc=%v err=%v", data, size, truncated, err)
	}
}
