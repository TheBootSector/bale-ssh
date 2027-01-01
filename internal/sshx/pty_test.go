package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func startMockPTYSSHServer(t *testing.T, expectedUser, expectedPass string) (string, func(), <-chan string) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host keygen: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(pass) == expectedPass {
				return nil, nil
			}
			return nil, fmt.Errorf("bad credentials")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	events := make(chan string, 16)
	var wg sync.WaitGroup
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				handleMockPTYConn(conn, cfg, events)
			}()
		}
	}()

	stop := func() {
		_ = ln.Close()
		wg.Wait()
	}
	return ln.Addr().String(), stop, events
}

func handleMockPTYConn(conn net.Conn, cfg *ssh.ServerConfig, events chan<- string) {
	defer func() { _ = conn.Close() }()
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range requests {
				switch req.Type {
				case "pty-req":
					if len(req.Payload) >= 4 {
						termLen := binary.BigEndian.Uint32(req.Payload[:4])
						if int(4+termLen+8) <= len(req.Payload) {
							term := string(req.Payload[4 : 4+termLen])
							cols := binary.BigEndian.Uint32(req.Payload[4+termLen : 8+termLen])
							rows := binary.BigEndian.Uint32(req.Payload[8+termLen : 12+termLen])
							events <- fmt.Sprintf("pty:%s:%dx%d", term, cols, rows)
						}
					}
					_ = req.Reply(true, nil)
				case "window-change":
					if len(req.Payload) >= 8 {
						cols := binary.BigEndian.Uint32(req.Payload[:4])
						rows := binary.BigEndian.Uint32(req.Payload[4:8])
						events <- fmt.Sprintf("resize:%dx%d", cols, rows)
					}
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
				case "shell":
					_ = req.Reply(true, nil)
					_, _ = io.WriteString(ch, "\x1b[32mREADY\x1b[0m\r\n")
					go func() {
						_, _ = io.Copy(ch, ch)
						_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						_ = ch.Close()
					}()
				default:
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}()
	}
}

func connectTestPTYSession(t *testing.T, mgr *Manager, userID int64, host string, port int) *Session {
	t.Helper()
	_, err := mgr.Connect(context.Background(), ConnectRequest{
		UserID:     userID,
		ChatID:     userID,
		Host:       host,
		Port:       port,
		Username:   "bob",
		AuthMethod: "password",
		Password:   []byte("pw"),
	})
	var unk *HostKeyUnknownError
	if !errors.As(err, &unk) {
		t.Fatalf("expected HostKeyUnknownError, got %v", err)
	}
	sess, err := mgr.Connect(context.Background(), ConnectRequest{
		UserID:           userID,
		ChatID:           userID,
		Host:             host,
		Port:             port,
		Username:         "bob",
		AuthMethod:       "password",
		Password:         []byte("pw"),
		ConfirmedHostB64: unk.Base64Key,
	})
	if err != nil {
		t.Fatalf("trusted connect failed: %v", err)
	}
	return sess
}

func TestSanitizePTYTermAndClampSize(t *testing.T) {
	if got := SanitizePTYTerm("xterm-256color"); got != "xterm-256color" {
		t.Fatalf("got %q", got)
	}
	if got := SanitizePTYTerm("bogus;rm -rf /"); got != DefaultPTYTerm {
		t.Fatalf("expected fallback term, got %q", got)
	}
	c, r := ClampPTYSize(5, 999)
	if c != minPTYCols || r != maxPTYRows {
		t.Fatalf("expected clamped (%d,%d), got (%d,%d)", minPTYCols, maxPTYRows, c, r)
	}
}

func TestOpenPTYIOAndDisconnectCleanup(t *testing.T) {
	addr, stop, events := startMockPTYSSHServer(t, "bob", "pw")
	defer stop()
	host, portStr, _ := net.SplitHostPort(addr)
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	mgr, err := NewManager(ManagerConfig{
		MaxPerUser:     2,
		MaxTotal:       5,
		IdleTimeout:    5 * time.Minute,
		ConnectTimeout: 5 * time.Second,
		CmdTimeout:     5 * time.Second,
		DialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	sess := connectTestPTYSession(t, mgr, 77, host, port)
	pty, err := sess.OpenPTY(context.Background(), "bad-term", 100, 30)
	if err != nil {
		t.Fatalf("OpenPTY: %v", err)
	}

	ev := <-events
	if ev != "pty:xterm-256color:100x30" {
		t.Fatalf("unexpected pty event: %q", ev)
	}

	// Verify raw ANSI bytes survive untouched.
	buf := make([]byte, 128)
	n, err := pty.Read(buf)
	if err != nil {
		t.Fatalf("pty.Read: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "\x1b[32mREADY\x1b[0m") {
		t.Fatalf("expected raw ANSI sequence, got %q", string(buf[:n]))
	}

	if _, err := pty.Write([]byte("hello\n")); err != nil {
		t.Fatalf("pty.Write: %v", err)
	}
	echoed := make([]byte, 64)
	n, err = pty.Read(echoed)
	if err != nil {
		t.Fatalf("pty.Read echo: %v", err)
	}
	if !bytes.Equal(echoed[:n], []byte("hello\n")) {
		t.Fatalf("unexpected echo: %q", string(echoed[:n]))
	}

	if err := pty.Resize(132, 40); err != nil {
		t.Fatalf("pty.Resize: %v", err)
	}
	select {
	case rev := <-events:
		if rev != "resize:132x40" {
			t.Fatalf("unexpected resize event: %q", rev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resize event")
	}

	// Disconnecting parent session must close the attached PTY.
	if err := mgr.Disconnect(77, sess.ID); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if _, err := pty.Write([]byte("after-close")); err == nil {
		t.Fatal("expected write error after parent session disconnect")
	}
}
