package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func startMockSSHServer(t *testing.T, expectedUser string, expectedPass string, expectedPub ssh.PublicKey) (string, func()) {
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
			return nil, errors.New("rejected password")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == expectedUser && expectedPub != nil && string(key.Marshal()) == string(expectedPub.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("rejected key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSSHConn(conn, cfg)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleMockSSHConn(conn net.Conn, cfg *ssh.ServerConfig) {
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
				if req.Type == "exec" && len(req.Payload) >= 4 {
					cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
					cmd := string(req.Payload[4 : 4+cmdLen])
					_ = req.Reply(true, nil)
					switch {
					case strings.Contains(cmd, "secret"):
						_, _ = io.WriteString(ch, "\x1b[31mTOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz1234\x1b[0m\n")
					case strings.Contains(cmd, "flood"):
						_, _ = io.WriteString(ch, strings.Repeat("A", 5000))
					default:
						_, _ = fmt.Fprintf(ch, "ran:%s\n", cmd)
					}
					_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					return
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}()
	}
}

func TestManagerTOFUExecRedactionQuotaAndZeroing(t *testing.T) {
	addr, stop := startMockSSHServer(t, "alice", "s3cr3t!", nil)
	defer stop()
	host, portStr, _ := net.SplitHostPort(addr)
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	mgr, err := NewManager(ManagerConfig{
		MaxPerUser:     1,
		MaxTotal:       5,
		IdleTimeout:    5 * time.Minute,
		ConnectTimeout: 5 * time.Second,
		CmdTimeout:     5 * time.Second,
		MaxOutputBytes: 1024,
		DialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// 1. First connect yields TOFU HostKeyUnknownError and zeroes password slice.
	pw := []byte("s3cr3t!")
	_, err = mgr.Connect(context.Background(), ConnectRequest{
		UserID:     42,
		ChatID:     42,
		Host:       host,
		Port:       port,
		Username:   "alice",
		AuthMethod: "password",
		Password:   pw,
	})
	var unk *HostKeyUnknownError
	if !errors.As(err, &unk) {
		t.Fatalf("expected HostKeyUnknownError, got %v", err)
	}
	if string(pw) != strings.Repeat("\x00", len(pw)) {
		t.Fatalf("expected password buffer zeroed immediately")
	}

	// 2. Confirm fingerprint -> session connects.
	sess, err := mgr.Connect(context.Background(), ConnectRequest{
		UserID:           42,
		ChatID:           42,
		Host:             host,
		Port:             port,
		Username:         "alice",
		AuthMethod:       "password",
		Password:         []byte("s3cr3t!"),
		ConfirmedHostB64: unk.Base64Key,
	})
	if err != nil {
		t.Fatalf("Connect with confirmed TOFU failed: %v", err)
	}

	// 3. Per-user quota enforced.
	_, err = mgr.Connect(context.Background(), ConnectRequest{
		UserID:     42,
		ChatID:     42,
		Host:       host,
		Port:       port,
		Username:   "alice",
		AuthMethod: "password",
		Password:   []byte("s3cr3t!"),
	})
	if !errors.Is(err, ErrUserQuotaExceeded) {
		t.Fatalf("expected ErrUserQuotaExceeded, got %v", err)
	}

	// 4. Other user cannot access session 42.
	if _, err := mgr.GetSession(99, sess.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected cross-user isolation, got %v", err)
	}

	// 5. Output ANSI stripping and RE2 redaction.
	res, err := mgr.Exec(context.Background(), 42, sess.ID, "secret", nil)
	if err != nil {
		t.Fatalf("Exec secret failed: %v", err)
	}
	if strings.Contains(res.Output, "ghp_") || strings.Contains(res.Output, "\x1b[") {
		t.Fatalf("expected secret and ANSI stripped, got %q", res.Output)
	}
	if !strings.Contains(res.Output, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in output, got %q", res.Output)
	}

	// 6. Output cap truncates cleanly.
	floodRes, err := mgr.Exec(context.Background(), 42, sess.ID, "flood", nil)
	if err != nil {
		t.Fatalf("Exec flood failed: %v", err)
	}
	if !floodRes.Truncated || len(floodRes.Output) > 1024 {
		t.Fatalf("expected truncated <=1024 output, got truncated=%v len=%d", floodRes.Truncated, len(floodRes.Output))
	}

	// 7. PrepareExec prevents concurrent launch and honors cancel before ExecPrepared starts.
	cmdCtx, release, err := sess.PrepareExec(context.Background(), 5*time.Second)
	if err != nil {
		t.Fatalf("PrepareExec failed: %v", err)
	}
	if _, _, err := sess.PrepareExec(context.Background(), 5*time.Second); !errors.Is(err, ErrCommandRunning) {
		t.Fatalf("expected ErrCommandRunning while slot reserved, got %v", err)
	}
	if !sess.CancelRunning() {
		t.Fatalf("expected CancelRunning to cancel reserved exec")
	}
	cancelRes, err := mgr.ExecPrepared(cmdCtx, 42, sess.ID, "echo should-not-run", nil)
	release()
	if err != nil || !cancelRes.Canceled || cancelRes.ExitCode != 130 {
		t.Fatalf("expected canceled result before SSH start, got res=%+v err=%v", cancelRes, err)
	}

	// 8. Disconnect frees quota slot.
	if err := mgr.Disconnect(42, sess.ID); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}
	if _, err := mgr.ActiveSession(42); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected no active session after disconnect")
	}
}
