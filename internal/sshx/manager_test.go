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

func TestParseSimpleCD(t *testing.T) {
	okCases := map[string]string{
		"cd":            "~",
		"cd /var/www":   "/var/www",
		"cd ~/apps":     "~/apps",
		`cd "/my dir"`:  "/my dir",
		`cd '/my dir'`:  "/my dir",
		"cd   ../other": "../other",
	}
	for cmd, want := range okCases {
		got, ok := parseSimpleCD(cmd)
		if !ok || got != want {
			t.Errorf("parseSimpleCD(%q) = (%q, %v), want (%q, true)", cmd, got, ok, want)
		}
	}
	rejectCases := []string{
		"cd /tmp && ls",
		"cd /tmp; id",
		"cd $(pwd)",
		"cd /tmp # note",
		"cd foo*",
		`cd "unbalanced`,
		`cd "$HOME/x"`,
		"ls /tmp",
	}
	for _, cmd := range rejectCases {
		if got, ok := parseSimpleCD(cmd); ok {
			t.Errorf("parseSimpleCD(%q) unexpectedly matched %q", cmd, got)
		}
	}
}

func TestManagerEd25519KeyboardInteractiveGlobalQuotaAndAutoEvict(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host keygen: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	ek, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	defer ek.Wipe()
	pubSigner, pubCleanup, err := ek.Signer()
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	defer pubCleanup()
	allowedPub := pubSigner.PublicKey().Marshal()

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "bob" && string(key.Marshal()) == string(allowedPub) {
				return nil, nil
			}
			return nil, errors.New("rejected key")
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := client("", "", []string{"Password: "}, []bool{false})
			if err == nil && len(answers) == 1 && answers[0] == "kbi-pass" {
				return nil, nil
			}
			return nil, errors.New("rejected kbi")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	serverConnCh := make(chan *ssh.ServerConn, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				serverConnCh <- sc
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
								if strings.Contains(cmd, "sleep") {
									time.Sleep(3 * time.Second)
									return
								}
								_, _ = io.WriteString(ch, "chunk-1\n")
								time.Sleep(700 * time.Millisecond)
								_, _ = io.WriteString(ch, "chunk-2\n")
								_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	mgr, err := NewManager(ManagerConfig{
		MaxPerUser:     2,
		MaxTotal:       1,
		IdleTimeout:    5 * time.Minute,
		ConnectTimeout: 3 * time.Second,
		CmdTimeout:     300 * time.Millisecond,
		MaxOutputBytes: 4096,
		DialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// Keyboard-interactive TOFU + connect.
	_, err = mgr.Connect(context.Background(), ConnectRequest{
		UserID:     1,
		ChatID:     1,
		Host:       host,
		Port:       port,
		Username:   "bob",
		AuthMethod: "password",
		Password:   []byte("kbi-pass"),
	})
	var unk *HostKeyUnknownError
	if !errors.As(err, &unk) {
		t.Fatalf("expected HostKeyUnknownError, got %v", err)
	}
	s1, err := mgr.Connect(context.Background(), ConnectRequest{
		UserID:           1,
		ChatID:           1,
		Host:             host,
		Port:             port,
		Username:         "bob",
		AuthMethod:       "password",
		Password:         []byte("kbi-pass"),
		ConfirmedHostB64: unk.Base64Key,
	})
	if err != nil {
		t.Fatalf("keyboard-interactive Connect failed: %v", err)
	}
	sc1 := <-serverConnCh

	// Global quota (1) rejects second user with ErrGlobalQuotaExceeded.
	_, err = mgr.Connect(context.Background(), ConnectRequest{
		UserID:     2,
		ChatID:     2,
		Host:       host,
		Port:       port,
		Username:   "bob",
		AuthMethod: "ed25519",
		Signer:     pubSigner,
	})
	if !errors.Is(err, ErrGlobalQuotaExceeded) {
		t.Fatalf("expected ErrGlobalQuotaExceeded, got %v", err)
	}

	// Command timeout cancels cleanly.
	toRes, err := mgr.Exec(context.Background(), 1, s1.ID, "sleep 10", nil)
	if err != nil || !toRes.Canceled || toRes.ExitCode != 130 {
		t.Fatalf("expected timeout canceled result, got res=%+v err=%v", toRes, err)
	}

	// Server drops connection -> watchSession auto-evicts and frees global quota!
	_ = sc1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := mgr.ActiveSession(1); errors.Is(err, ErrSessionNotFound) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := mgr.ActiveSession(1); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected dropped session auto-evicted")
	}

	// Now user 2 connects via Ed25519 public key auth using the freed slot.
	_, err = mgr.Connect(context.Background(), ConnectRequest{
		UserID:     2,
		ChatID:     2,
		Host:       host,
		Port:       port,
		Username:   "bob",
		AuthMethod: "ed25519",
		Signer:     pubSigner,
	})
	if !errors.As(err, &unk) {
		t.Fatalf("expected TOFU prompt for user 2, got %v", err)
	}
	s2, err := mgr.Connect(context.Background(), ConnectRequest{
		UserID:           2,
		ChatID:           2,
		Host:             host,
		Port:             port,
		Username:         "bob",
		AuthMethod:       "ed25519",
		Signer:           pubSigner,
		ConfirmedHostB64: unk.Base64Key,
	})
	if err != nil {
		t.Fatalf("Ed25519 Connect failed: %v", err)
	}
	sc2 := <-serverConnCh
	defer func() { _ = sc2.Close() }()

	// Verify live snapshot fires during multi-chunk exec.
	mgr.cfg.CmdTimeout = 3 * time.Second
	var snaps []string
	res, err := mgr.Exec(context.Background(), 2, s2.ID, "stream", func(s string) {
		snaps = append(snaps, s)
	})
	if err != nil || !strings.Contains(res.Output, "chunk-2") || len(snaps) == 0 {
		t.Fatalf("expected streamed snapshot and chunk-2, res=%+v snaps=%v err=%v", res, snaps, err)
	}
}

func TestManagerSFTPInitTimeout(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host keygen: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return nil, nil
			}
			return nil, errors.New("nope")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer func() { _ = sc.Close() }()
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			ch, requests, err := newCh.Accept()
			if err != nil {
				continue
			}
			// Accept subsystem request but stall SFTP version reply forever.
			go func() {
				defer func() { _ = ch.Close() }()
				for req := range requests {
					if req.Type == "subsystem" && req.WantReply {
						_ = req.Reply(true, nil)
					}
					time.Sleep(5 * time.Second)
				}
			}()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	mgr, err := NewManager(ManagerConfig{
		MaxPerUser:     1,
		MaxTotal:       2,
		IdleTimeout:    time.Minute,
		ConnectTimeout: 350 * time.Millisecond,
		CmdTimeout:     time.Second,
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

	// Pre-trust host key directly.
	hp := NormalizeHostPort(host, port)
	pub := hostSigner.PublicKey()
	if err := mgr.KnownHosts.Check(7, hp, pub, ""); err == nil {
		t.Fatalf("expected unknown host key")
	}
	var unk *HostKeyUnknownError
	err = mgr.KnownHosts.Check(7, hp, pub, "")
	if !errors.As(err, &unk) {
		t.Fatalf("expected HostKeyUnknownError, got %v", err)
	}
	if err := mgr.KnownHosts.Trust(7, hp, unk.KeyType, unk.Base64Key, unk.Fingerprint); err != nil {
		t.Fatalf("Trust: %v", err)
	}

	start := time.Now()
	_, err = mgr.Connect(context.Background(), ConnectRequest{
		UserID:     7,
		ChatID:     7,
		Host:       host,
		Port:       port,
		Username:   "u",
		AuthMethod: "password",
		Password:   []byte("pw"),
	})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected SFTP init DeadlineExceeded, got %v (elapsed=%v)", err, time.Since(start))
	}
	if _, err := mgr.ActiveSession(7); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected no zombie session stored after SFTP init timeout")
	}
}

func TestManagerReapIdleMultiSessionAndRemoteCD(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host keygen: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return nil, nil
			}
			return nil, errors.New("bad")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer func() { _ = sc.Close() }()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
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
								case strings.Contains(cmd, "bad_dir"):
									_, _ = io.WriteString(ch.Stderr(), "no such directory\n")
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 1})
								case strings.Contains(cmd, "$HOME"):
									_, _ = io.WriteString(ch, "/home/u\n")
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								case strings.Contains(cmd, "/var/log"):
									_, _ = io.WriteString(ch, "/var/log\n")
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								default:
									_, _ = io.WriteString(ch, "ok\n")
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								}
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	mgr, err := NewManager(ManagerConfig{
		MaxPerUser:     2,
		MaxTotal:       5,
		IdleTimeout:    50 * time.Millisecond,
		ConnectTimeout: 3 * time.Second,
		CmdTimeout:     3 * time.Second,
		MaxOutputBytes: 4096,
		DialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	hp := NormalizeHostPort(host, port)
	var unk *HostKeyUnknownError
	err = mgr.KnownHosts.Check(10, hp, hostSigner.PublicKey(), "")
	if !errors.As(err, &unk) {
		t.Fatalf("expected unknown host key, got %v", err)
	}
	if err := mgr.KnownHosts.Trust(10, hp, unk.KeyType, unk.Base64Key, unk.Fingerprint); err != nil {
		t.Fatalf("Trust: %v", err)
	}

	s1, err := mgr.Connect(context.Background(), ConnectRequest{UserID: 10, ChatID: 10, Host: host, Port: port, Username: "u", AuthMethod: "password", Password: []byte("pw")})
	if err != nil {
		t.Fatalf("connect s1: %v", err)
	}
	s2, err := mgr.Connect(context.Background(), ConnectRequest{UserID: 10, ChatID: 10, Host: host, Port: port, Username: "u", AuthMethod: "password", Password: []byte("pw")})
	if err != nil {
		t.Fatalf("connect s2: %v", err)
	}

	list, activeID := mgr.ListSessions(10)
	if len(list) != 2 || activeID != s2.ID {
		t.Fatalf("ListSessions unexpected: len=%d active=%s want=%s", len(list), activeID, s2.ID)
	}
	if _, err := mgr.SetActive(10, s1.ID); err != nil {
		t.Fatalf("SetActive: %v", err)
	}

	// Verify resolveRemoteCD updates CWD on ~ and /var/log, keeps CWD on failure.
	cdHome, err := mgr.Exec(context.Background(), 10, s1.ID, "cd", nil)
	if err != nil || cdHome.ExitCode != 0 || s1.CWD() != "/home/u" {
		t.Fatalf("cd ~ unexpected: res=%+v cwd=%q err=%v", cdHome, s1.CWD(), err)
	}
	cdVar, err := mgr.Exec(context.Background(), 10, s1.ID, "cd /var/log", nil)
	if err != nil || cdVar.ExitCode != 0 || s1.CWD() != "/var/log" {
		t.Fatalf("cd /var/log unexpected: res=%+v cwd=%q err=%v", cdVar, s1.CWD(), err)
	}
	cdBad, err := mgr.Exec(context.Background(), 10, s1.ID, "cd /bad_dir", nil)
	if err != nil || cdBad.ExitCode != 1 || s1.CWD() != "/var/log" {
		t.Fatalf("cd /bad_dir unexpected: res=%+v cwd=%q err=%v", cdBad, s1.CWD(), err)
	}

	// Mark s1 running and s2 idle; ReapIdle must reap only s2 and keep s1.
	_, release, err := s1.PrepareExec(context.Background(), time.Second)
	if err != nil {
		t.Fatalf("PrepareExec: %v", err)
	}
	reaped := mgr.ReapIdle(time.Now().Add(time.Second))
	if reaped != 1 {
		t.Fatalf("expected 1 reaped session (idle s2), got %d", reaped)
	}
	if _, err := mgr.GetSession(10, s1.ID); err != nil {
		t.Fatalf("running session s1 must not be reaped")
	}
	if _, err := mgr.GetSession(10, s2.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("idle session s2 should be reaped")
	}
	release()
	if reaped := mgr.ReapIdle(time.Now().Add(time.Second)); reaped != 1 {
		t.Fatalf("expected s1 reaped once idle, got %d", reaped)
	}
}
