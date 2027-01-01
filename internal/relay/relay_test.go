package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/sshx"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type mockSender struct {
	mu   sync.Mutex
	sent []bale.SendMessageRequest
}

func (m *mockSender) SendMessage(_ context.Context, req bale.SendMessageRequest) (*bale.Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, req)
	return &bale.Message{MessageID: int64(len(m.sent)), Chat: bale.Chat{ID: req.ChatID}}, nil
}

func TestCipherRoundTripReflectionReplayAndBindings(t *testing.T) {
	psk := bytes.Repeat([]byte{0xAB}, 32)
	now := time.Unix(1700001000, 0)
	chatID := int64(-100999888777)

	clientCipher, err := NewCipher(psk, "k1", chatID, 2*time.Minute, 2)
	if err != nil {
		t.Fatalf("NewCipher client: %v", err)
	}
	gwCipher, err := NewCipher(psk, "k1", chatID, 2*time.Minute, 2)
	if err != nil {
		t.Fatalf("NewCipher gw: %v", err)
	}

	frame, err := clientCipher.Seal(DirClientToGateway, []byte(`{"id":"1","method":"ping"}`), now)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Reflection attack (c2g opened as g2c) must fail.
	if _, err := gwCipher.Open(DirGatewayToClient, frame, now); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected reflection attack rejected, got %v", err)
	}

	// Wrong chat ID binding must fail.
	otherChat, _ := NewCipher(psk, "k1", -100111222333, 2*time.Minute, 8)
	if _, err := otherChat.Open(DirClientToGateway, frame, now); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected chat binding failure, got %v", err)
	}

	// Valid open succeeds once.
	pt, err := gwCipher.Open(DirClientToGateway, frame, now)
	if err != nil || string(pt) != `{"id":"1","method":"ping"}` {
		t.Fatalf("Open failed: pt=%q err=%v", pt, err)
	}

	// Replay of exact same frame must fail.
	if _, err := gwCipher.Open(DirClientToGateway, frame, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay rejection, got %v", err)
	}

	// Stale timestamp and math.MinInt64 overflow timestamp must fail.
	var env Envelope
	_ = json.Unmarshal([]byte(strings.TrimPrefix(frame, FramePrefix)), &env)
	env.Timestamp = math.MinInt64
	rawOverflow, _ := json.Marshal(env)
	if _, err := gwCipher.Open(DirClientToGateway, FramePrefix+string(rawOverflow), now); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected overflow timestamp rejected with ErrReplay, got %v", err)
	}

	// Unauthenticated forged frames must not evict valid seen nonces.
	frame2, _ := clientCipher.Seal(DirClientToGateway, []byte(`{"id":"2"}`), now)
	if _, err := gwCipher.Open(DirClientToGateway, frame2, now); err != nil {
		t.Fatalf("frame2 open failed: %v", err)
	}
	for i := 0; i < 5; i++ {
		bad := strings.Replace(frame, `"ct":"`, `"ct":"AAAA`, 1)
		_, _ = gwCipher.Open(DirClientToGateway, bad, now)
	}
	if _, err := gwCipher.Open(DirClientToGateway, frame2, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("forged frames must not evict replay cache, got %v", err)
	}
}

func TestSplitAndReassembleOutOfOrderAndErrors(t *testing.T) {
	large := FramePrefix + strings.Repeat("a", 8500)
	chunks, err := SplitFrames(large)
	if err != nil {
		t.Fatalf("SplitFrames: %v", err)
	}
	if len(chunks) < 3 {
		t.Fatalf("expected >= 3 chunks, got %d", len(chunks))
	}
	for i, ch := range chunks {
		if len(ch) > MaxFrameBytes {
			t.Fatalf("chunk %d exceeds MaxFrameBytes: %d", i, len(ch))
		}
	}

	r := NewReassembler(30 * time.Second)
	now := time.Now()
	// Feed in reverse order.
	for i := len(chunks) - 1; i >= 1; i-- {
		_, done, err := r.Push(chunks[i], now)
		if err != nil || done {
			t.Fatalf("chunk %d unexpected: done=%v err=%v", i, done, err)
		}
	}
	full, done, err := r.Push(chunks[0], now)
	if err != nil || !done || full != large {
		t.Fatalf("final reassembly mismatch: done=%v err=%v len=%d", done, err, len(full))
	}

	// Conflicting duplicate chunk rejected.
	_, _, _ = r.Push(chunks[0], now)
	corrupt := chunks[0][:len(chunks[0])-1] + "Z"
	if _, _, err := r.Push(corrupt, now); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected conflicting duplicate rejected, got %v", err)
	}
}

func startRelayMockSSHSFTP(t *testing.T) (string, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	root := t.TempDir()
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
							case "subsystem":
								if len(req.Payload) >= 4 {
									n := binary.BigEndian.Uint32(req.Payload[:4])
									if string(req.Payload[4:4+n]) == "sftp" {
										_ = req.Reply(true, nil)
										srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(root))
										if err == nil {
											_ = srv.Serve()
											_ = srv.Close()
										}
										return
									}
								}
								_ = req.Reply(false, nil)
							case "exec":
								_ = req.Reply(true, nil)
								_, _ = io.WriteString(ch, "AWS_SECRET_ACCESS_KEY=supersecretvalue123456\n")
								_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestRelayHandlerEndToEndChannelPost(t *testing.T) {
	sshAddr, stopSSH := startRelayMockSSHSFTP(t)
	defer stopSSH()
	host, portStr, _ := net.SplitHostPort(sshAddr)
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	mgr, err := sshx.NewManager(sshx.ManagerConfig{
		MaxPerUser:     2,
		MaxTotal:       5,
		IdleTimeout:    5 * time.Minute,
		ConnectTimeout: 5 * time.Second,
		CmdTimeout:     5 * time.Second,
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

	_, err = mgr.Connect(context.Background(), sshx.ConnectRequest{
		UserID: 1001, ChatID: 1001, Host: host, Port: port, Username: "ops", AuthMethod: "password", Password: []byte("pw"),
	})
	var unk *sshx.HostKeyUnknownError
	if !errors.As(err, &unk) {
		t.Fatalf("expected HostKeyUnknownError, got %v", err)
	}
	sess, err := mgr.Connect(context.Background(), sshx.ConnectRequest{
		UserID: 1001, ChatID: 1001, Host: host, Port: port, Username: "ops", AuthMethod: "password", Password: []byte("pw"), ConfirmedHostB64: unk.Base64Key,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := sess.WriteFile(sess.CWD(), ".env", []byte("DB_PASSWORD=topsecret\n")); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	psk := bytes.Repeat([]byte{0x77}, 32)
	chatID := int64(-100777888999)
	gwCipher, _ := NewCipher(psk, "k1", chatID, 2*time.Minute, 128)
	cliCipher, _ := NewCipher(psk, "k1", chatID, 2*time.Minute, 128)
	sender := &mockSender{}

	// Read-only mode first: ssh.exec must be forbidden and omitted from tools.list.
	hRO, err := NewHandler(HandlerConfig{
		Cipher: gwCipher, SSH: mgr, Sender: sender, ChatID: chatID, OwnerUserID: 1001, AllowExec: false,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	sendRPC := func(h *Handler, req Request) Response {
		t.Helper()
		rawReq, _ := json.Marshal(req)
		enc, err := cliCipher.Seal(DirClientToGateway, rawReq, time.Now())
		if err != nil {
			t.Fatalf("Seal req: %v", err)
		}
		before := len(sender.sent)
		h.HandleMessage(context.Background(), &bale.Message{
			Chat: bale.Chat{ID: chatID, Type: "channel"},
			Text: enc,
		})
		if len(sender.sent) != before+1 {
			t.Fatalf("expected 1 encrypted reply, got %d", len(sender.sent)-before)
		}
		replyText := sender.sent[len(sender.sent)-1].Text
		dec, err := cliCipher.Open(DirGatewayToClient, replyText, time.Now())
		if err != nil {
			t.Fatalf("Open reply: %v", err)
		}
		var resp Response
		if err := json.Unmarshal(dec, &resp); err != nil {
			t.Fatalf("Unmarshal reply: %v", err)
		}
		return resp
	}

	// ping
	if r := sendRPC(hRO, Request{ID: "p1", Method: "ping"}); !r.OK {
		t.Fatalf("ping failed: %+v", r)
	}

	// .env read is redacted.
	envResp := sendRPC(hRO, Request{ID: "e1", Method: "sftp.read", Params: json.RawMessage(`{"path":"` + sess.CWD() + `/.env"}`)})
	if !envResp.OK {
		t.Fatalf("sftp.read .env failed: %+v", envResp)
	}
	resMap := envResp.Result.(map[string]any)
	if strings.Contains(resMap["content"].(string), "topsecret") || !strings.Contains(resMap["content"].(string), "[REDACTED]") {
		t.Fatalf(".env was not redacted: %q", resMap["content"])
	}

	// Private key read blocked.
	pkResp := sendRPC(hRO, Request{ID: "k1", Method: "sftp.read", Params: json.RawMessage(`{"path":"/root/.ssh/id_ed25519"}`)})
	if pkResp.OK || pkResp.Error == nil || pkResp.Error.Code != "forbidden" {
		t.Fatalf("expected private key forbidden, got %+v", pkResp)
	}

	// ssh.exec blocked in read-only mode.
	execRO := sendRPC(hRO, Request{ID: "x1", Method: "ssh.exec", Params: json.RawMessage(`{"command":"env"}`)})
	if execRO.OK || execRO.Error == nil || execRO.Error.Code != "forbidden" {
		t.Fatalf("expected ssh.exec forbidden in read-only mode, got %+v", execRO)
	}

	// Exec-enabled mode executes and redacts secrets before encryption.
	hRW, _ := NewHandler(HandlerConfig{
		Cipher: gwCipher, SSH: mgr, Sender: sender, ChatID: chatID, OwnerUserID: 1001, AllowExec: true,
	})
	execRW := sendRPC(hRW, Request{ID: "x2", Method: "ssh.exec", Params: json.RawMessage(`{"command":"env"}`)})
	if !execRW.OK {
		t.Fatalf("ssh.exec failed: %+v", execRW)
	}
	out := execRW.Result.(map[string]any)["output"].(string)
	if strings.Contains(out, "supersecretvalue123456") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("ssh.exec output was not redacted: %q", out)
	}

	// Wrong chat ID and private chat sender mismatch are dropped silently.
	before := len(sender.sent)
	raw, _ := json.Marshal(Request{ID: "drop", Method: "ping"})
	enc, _ := cliCipher.Seal(DirClientToGateway, raw, time.Now())
	hRW.HandleMessage(context.Background(), &bale.Message{Chat: bale.Chat{ID: 999, Type: "channel"}, Text: enc})
	hRW.HandleMessage(context.Background(), &bale.Message{Chat: bale.Chat{ID: chatID, Type: "private"}, From: &bale.User{ID: 2002}, Text: enc})
	if len(sender.sent) != before {
		t.Fatalf("expected unauthorized messages dropped silently")
	}
}
