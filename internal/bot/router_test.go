package bot

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/config"
	"github.com/TheBootSector/bale-ssh/internal/sshx"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type sentDoc struct {
	filename string
	data     []byte
	caption  string
}

type mockAPI struct {
	mu       sync.Mutex
	sent     []bale.SendMessageRequest
	edited   []bale.EditMessageTextRequest
	deleted  [][2]int64
	answered []bale.AnswerCallbackQueryRequest
	docs     []sentDoc
	files    map[string][]byte
	nextID   int64
}

func (m *mockAPI) SendMessage(_ context.Context, req bale.SendMessageRequest) (*bale.Message, error) {
	if err := req.ReplyMarkup.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	m.sent = append(m.sent, req)
	return &bale.Message{MessageID: m.nextID, Chat: bale.Chat{ID: req.ChatID, Type: "private"}}, nil
}

func (m *mockAPI) EditMessageText(_ context.Context, req bale.EditMessageTextRequest) (*bale.Message, error) {
	if err := req.ReplyMarkup.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.edited = append(m.edited, req)
	return &bale.Message{MessageID: req.MessageID, Chat: bale.Chat{ID: req.ChatID, Type: "private"}}, nil
}

func (m *mockAPI) DeleteMessageBestEffort(_ context.Context, chatID, messageID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = append(m.deleted, [2]int64{chatID, messageID})
	return nil
}

func (m *mockAPI) AnswerCallbackQuery(_ context.Context, req bale.AnswerCallbackQueryRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.answered = append(m.answered, req)
	return nil
}

func (m *mockAPI) SendDocument(_ context.Context, chatID int64, filename string, data []byte, caption string, _ *bale.InlineKeyboardMarkup) (*bale.Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.docs = append(m.docs, sentDoc{filename: filename, data: append([]byte(nil), data...), caption: caption})
	m.nextID++
	return &bale.Message{MessageID: m.nextID, Chat: bale.Chat{ID: chatID, Type: "private"}}, nil
}

func (m *mockAPI) GetFile(_ context.Context, fileID string) (*bale.File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.files[fileID]
	if !ok {
		return nil, errors.New("file not found")
	}
	return &bale.File{FileID: fileID, FilePath: "uploads/" + fileID, FileSize: int64(len(data))}, nil
}

func (m *mockAPI) DownloadFile(_ context.Context, filePath string, maxBytes int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fid := strings.TrimPrefix(filePath, "uploads/")
	data, ok := m.files[fid]
	if !ok {
		return nil, errors.New("missing")
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("too large")
	}
	return append([]byte(nil), data...), nil
}

func newTestBot(t *testing.T) (*Bot, *mockAPI) {
	t.Helper()
	cfg := &config.Config{
		BotToken:          "123:TEST",
		MaxSessionsUser:   2,
		MaxTotalSessions:  10,
		IdleTimeout:       15 * time.Minute,
		ConnectTimeout:    5 * time.Second,
		CmdTimeout:        5 * time.Second,
		MaxOutputBytes:    4096,
		MaxUploadBytes:    1 << 20,
		MaxDownloadBytes:  1 << 20,
		MaxKeyUploadBytes: 64 << 10,
		EditDebounce:      1200 * time.Millisecond,
		GlobalRatePerSec:  100,
		PerUserRatePerSec: 100,
		PerUserBurst:      10,
		AllowedUserIDs:    map[int64]struct{}{},
	}
	mgr, err := sshx.NewManager(sshx.ManagerConfig{
		MaxPerUser:     2,
		MaxTotal:       10,
		IdleTimeout:    15 * time.Minute,
		ConnectTimeout: 5 * time.Second,
		CmdTimeout:     5 * time.Second,
		MaxOutputBytes: 4096,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(mgr.Close)
	q := bale.NewQueue(100, 100, 10, 1200*time.Millisecond)
	t.Cleanup(q.Close)
	api := &mockAPI{}
	b := New(cfg, api, q, mgr, nil)
	t.Cleanup(b.Shutdown)
	return b, api
}

func TestPrivateChatOnlyGuard(t *testing.T) {
	b, api := newTestBot(t)

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		Message: &bale.Message{
			MessageID: 10,
			From:      &bale.User{ID: 9000000000001},
			Chat:      bale.Chat{ID: -100123, Type: "group"},
			Text:      "/start",
		},
	})
	if len(api.sent) != 0 {
		t.Fatalf("expected group message ignored, got %d replies", len(api.sent))
	}
}

func TestKeygenAndKeyclearAndCopyText(t *testing.T) {
	b, api := newTestBot(t)
	uid := int64(9000000000042)

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		Message: &bale.Message{
			MessageID: 1,
			From:      &bale.User{ID: uid},
			Chat:      bale.Chat{ID: uid, Type: "private"},
			Text:      "/keygen",
		},
	})
	if len(api.sent) != 1 {
		t.Fatalf("expected 1 message, got %d", len(api.sent))
	}
	msg := api.sent[0]
	if !strings.Contains(msg.Text, "ssh-ed25519 ") {
		t.Fatalf("expected ssh-ed25519 public key in text, got %q", msg.Text)
	}
	if msg.ReplyMarkup == nil || msg.ReplyMarkup.InlineKeyboard[0][0].CopyText == nil {
		t.Fatalf("expected copy_text button on /keygen")
	}

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 2,
		Message: &bale.Message{
			MessageID: 2,
			From:      &bale.User{ID: uid},
			Chat:      bale.Chat{ID: uid, Type: "private"},
			Text:      "/keyclear",
		},
	})
	if len(api.sent) != 2 || !strings.Contains(api.sent[1].Text, "wiped") {
		t.Fatalf("expected key wipe confirmation, got %q", api.sent[1].Text)
	}
}

func TestParseTarget(t *testing.T) {
	u, h, p, err := parseTarget("deploy@example.com:2222")
	if err != nil || u != "deploy" || h != "example.com" || p != 2222 {
		t.Fatalf("unexpected parse: %q %q %d %v", u, h, p, err)
	}
	u, h, p, err = parseTarget("203.0.113.5")
	if err != nil || u != "root" || h != "203.0.113.5" || p != 22 {
		t.Fatalf("unexpected default parse: %q %q %d %v", u, h, p, err)
	}
	if _, _, _, err := parseTarget("root@host:99999"); err == nil {
		t.Fatalf("expected error for invalid port")
	}
}

func TestCodeBlockEscapesTripleBackticks(t *testing.T) {
	got := codeBlock("echo ```hi```")
	if !strings.HasPrefix(got, "```\n") || !strings.HasSuffix(got, "\n```") {
		t.Fatalf("expected fenced code block, got %q", got)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(got, "```\n"), "\n```")
	if strings.Contains(inner, "```") {
		t.Fatalf("inner text must not contain raw triple backticks: %q", inner)
	}
}

func TestSessionCallbackAndFormattingHelpers(t *testing.T) {
	cb := sessCB("12345", "cd:99")
	if len(cb) > bale.MaxCallbackDataBytes {
		t.Fatalf("callback_data exceeded 64 bytes: %d", len(cb))
	}
	sid, action := parseSessionCB(cb)
	if sid != "12345" || action != "cd:99" {
		t.Fatalf("parseSessionCB(%q) = (%q, %q)", cb, sid, action)
	}
	if sid, action := parseSessionCB("back"); sid != "" || action != "back" {
		t.Fatalf("expected unprefixed fallback, got (%q, %q)", sid, action)
	}
	if got := inlineCode("a`b\nc"); got != "`a'b c`" {
		t.Fatalf("inlineCode unexpected: %q", got)
	}
	if got := truncateOutputHead("abcdef", 3); got != "abc\n…" {
		t.Fatalf("truncateOutputHead unexpected: %q", got)
	}
	if !isNotModifiedErr(&bale.APIError{HTTPStatus: 400, Description: "Bad Request: message is not modified"}) {
		t.Fatalf("expected not modified error detected")
	}
	if _, _, _, err := parseTarget("alice@bad host:22"); err == nil {
		t.Fatalf("expected whitespace in host rejected")
	}
}

func TestPendingCredentialWipePathsAndStaleTOFU(t *testing.T) {
	b, api := newTestBot(t)
	uid := int64(9000000000077)

	// 1. Detached pendingConnect wiped when attemptConnect fails (e.g. post-TOFU auth failure).
	pw := []byte("top-secret-password")
	p := &pendingConnect{
		Host:       "127.0.0.1",
		Port:       22,
		Username:   "root",
		AuthMethod: "password",
		Password:   pw,
		ExpiresAt:  time.Now().Add(time.Minute),
	}
	b.attemptConnect(context.Background(), uid, uid, p, "invalid-b64", "")
	if string(pw) != strings.Repeat("\x00", len(pw)) {
		t.Fatalf("expected detached pending password zeroed on connect failure")
	}

	// 2. Stale tofu:n must not cancel a newer pending connect flow.
	newPW := []byte("newer-secret")
	b.stateMu.Lock()
	b.states[uid] = &userState{
		step: stepNone,
		pending: &pendingConnect{
			Host:      "example.com",
			Port:      22,
			Username:  "alice",
			Password:  newPW,
			TOFUId:    "newtid",
			ExpiresAt: time.Now().Add(time.Minute),
		},
	}
	b.stateMu.Unlock()

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		CallbackQuery: &bale.CallbackQuery{
			ID:      "cb1",
			From:    bale.User{ID: uid},
			Message: &bale.Message{MessageID: 10, Chat: bale.Chat{ID: uid, Type: "private"}},
			Data:    "tofu:n:oldtid",
		},
	})
	b.stateMu.Lock()
	stillPresent := b.states[uid] != nil && b.states[uid].pending != nil && b.states[uid].pending.TOFUId == "newtid"
	b.stateMu.Unlock()
	if !stillPresent {
		t.Fatalf("stale tofu:n wiped newer pending state")
	}
	if len(api.answered) == 0 || api.answered[0].Text != "Prompt expired" {
		t.Fatalf("expected Prompt expired callback answer, got %+v", api.answered)
	}
	b.clearState(uid)
	if string(newPW) != strings.Repeat("\x00", len(newPW)) {
		t.Fatalf("expected clearState to zero password")
	}
}

func TestAuthEd25519KeepsPendingAndOffersConnectNow(t *testing.T) {
	b, api := newTestBot(t)
	uid := int64(9000000000088)

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		Message: &bale.Message{
			MessageID: 1,
			From:      &bale.User{ID: uid},
			Chat:      bale.Chat{ID: uid, Type: "private"},
			Text:      "/connect root@203.0.113.10:22",
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 2,
		CallbackQuery: &bale.CallbackQuery{
			ID:      "cb2",
			From:    bale.User{ID: uid},
			Message: &bale.Message{MessageID: 2, Chat: bale.Chat{ID: uid, Type: "private"}},
			Data:    "auth:k",
		},
	})
	b.stateMu.Lock()
	kept := b.states[uid] != nil && b.states[uid].pending != nil && b.states[uid].pending.Host == "203.0.113.10"
	b.stateMu.Unlock()
	if !kept {
		t.Fatalf("expected pending target preserved after initial Ed25519 keygen")
	}
	last := api.sent[len(api.sent)-1]
	if last.ReplyMarkup == nil || last.ReplyMarkup.InlineKeyboard[0][0].CallbackData != "auth:k" {
		t.Fatalf("expected Connect Now button with auth:k callback, got %+v", last.ReplyMarkup)
	}
}

func TestSessionCallbackClosedSessionRejected(t *testing.T) {
	b, api := newTestBot(t)
	uid := int64(9000000000099)

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		CallbackQuery: &bale.CallbackQuery{
			ID:      "cb3",
			From:    bale.User{ID: uid},
			Message: &bale.Message{MessageID: 5, Chat: bale.Chat{ID: uid, Type: "private"}},
			Data:    "s:999:cd:1",
		},
	})
	if len(api.answered) != 1 || api.answered[0].Text != "Session closed" {
		t.Fatalf("expected Session closed answer, got %+v", api.answered)
	}
}

func startBotMockSSHSFTP(t *testing.T, expectedUser, expectedPass string, expectedPub ssh.PublicKey) (string, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host keygen: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	handler := sftp.InMemHandler()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(pass) == expectedPass {
				return nil, nil
			}
			return nil, errors.New("bad password")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == expectedUser && expectedPub != nil && string(key.Marshal()) == string(expectedPub.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("bad key")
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
							switch req.Type {
							case "subsystem":
								if len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
									_ = req.Reply(true, nil)
									srv := sftp.NewRequestServer(ch, handler)
									_ = srv.Serve()
									_ = srv.Close()
									return
								}
								_ = req.Reply(false, nil)
							case "exec":
								cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
								cmd := string(req.Payload[4 : 4+cmdLen])
								_ = req.Reply(true, nil)
								if strings.Contains(cmd, "biglog") {
									_, _ = io.WriteString(ch, strings.Repeat("INFO key=AKIAIOSFODNN7EXAMPLE\n", 200))
								} else {
									_, _ = io.WriteString(ch, "ok:"+cmd+"\n")
								}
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

func newTestBotWithLocalDial(t *testing.T, allowIDs map[int64]struct{}, maxDL int64) (*Bot, *mockAPI, *sshx.Manager) {
	t.Helper()
	if allowIDs == nil {
		allowIDs = map[int64]struct{}{}
	}
	cfg := &config.Config{
		BotToken:          "123:TEST",
		MaxSessionsUser:   2,
		MaxTotalSessions:  10,
		IdleTimeout:       15 * time.Minute,
		ConnectTimeout:    5 * time.Second,
		CmdTimeout:        5 * time.Second,
		MaxOutputBytes:    64 << 10,
		MaxUploadBytes:    1 << 20,
		MaxDownloadBytes:  maxDL,
		MaxKeyUploadBytes: 64 << 10,
		EditDebounce:      1200 * time.Millisecond,
		GlobalRatePerSec:  100,
		PerUserRatePerSec: 100,
		PerUserBurst:      20,
		AllowedUserIDs:    allowIDs,
	}
	mgr, err := sshx.NewManager(sshx.ManagerConfig{
		MaxPerUser:     2,
		MaxTotal:       10,
		IdleTimeout:    15 * time.Minute,
		ConnectTimeout: 5 * time.Second,
		CmdTimeout:     5 * time.Second,
		MaxOutputBytes: 64 << 10,
		DialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(mgr.Close)
	q := bale.NewQueue(100, 100, 20, 1200*time.Millisecond)
	t.Cleanup(q.Close)
	api := &mockAPI{files: make(map[string][]byte)}
	b := New(cfg, api, q, mgr, nil)
	t.Cleanup(b.Shutdown)
	return b, api, mgr
}

func findButtonCB(markup *bale.InlineKeyboardMarkup, labelSubstr string) string {
	if markup == nil {
		return ""
	}
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			if strings.Contains(btn.Text, labelSubstr) {
				return btn.CallbackData
			}
		}
	}
	return ""
}

func TestEndToEndSSHAndSFTPGatewayFlow(t *testing.T) {
	addr, stop := startBotMockSSHSFTP(t, "alice", "pw123", nil)
	defer stop()

	b, api, mgr := newTestBotWithLocalDial(t, nil, 128)
	uid := int64(9000000000100)

	// 1. /connect -> auth:p -> password deleted -> TOFU prompt -> tofu:y:
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		Message: &bale.Message{
			MessageID: 1, From: &bale.User{ID: uid},
			Chat: bale.Chat{ID: uid, Type: "private"}, Text: "/connect alice@" + addr,
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 2,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-p", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 10, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "auth:p",
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 3,
		Message: &bale.Message{
			MessageID: 99, From: &bale.User{ID: uid},
			Chat: bale.Chat{ID: uid, Type: "private"}, Text: "pw123",
		},
	})
	api.mu.Lock()
	deletedPW := len(api.deleted) == 1 && api.deleted[0][1] == 99
	tofuCB := findButtonCB(api.sent[len(api.sent)-1].ReplyMarkup, "Trust")
	api.mu.Unlock()
	if !deletedPW || tofuCB == "" {
		t.Fatalf("expected password message deleted (%v) and TOFU button (%q)", deletedPW, tofuCB)
	}

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 4,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-y", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 11, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: tofuCB,
		},
	})
	sess, err := mgr.ActiveSession(uid)
	if err != nil {
		t.Fatalf("expected active session after TOFU confirm: %v", err)
	}

	// 2. Seed .env, binary, id_rsa, and oversized files via SFTP.
	if _, err := sess.WriteFile("/", ".env", []byte("SECRET_KEY=supersecret\nHOST=db.internal\n")); err != nil {
		t.Fatalf("WriteFile .env: %v", err)
	}
	if _, err := sess.WriteFile("/", "bin.dat", []byte{0x00, 0x01, 0x02, 0xff}); err != nil {
		t.Fatalf("WriteFile bin.dat: %v", err)
	}
	if _, err := sess.WriteFile("/", "id_rsa", []byte("fake private key")); err != nil {
		t.Fatalf("WriteFile id_rsa: %v", err)
	}
	if _, err := sess.WriteFile("/", "big.bin", []byte(strings.Repeat("Z", 300))); err != nil {
		t.Fatalf("WriteFile big.bin: %v", err)
	}

	// Refresh browser to tokenize seeded files.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 5,
		Message: &bale.Message{
			MessageID: 5, From: &bale.User{ID: uid},
			Chat: bale.Chat{ID: uid, Type: "private"}, Text: "/files",
		},
	})
	api.mu.Lock()
	browserMarkup := api.sent[len(api.sent)-1].ReplyMarkup
	api.mu.Unlock()
	envTok := strings.TrimPrefix(findButtonCB(browserMarkup, ".env"), "s:"+sess.ID+":fi:")
	binTok := strings.TrimPrefix(findButtonCB(browserMarkup, "bin.dat"), "s:"+sess.ID+":fi:")
	keyTok := strings.TrimPrefix(findButtonCB(browserMarkup, "id_rsa"), "s:"+sess.ID+":fi:")
	bigTok := strings.TrimPrefix(findButtonCB(browserMarkup, "big.bin"), "s:"+sess.ID+":fi:")

	// 3. Preview .env (redacted), binary (notice), download .env (.redacted), block id_rsa, reject oversized.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 6,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-vw-env", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 20, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + sess.ID + ":vw:" + envTok,
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 7,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-vw-bin", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 21, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + sess.ID + ":vw:" + binTok,
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 8,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-dl-env", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 22, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + sess.ID + ":dl:" + envTok,
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 9,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-dl-key", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 23, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + sess.ID + ":dl:" + keyTok,
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 10,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-dl-big", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 24, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + sess.ID + ":dl:" + bigTok,
		},
	})

	api.mu.Lock()
	var sawRedactedEnvPreview, sawBinaryNotice bool
	for _, ed := range api.edited {
		if strings.Contains(ed.Text, "HOST=[REDACTED]") && !strings.Contains(ed.Text, "supersecret") {
			sawRedactedEnvPreview = true
		}
		if strings.Contains(ed.Text, "Binary file detected") {
			sawBinaryNotice = true
		}
	}
	var sawEnvDoc bool
	for _, d := range api.docs {
		if d.filename == ".env.redacted" && !strings.Contains(string(d.data), "supersecret") && strings.Contains(string(d.data), "HOST=[REDACTED]") {
			sawEnvDoc = true
		}
	}
	api.mu.Unlock()
	if !sawRedactedEnvPreview || !sawBinaryNotice || !sawEnvDoc {
		t.Fatalf("SFTP preview/download checks failed: envPreview=%v binNotice=%v envDoc=%v", sawRedactedEnvPreview, sawBinaryNotice, sawEnvDoc)
	}

	// 4. Upload document into session cwd.
	api.mu.Lock()
	api.files["upl1"] = []byte("hello upload")
	api.mu.Unlock()
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 11,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-upl", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 25, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + sess.ID + ":upl",
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 12,
		Message: &bale.Message{
			MessageID: 26, From: &bale.User{ID: uid},
			Chat:     bale.Chat{ID: uid, Type: "private"},
			Document: &bale.Document{FileID: "upl1", FileName: "note*1.txt", FileSize: 12},
		},
	})
	uploaded, _, _, err := sess.ReadFile("/note*1.txt", 100)
	if err != nil || string(uploaded) != "hello upload" {
		t.Fatalf("expected uploaded file readable via SFTP, got %q err=%v", uploaded, err)
	}

	// 5. Run multi-page command -> auto-attaches redacted .log file.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 13,
		Message: &bale.Message{
			MessageID: 27, From: &bale.User{ID: uid},
			Chat: bale.Chat{ID: uid, Type: "private"}, Text: "biglog",
		},
	})
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		api.mu.Lock()
		docCount := len(api.docs)
		api.mu.Unlock()
		if docCount >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	api.mu.Lock()
	var sawRedactedLog bool
	for _, d := range api.docs {
		if strings.HasSuffix(d.filename, ".log") && !strings.Contains(string(d.data), "AKIAIOSFODNN7EXAMPLE") && strings.Contains(string(d.data), "[REDACTED]") {
			sawRedactedLog = true
		}
	}
	api.mu.Unlock()
	if !sawRedactedLog {
		t.Fatalf("expected auto-attached redacted .log document")
	}

	// 6. Disconnect via inline button.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 14,
		CallbackQuery: &bale.CallbackQuery{
			ID: "cb-disc", From: bale.User{ID: uid},
			Message: &bale.Message{MessageID: 28, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + sess.ID + ":disc",
		},
	})
	if _, err := mgr.ActiveSession(uid); err == nil {
		t.Fatalf("expected disconnected after disc button")
	}
}

func TestStepConnectingBlocksDoubleSentPasswordAndAllowlist(t *testing.T) {
	b, api, _ := newTestBotWithLocalDial(t, map[int64]struct{}{100: {}}, 1024)

	// Denied user on message and callback.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		Message:  &bale.Message{MessageID: 1, From: &bale.User{ID: 999}, Chat: bale.Chat{ID: 999, Type: "private"}, Text: "/start"},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      2,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-deny", From: bale.User{ID: 999}, Message: &bale.Message{MessageID: 2, Chat: bale.Chat{ID: 999, Type: "private"}}, Data: "kgen"},
	})
	if len(api.sent) != 1 || !strings.Contains(api.sent[0].Text, "Access denied") {
		t.Fatalf("expected Access denied reply, got %+v", api.sent)
	}
	if len(api.answered) != 1 || api.answered[0].Text != "Access denied" {
		t.Fatalf("expected Access denied callback answer, got %+v", api.answered)
	}

	// stepConnecting deletes double-sent password message best-effort.
	b.stateMu.Lock()
	b.states[100] = &userState{step: stepConnecting, connectID: "cid", expiresAt: time.Now().Add(time.Minute)}
	b.stateMu.Unlock()
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 3,
		Message:  &bale.Message{MessageID: 77, From: &bale.User{ID: 100}, Chat: bale.Chat{ID: 100, Type: "private"}, Text: "my-password-again"},
	})
	if len(api.deleted) != 1 || api.deleted[0][1] != 77 {
		t.Fatalf("expected double-sent message deleted best-effort during connecting, got %+v", api.deleted)
	}
	if !strings.Contains(api.sent[len(api.sent)-1].Text, "Connection in progress") {
		t.Fatalf("expected connecting guard message, got %q", api.sent[len(api.sent)-1].Text)
	}

	// parseTarget rejects multi-colon invalid host and control chars.
	if _, _, _, err := parseTarget("root@host:22:33"); err == nil {
		t.Fatalf("expected multi-colon host rejected")
	}
	if _, _, _, err := parseTarget("root\x00@example.com:22"); err == nil {
		t.Fatalf("expected control char in username rejected")
	}
}

func TestEncryptedKeyUploadPassphraseFlow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test-key", []byte("unlockme"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	encPEM := pem.EncodeToMemory(block)

	addr, stop := startBotMockSSHSFTP(t, "carol", "", sshPub)
	defer stop()

	b, api, mgr := newTestBotWithLocalDial(t, nil, 1024)
	uid := int64(9000000000200)
	api.mu.Lock()
	api.files["k1"] = encPEM
	api.mu.Unlock()

	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 1,
		Message:  &bale.Message{MessageID: 1, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "/connect carol@" + addr},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      2,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-u", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 2, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "auth:u"},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 3,
		Message: &bale.Message{
			MessageID: 30, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"},
			Document: &bale.Document{FileID: "k1", FileName: "id_ed25519", FileSize: int64(len(encPEM))},
		},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 4,
		Message:  &bale.Message{MessageID: 31, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "unlockme"},
	})
	api.mu.Lock()
	tofuCB := findButtonCB(api.sent[len(api.sent)-1].ReplyMarkup, "Trust")
	delCount := len(api.deleted)
	api.mu.Unlock()
	if delCount != 2 || tofuCB == "" {
		t.Fatalf("expected key doc and passphrase deleted (got %d) and TOFU prompt (%q)", delCount, tofuCB)
	}
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      5,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-y", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 32, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: tofuCB},
	})
	if _, err := mgr.ActiveSession(uid); err != nil {
		t.Fatalf("expected active session after encrypted key auth: %v", err)
	}
}

func TestBotCommandsBrowserNavigationSessionsAndForgetHost(t *testing.T) {
	addr, stop := startBotMockSSHSFTP(t, "alice", "pw123", nil)
	defer stop()

	b, api, mgr := newTestBotWithLocalDial(t, nil, 1024)
	uid := int64(9000000000300)

	// /start, /help, /sessions (empty), unknown command, /cancel, /disconnect (none).
	for _, cmd := range []string{"/start", "/help", "/sessions", "/nope", "/cancel", "/disconnect", "/forgethost", "/forgethost bad:host:extra"} {
		b.HandleUpdate(context.Background(), bale.Update{
			UpdateID: 1,
			Message:  &bale.Message{MessageID: 1, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: cmd},
		})
	}
	// Interactive /connect (no arg) -> target -> auth:p -> pw -> TOFU -> connect.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 2,
		Message:  &bale.Message{MessageID: 2, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "/connect"},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 3,
		Message:  &bale.Message{MessageID: 3, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "alice@" + addr},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      4,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-p", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 4, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "auth:p"},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 5,
		Message:  &bale.Message{MessageID: 5, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "pw123"},
	})
	api.mu.Lock()
	tofuCB := findButtonCB(api.sent[len(api.sent)-1].ReplyMarkup, "Trust")
	api.mu.Unlock()
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      6,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-y", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 6, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: tofuCB},
	})
	s1, err := mgr.ActiveSession(uid)
	if err != nil {
		t.Fatalf("expected session s1: %v", err)
	}

	// Open a second session (already TOFU trusted!), then switch via /sessions and close via cls:.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 7,
		Message:  &bale.Message{MessageID: 7, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "/connect alice@" + addr},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      8,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-p2", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 8, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "auth:p"},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 9,
		Message:  &bale.Message{MessageID: 9, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "pw123"},
	})
	s2, err := mgr.ActiveSession(uid)
	if err != nil || s2.ID == s1.ID {
		t.Fatalf("expected second session s2: s2=%v err=%v", s2, err)
	}

	// /sessions + ses: + cls:
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 10,
		Message:  &bale.Message{MessageID: 10, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "/sessions"},
	})
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      11,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-ses", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 11, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "ses:" + s1.ID},
	})
	if cur, _ := mgr.ActiveSession(uid); cur == nil || cur.ID != s1.ID {
		t.Fatalf("expected active session switched to s1")
	}
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      12,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-cls", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 12, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "cls:" + s2.ID},
	})
	if _, err := mgr.GetSession(uid, s2.ID); err == nil {
		t.Fatalf("expected s2 closed")
	}

	// Browser navigation callbacks: srt:s, pg:0, ref, up, back, plus file info view.
	if _, err := s1.WriteFile("/", "readme.txt", []byte("hi")); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	for _, act := range []string{"srt:s", "pg:0", "ref", "up", "back"} {
		b.HandleUpdate(context.Background(), bale.Update{
			UpdateID:      13,
			CallbackQuery: &bale.CallbackQuery{ID: "cb-" + act, From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 13, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: "s:" + s1.ID + ":" + act},
		})
	}
	// Tap file details button.
	api.mu.Lock()
	fiCB := findButtonCB(api.edited[len(api.edited)-1].ReplyMarkup, "readme.txt")
	api.mu.Unlock()
	if fiCB == "" {
		t.Fatalf("expected readme.txt button in browser view")
	}
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID:      14,
		CallbackQuery: &bale.CallbackQuery{ID: "cb-fi", From: bale.User{ID: uid}, Message: &bale.Message{MessageID: 14, Chat: bale.Chat{ID: uid, Type: "private"}}, Data: fiCB},
	})

	// /forgethost removes pinned host key.
	b.HandleUpdate(context.Background(), bale.Update{
		UpdateID: 15,
		Message:  &bale.Message{MessageID: 15, From: &bale.User{ID: uid}, Chat: bale.Chat{ID: uid, Type: "private"}, Text: "/forgethost " + addr},
	})
	api.mu.Lock()
	lastText := api.sent[len(api.sent)-1].Text
	api.mu.Unlock()
	if !strings.Contains(lastText, "Removed pinned host key") {
		t.Fatalf("expected host key removed confirmation, got %q", lastText)
	}

	// Expired stepConnecting state is cleaned by reapExpiredStates.
	b.stateMu.Lock()
	b.states[uid] = &userState{step: stepConnecting, connectID: "old", expiresAt: time.Now().Add(-time.Second)}
	b.stateMu.Unlock()
	b.reapExpiredStates()
	b.stateMu.Lock()
	_, exists := b.states[uid]
	b.stateMu.Unlock()
	if exists {
		t.Fatalf("expected expired stepConnecting state reaped")
	}
}
