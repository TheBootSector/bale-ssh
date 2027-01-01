package bot

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/config"
	"github.com/TheBootSector/bale-ssh/internal/sshx"
)

type mockAPI struct {
	mu       sync.Mutex
	sent     []bale.SendMessageRequest
	edited   []bale.EditMessageTextRequest
	deleted  [][2]int64
	answered []bale.AnswerCallbackQueryRequest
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

func (m *mockAPI) SendDocument(_ context.Context, chatID int64, _ string, _ []byte, _ string, _ *bale.InlineKeyboardMarkup) (*bale.Message, error) {
	return &bale.Message{MessageID: 999, Chat: bale.Chat{ID: chatID, Type: "private"}}, nil
}

func (m *mockAPI) GetFile(_ context.Context, _ string) (*bale.File, error) {
	return &bale.File{}, nil
}

func (m *mockAPI) DownloadFile(_ context.Context, _ string, _ int64) ([]byte, error) {
	return nil, nil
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
