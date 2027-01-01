package bot

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/config"
	"github.com/TheBootSector/bale-ssh/internal/output"
	"github.com/TheBootSector/bale-ssh/internal/redact"
	"github.com/TheBootSector/bale-ssh/internal/relay"
	"github.com/TheBootSector/bale-ssh/internal/sshx"
	"golang.org/x/crypto/ssh"
)

const (
	pendingTTL          = 2 * time.Minute
	previewMaxBytes     = 64 << 10
	defaultBrowserItems = 8
)

// API defines the Bale client operations consumed by Bot (allows unit test mocks).
type API interface {
	SendMessage(ctx context.Context, req bale.SendMessageRequest) (*bale.Message, error)
	EditMessageText(ctx context.Context, req bale.EditMessageTextRequest) (*bale.Message, error)
	DeleteMessageBestEffort(ctx context.Context, chatID, messageID int64) error
	AnswerCallbackQuery(ctx context.Context, req bale.AnswerCallbackQueryRequest) error
	SendDocument(ctx context.Context, chatID int64, filename string, data []byte, caption string, markup *bale.InlineKeyboardMarkup) (*bale.Message, error)
	GetFile(ctx context.Context, fileID string) (*bale.File, error)
	DownloadFile(ctx context.Context, filePath string, maxBytes int64) ([]byte, error)
}

type inputStep int

const (
	stepNone inputStep = iota
	stepAwaitTarget
	stepAwaitAuthMethod
	stepAwaitPassword
	stepAwaitKeyUpload
	stepAwaitKeyPassphrase
	stepAwaitUploadFile
	stepConnecting
)

type pendingConnect struct {
	Host          string
	Port          int
	Username      string
	AuthMethod    string
	Password      []byte
	RawKey        []byte
	Signer        ssh.Signer
	SignerCleanup func()
	TOFUId        string
	TOFUB64       string
	ExpiresAt     time.Time
}

func (p *pendingConnect) wipe() {
	if p == nil {
		return
	}
	sshx.ZeroBytes(p.Password)
	p.Password = nil
	sshx.ZeroBytes(p.RawKey)
	p.RawKey = nil
	if p.SignerCleanup != nil {
		p.SignerCleanup()
		p.SignerCleanup = nil
	}
	p.Signer = nil
	p.TOFUId = ""
	p.TOFUB64 = ""
}

type userState struct {
	step            inputStep
	pending         *pendingConnect
	uploadSessionID string
	connectID       string
	expiresAt       time.Time
}

type outputCache struct {
	UserID    int64
	Command   string
	Paginated output.Paginated
	ExitCode  int
	Duration  time.Duration
	Canceled  bool
	Truncated bool
	Page      int
}

// Bot coordinates Bale updates, per-user pending state, rate-limited sends,
// and the multi-tenant SSH/SFTP manager.
type Bot struct {
	cfg     *config.Config
	api     API
	queue   *bale.Queue
	sshMgr  *sshx.Manager
	relay   *relay.Handler
	logger  *slog.Logger
	baseCtx context.Context
	cancel  context.CancelFunc

	stateMu sync.Mutex
	states  map[int64]*userState
	outputs map[string]*outputCache
	wg      sync.WaitGroup
}

// New constructs a Bot instance.
func New(cfg *config.Config, api API, queue *bale.Queue, sshMgr *sshx.Manager, logger *slog.Logger) *Bot {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Bot{
		cfg:     cfg,
		api:     api,
		queue:   queue,
		sshMgr:  sshMgr,
		logger:  logger,
		baseCtx: ctx,
		cancel:  cancel,
		states:  make(map[int64]*userState),
		outputs: make(map[string]*outputCache),
	}
}

// Shutdown cancels background command workers and wipes all pending RAM credentials.
func (b *Bot) Shutdown() {
	b.cancel()
	b.wg.Wait()

	b.stateMu.Lock()
	for uid, st := range b.states {
		st.pending.wipe()
		delete(b.states, uid)
	}
	b.outputs = make(map[string]*outputCache)
	b.stateMu.Unlock()
}

// SetRelay attaches an optional AES-256-GCM encrypted relay handler.
func (b *Bot) SetRelay(r *relay.Handler) {
	b.relay = r
}

func (b *Bot) miniAppLaunchURL() string {
	if b.cfg == nil || !b.cfg.MiniAppEnabled || b.cfg.MiniAppURL == "" {
		return ""
	}
	return b.cfg.MiniAppURL
}

// HandleUpdate processes a single incoming Bale Update.
func (b *Bot) HandleUpdate(ctx context.Context, upd bale.Update) {
	b.reapExpiredStates()

	switch {
	case upd.CallbackQuery != nil:
		b.handleCallback(ctx, upd.CallbackQuery)
	case upd.ChannelPost != nil:
		if b.relay != nil && b.relay.HandlesChat(upd.ChannelPost.Chat.ID) {
			b.relay.HandleMessage(ctx, upd.ChannelPost)
		}
	case upd.Message != nil:
		b.handleMessage(ctx, upd.Message)
	}
}

func (b *Bot) reapExpiredStates() {
	now := time.Now()
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	for uid, st := range b.states {
		expired := (st.pending != nil && now.After(st.pending.ExpiresAt)) ||
			(!st.expiresAt.IsZero() && now.After(st.expiresAt))
		if expired {
			st.pending.wipe()
			st.pending = nil
			st.step = stepNone
			delete(b.states, uid)
		}
	}
	for sid, cached := range b.outputs {
		if _, err := b.sshMgr.GetSession(cached.UserID, sid); err != nil {
			delete(b.outputs, sid)
		}
	}
}

func (b *Bot) clearState(userID int64) {
	b.stateMu.Lock()
	if st, ok := b.states[userID]; ok {
		st.pending.wipe()
		delete(b.states, userID)
	}
	b.stateMu.Unlock()
}

func (b *Bot) send(ctx context.Context, userID, chatID int64, text string, markup *bale.InlineKeyboardMarkup) (*bale.Message, error) {
	var sent *bale.Message
	err := b.queue.Do(ctx, userID, func(c context.Context) error {
		var e error
		sent, e = b.api.SendMessage(c, bale.SendMessageRequest{
			ChatID:      chatID,
			Text:        output.Clamp(text, 4000),
			ReplyMarkup: markup,
		})
		return e
	})
	return sent, err
}

func (b *Bot) editOrSend(ctx context.Context, userID, chatID, messageID int64, text string, markup *bale.InlineKeyboardMarkup) (int64, error) {
	text = output.Clamp(text, 4000)
	if messageID > 0 {
		key := bale.EditKey{ChatID: chatID, MessageID: messageID}
		err := b.queue.FlushEdit(ctx, key, userID, func(c context.Context) error {
			_, e := b.api.EditMessageText(c, bale.EditMessageTextRequest{
				ChatID:      chatID,
				MessageID:   messageID,
				Text:        text,
				ReplyMarkup: markup,
			})
			return e
		})
		if err == nil {
			return messageID, nil
		}
		if isNotModifiedErr(err) {
			return messageID, nil
		}
	}
	sent, err := b.send(ctx, userID, chatID, text, markup)
	if err != nil {
		return 0, err
	}
	return sent.MessageID, nil
}

func isNotModifiedErr(err error) bool {
	var apiErr *bale.APIError
	if errors.As(err, &apiErr) {
		return strings.Contains(strings.ToLower(apiErr.Description), "not modified")
	}
	return false
}

func (b *Bot) deleteBestEffort(ctx context.Context, chatID, messageID int64) {
	if messageID <= 0 {
		return
	}
	_ = b.api.DeleteMessageBestEffort(ctx, chatID, messageID)
}

func (b *Bot) answerCB(ctx context.Context, cbID, text string, alert bool) {
	if cbID == "" {
		return
	}
	_ = b.api.AnswerCallbackQuery(ctx, bale.AnswerCallbackQueryRequest{
		CallbackQueryID: cbID,
		Text:            text,
		ShowAlert:       alert,
	})
}

func (b *Bot) handleMessage(ctx context.Context, msg *bale.Message) {
	// Strict multi-tenant invariant: private chats only.
	if msg.Chat.Type != "private" || msg.From == nil {
		return
	}
	userID := msg.From.ID
	chatID := msg.Chat.ID

	if !b.cfg.IsUserAllowed(userID) {
		_, _ = b.send(ctx, userID, chatID, "Access denied: this gateway instance is restricted.", nil)
		return
	}

	text := strings.TrimSpace(msg.Text)

	// Intercept encrypted relay frames before command routing when relay is configured on this chat.
	if b.relay != nil && b.relay.HandlesChat(chatID) && relay.IsRelayFrame(text) {
		b.relay.HandleMessage(ctx, msg)
		return
	}

	// Handle slash commands first regardless of current prompt step.
	if strings.HasPrefix(text, "/") {
		cmd, arg := splitCommand(text)
		b.handleCommand(ctx, userID, chatID, msg.MessageID, cmd, arg)
		return
	}

	b.stateMu.Lock()
	var step inputStep
	if st := b.states[userID]; st != nil {
		step = st.step
	}
	b.stateMu.Unlock()

	switch step {
	case stepAwaitTarget:
		b.beginTargetSelection(ctx, userID, chatID, text)
		return
	case stepAwaitPassword:
		// Best-effort deletion of password message immediately.
		b.deleteBestEffort(ctx, chatID, msg.MessageID)
		b.handlePasswordInput(ctx, userID, chatID, text)
		return
	case stepAwaitKeyUpload:
		if msg.Document == nil {
			_, _ = b.send(ctx, userID, chatID, "Please upload your private key as a file attachment, or /cancel.", nil)
			return
		}
		b.deleteBestEffort(ctx, chatID, msg.MessageID)
		b.handleKeyUpload(ctx, userID, chatID, msg.Document)
		return
	case stepAwaitKeyPassphrase:
		b.deleteBestEffort(ctx, chatID, msg.MessageID)
		b.handleKeyPassphrase(ctx, userID, chatID, text)
		return
	case stepAwaitUploadFile:
		if msg.Document == nil {
			_, _ = b.send(ctx, userID, chatID, "Please send a file document to upload into the current directory, or /cancel.", nil)
			return
		}
		b.handleSFTPUpload(ctx, userID, chatID, msg.Document)
		return
	case stepConnecting:
		// Guard against double-sent passwords executing on another active session.
		b.deleteBestEffort(ctx, chatID, msg.MessageID)
		_, _ = b.send(ctx, userID, chatID, "Connection in progress. Please wait or send /cancel.", nil)
		return
	}

	// Plain document outside upload flow gives a helpful hint.
	if msg.Document != nil {
		_, _ = b.send(ctx, userID, chatID, "To upload a file, tap Upload Here inside /files first.", nil)
		return
	}

	if text == "" {
		return
	}

	// Execute plain text as a shell command on the user's active session.
	sess, err := b.sshMgr.ActiveSession(userID)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, "Not connected. Use /connect user@host:port to open a session.", nil)
		return
	}
	b.deleteBestEffort(ctx, chatID, msg.MessageID)
	b.startCommand(userID, chatID, sess, text)
}

func (b *Bot) handleCommand(ctx context.Context, userID, chatID, msgID int64, cmd, arg string) {
	switch cmd {
	case "/start":
		text, markup := welcomeView()
		_, _ = b.send(ctx, userID, chatID, text, markup)
	case "/help":
		_, _ = b.send(ctx, userID, chatID, helpText(b.miniAppLaunchURL() != ""), nil)
	case "/terminal":
		launchURL := b.miniAppLaunchURL()
		if launchURL == "" {
			_, _ = b.send(ctx, userID, chatID, "Interactive Mini App terminal is not enabled on this gateway.", nil)
			return
		}
		sess, err := b.sshMgr.ActiveSession(userID)
		if err != nil {
			_, _ = b.send(ctx, userID, chatID, "No active SSH session. Use /connect first.", nil)
			return
		}
		text, markup := terminalView(sess, launchURL)
		_, _ = b.send(ctx, userID, chatID, text, markup)
	case "/keygen":
		k, created, err := b.sshMgr.KeyVault.GetOrCreate(userID)
		if err != nil {
			_, _ = b.send(ctx, userID, chatID, "Failed to generate Ed25519 key.", nil)
			return
		}
		text, markup := keygenView(k, created)
		_, _ = b.send(ctx, userID, chatID, text, markup)
	case "/keyclear":
		if b.sshMgr.KeyVault.Clear(userID) {
			_, _ = b.send(ctx, userID, chatID, "Your RAM-only Ed25519 key has been wiped.", nil)
		} else {
			_, _ = b.send(ctx, userID, chatID, "No active ephemeral key to wipe.", nil)
		}
	case "/connect":
		b.clearState(userID)
		if arg == "" {
			b.stateMu.Lock()
			b.states[userID] = &userState{
				step:    stepAwaitTarget,
				pending: &pendingConnect{ExpiresAt: time.Now().Add(pendingTTL)},
			}
			b.stateMu.Unlock()
			_, _ = b.send(ctx, userID, chatID, "Send target server as user@host:port (example: root@203.0.113.10:22), or /cancel.", nil)
			return
		}
		b.beginTargetSelection(ctx, userID, chatID, arg)
	case "/files", "/ls":
		sess, err := b.sshMgr.ActiveSession(userID)
		if err != nil {
			_, _ = b.send(ctx, userID, chatID, "No active SSH session. Use /connect first.", nil)
			return
		}
		b.deleteBestEffort(ctx, chatID, msgID)
		b.showBrowser(ctx, userID, chatID, sess, "", sess.Browser.Page())
	case "/sessions":
		sessions, activeID := b.sshMgr.ListSessions(userID)
		text, markup := sessionsView(sessions, activeID)
		_, _ = b.send(ctx, userID, chatID, text, markup)
	case "/forgethost":
		if arg == "" {
			_, _ = b.send(ctx, userID, chatID, "Usage: /forgethost host[:port]", nil)
			return
		}
		_, host, port, err := parseTarget("u@" + arg)
		if err != nil {
			_, _ = b.send(ctx, userID, chatID, "Invalid host format. Example: /forgethost 203.0.113.10:22", nil)
			return
		}
		hp := sshx.NormalizeHostPort(host, port)
		removed, err := b.sshMgr.KnownHosts.Forget(userID, hp)
		if err != nil {
			_, _ = b.send(ctx, userID, chatID, "Failed to remove host key.", nil)
			return
		}
		if removed {
			_, _ = b.send(ctx, userID, chatID, "Removed pinned host key for "+inlineCode(hp)+".", nil)
		} else {
			_, _ = b.send(ctx, userID, chatID, "No pinned host key found for "+inlineCode(hp)+".", nil)
		}
	case "/cancel":
		b.clearState(userID)
		if sess, err := b.sshMgr.ActiveSession(userID); err == nil && sess.CancelRunning() {
			_, _ = b.send(ctx, userID, chatID, "Canceled running command and cleared pending input.", nil)
			return
		}
		_, _ = b.send(ctx, userID, chatID, "Cleared pending action.", nil)
	case "/disconnect":
		b.clearState(userID)
		targetID := arg
		if targetID == "" {
			if active, err := b.sshMgr.ActiveSession(userID); err == nil {
				targetID = active.ID
			}
		}
		if err := b.sshMgr.Disconnect(userID, targetID); err != nil {
			_, _ = b.send(ctx, userID, chatID, "No matching active session.", nil)
			return
		}
		b.clearSessionCache(targetID)
		_, _ = b.send(ctx, userID, chatID, "Disconnected and cleared RAM session credentials.", nil)
	default:
		_, _ = b.send(ctx, userID, chatID, "Unknown command. Use /help for available commands.", nil)
	}
}

func (b *Bot) beginTargetSelection(ctx context.Context, userID, chatID int64, raw string) {
	user, host, port, err := parseTarget(raw)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, err.Error()+"\nExample: root@203.0.113.10:22", nil)
		return
	}
	b.stateMu.Lock()
	if old := b.states[userID]; old != nil {
		old.pending.wipe()
	}
	b.states[userID] = &userState{
		step: stepAwaitAuthMethod,
		pending: &pendingConnect{
			Host:      host,
			Port:      port,
			Username:  user,
			ExpiresAt: time.Now().Add(pendingTTL),
		},
	}
	b.stateMu.Unlock()

	_, hasKey := b.sshMgr.KeyVault.Get(userID)
	text, markup := authMethodView(fmt.Sprintf("%s@%s", user, sshx.NormalizeHostPort(host, port)), hasKey)
	_, _ = b.send(ctx, userID, chatID, text, markup)
}

func (b *Bot) handlePasswordInput(ctx context.Context, userID, chatID int64, pw string) {
	if pw == "" {
		_, _ = b.send(ctx, userID, chatID, "Password cannot be empty. Try again or /cancel.", nil)
		return
	}

	connID := randomTokenID()
	b.stateMu.Lock()
	st := b.states[userID]
	if st == nil || st.pending == nil || st.step != stepAwaitPassword {
		b.stateMu.Unlock()
		return
	}
	p := st.pending
	p.AuthMethod = "password"
	p.Password = []byte(pw)
	p.ExpiresAt = time.Now().Add(pendingTTL)
	st.pending = nil
	st.step = stepConnecting
	st.connectID = connID
	st.expiresAt = p.ExpiresAt
	b.stateMu.Unlock()

	b.attemptConnect(ctx, userID, chatID, p, "", connID)
}

func (b *Bot) handleKeyUpload(ctx context.Context, userID, chatID int64, doc *bale.Document) {
	if doc.FileSize > b.cfg.MaxKeyUploadBytes {
		_, _ = b.send(ctx, userID, chatID, "Key file is too large (max 64 KiB).", nil)
		return
	}
	b.stateMu.Lock()
	origState := b.states[userID]
	var origPending *pendingConnect
	if origState != nil && origState.step == stepAwaitKeyUpload {
		origPending = origState.pending
	}
	b.stateMu.Unlock()
	if origPending == nil {
		return
	}

	fileInfo, err := b.api.GetFile(ctx, doc.FileID)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, "Could not fetch uploaded key file from Bale.", nil)
		return
	}
	if fileInfo.FileSize > b.cfg.MaxKeyUploadBytes {
		_, _ = b.send(ctx, userID, chatID, "Key file is too large (max 64 KiB).", nil)
		return
	}
	raw, err := b.api.DownloadFile(ctx, fileInfo.FilePath, b.cfg.MaxKeyUploadBytes)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, "Failed to download uploaded key file.", nil)
		return
	}

	signer, _, err := sshx.ParseUploadedPrivateKey(raw, nil)
	if err != nil {
		var ppErr *ssh.PassphraseMissingError
		if errors.As(err, &ppErr) {
			b.stateMu.Lock()
			if st := b.states[userID]; st == origState && st.pending == origPending && st.step == stepAwaitKeyUpload {
				origPending.RawKey = raw
				origPending.AuthMethod = "key"
				origPending.ExpiresAt = time.Now().Add(pendingTTL)
				st.step = stepAwaitKeyPassphrase
				st.expiresAt = origPending.ExpiresAt
			} else {
				sshx.ZeroBytes(raw)
				b.stateMu.Unlock()
				return
			}
			b.stateMu.Unlock()
			_, _ = b.send(ctx, userID, chatID, "Key is encrypted. Send its passphrase (message will be deleted best-effort) or /cancel.", nil)
			return
		}
		sshx.ZeroBytes(raw)
		_, _ = b.send(ctx, userID, chatID, "Could not parse uploaded private key. Send an OpenSSH/PEM key or /cancel.", nil)
		return
	}
	sshx.ZeroBytes(raw)

	connID := randomTokenID()
	b.stateMu.Lock()
	st := b.states[userID]
	if st != origState || st.pending != origPending || st.step != stepAwaitKeyUpload {
		b.stateMu.Unlock()
		return
	}
	p := st.pending
	sshx.ZeroBytes(p.Password)
	p.Password = nil
	sshx.ZeroBytes(p.RawKey)
	p.RawKey = nil
	if p.SignerCleanup != nil {
		p.SignerCleanup()
		p.SignerCleanup = nil
	}
	p.AuthMethod = "key"
	p.Signer = signer
	p.ExpiresAt = time.Now().Add(pendingTTL)
	st.pending = nil
	st.step = stepConnecting
	st.connectID = connID
	st.expiresAt = p.ExpiresAt
	b.stateMu.Unlock()

	b.attemptConnect(ctx, userID, chatID, p, "", connID)
}

func (b *Bot) handleKeyPassphrase(ctx context.Context, userID, chatID int64, passphrase string) {
	pwBytes := []byte(passphrase)
	defer sshx.ZeroBytes(pwBytes)

	b.stateMu.Lock()
	st := b.states[userID]
	if st == nil || st.pending == nil || st.step != stepAwaitKeyPassphrase || len(st.pending.RawKey) == 0 {
		b.stateMu.Unlock()
		return
	}
	p := st.pending
	raw := p.RawKey
	p.RawKey = nil
	st.pending = nil
	connID := randomTokenID()
	st.step = stepConnecting
	st.connectID = connID
	st.expiresAt = time.Now().Add(pendingTTL)
	b.stateMu.Unlock()

	defer sshx.ZeroBytes(raw)

	signer, _, err := sshx.ParseUploadedPrivateKey(raw, pwBytes)
	if err != nil {
		p.wipe()
		b.clearConnectState(userID, connID)
		_, _ = b.send(ctx, userID, chatID, "Failed to unlock private key with that passphrase.", nil)
		return
	}

	b.stateMu.Lock()
	st = b.states[userID]
	canceled := st == nil || st.connectID != connID
	b.stateMu.Unlock()
	if canceled {
		p.wipe()
		return
	}

	p.Signer = signer
	p.ExpiresAt = time.Now().Add(pendingTTL)
	b.attemptConnect(ctx, userID, chatID, p, "", connID)
}

func (b *Bot) clearConnectState(userID int64, connID string) {
	b.stateMu.Lock()
	if st := b.states[userID]; st != nil && (connID == "" || st.connectID == connID) {
		st.pending.wipe()
		delete(b.states, userID)
	}
	b.stateMu.Unlock()
}

func (b *Bot) attemptConnect(ctx context.Context, userID, chatID int64, p *pendingConnect, confirmedB64, connID string) {
	wipePending := true
	defer func() {
		if wipePending {
			p.wipe()
		}
	}()

	// Make a working copy of password so Connect can wipe it independently of TOFU retry.
	var pwCopy []byte
	if len(p.Password) > 0 {
		pwCopy = make([]byte, len(p.Password))
		copy(pwCopy, p.Password)
	}

	sess, err := b.sshMgr.Connect(ctx, sshx.ConnectRequest{
		UserID:           userID,
		ChatID:           chatID,
		Host:             p.Host,
		Port:             p.Port,
		Username:         p.Username,
		AuthMethod:       p.AuthMethod,
		Password:         pwCopy,
		Signer:           p.Signer,
		SignerCleanup:    p.SignerCleanup,
		ConfirmedHostB64: confirmedB64,
	})
	if err == nil {
		// Transfer ownership of SignerCleanup to the active session and wipe local pending state.
		p.SignerCleanup = nil
		b.clearConnectState(userID, connID)

		b.showBrowser(ctx, userID, chatID, sess, sess.CWD(), 0)
		return
	}

	var unk *sshx.HostKeyUnknownError
	if errors.As(err, &unk) {
		tid := randomTokenID()
		b.stateMu.Lock()
		st := b.states[userID]
		if connID != "" && (st == nil || st.connectID != connID) {
			b.stateMu.Unlock()
			return
		}
		p.TOFUId = tid
		p.TOFUB64 = unk.Base64Key
		p.ExpiresAt = time.Now().Add(pendingTTL)
		b.states[userID] = &userState{
			step:      stepNone,
			pending:   p,
			expiresAt: p.ExpiresAt,
		}
		b.stateMu.Unlock()
		wipePending = false

		text, markup := buildTOFUView(tid, unk.HostPort, unk.KeyType, unk.Fingerprint)
		_, _ = b.send(ctx, userID, chatID, text, markup)
		return
	}

	// Any other error: wipe pending credentials immediately (also via defer above for detached p).
	b.clearConnectState(userID, connID)
	var mm *sshx.HostKeyMismatchError
	if errors.As(err, &mm) {
		_, _ = b.send(ctx, userID, chatID,
			fmt.Sprintf("*SECURITY ALERT: Host key changed for %s*\nExpected: %s\nReceived: %s\n\nConnection aborted. If you rebuilt this server, run /forgethost %s.",
				inlineCode(mm.HostPort), inlineCode(mm.ExpectedFingerprint), inlineCode(mm.ActualFingerprint), inlineCode(mm.HostPort)),
			nil)
		return
	}
	b.logger.Info("ssh connect failed", "user_id", userID, "err", err)
	_, _ = b.send(ctx, userID, chatID, "Connection failed: "+redact.Sanitize(err.Error()), nil)
}

func (b *Bot) handleCallback(ctx context.Context, cb *bale.CallbackQuery) {
	if cb.Message == nil || cb.Message.Chat.Type != "private" || cb.From.ID == 0 {
		return
	}
	userID := cb.From.ID
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID
	data := cb.Data

	if !b.cfg.IsUserAllowed(userID) {
		b.answerCB(ctx, cb.ID, "Access denied", true)
		return
	}

	switch {
	case data == "noop":
		b.answerCB(ctx, cb.ID, "", false)
	case data == "help":
		b.answerCB(ctx, cb.ID, "", false)
		_, _ = b.send(ctx, userID, chatID, helpText(b.miniAppLaunchURL() != ""), nil)
	case data == "kgen":
		b.answerCB(ctx, cb.ID, "", false)
		k, created, err := b.sshMgr.KeyVault.GetOrCreate(userID)
		if err != nil {
			_, _ = b.send(ctx, userID, chatID, "Failed to generate key.", nil)
			return
		}
		text, markup := keygenView(k, created)
		_, _ = b.send(ctx, userID, chatID, text, markup)
	case data == "kclr":
		b.sshMgr.KeyVault.Clear(userID)
		b.answerCB(ctx, cb.ID, "Key wiped from RAM", false)
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, "Your RAM-only Ed25519 key has been wiped.", nil)
	case data == "cncl":
		b.clearState(userID)
		b.answerCB(ctx, cb.ID, "Canceled", false)
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, "Connection canceled.", nil)
	case data == "auth:k":
		b.answerCB(ctx, cb.ID, "", false)
		b.handleAuthEd25519(ctx, userID, chatID)
	case data == "auth:p":
		b.stateMu.Lock()
		st := b.states[userID]
		if st != nil && st.step == stepConnecting {
			b.stateMu.Unlock()
			b.answerCB(ctx, cb.ID, "Connection in progress", true)
			return
		}
		if st == nil || st.pending == nil {
			b.stateMu.Unlock()
			_, _ = b.send(ctx, userID, chatID, "Session expired. Run /connect again.", nil)
			return
		}
		st.step = stepAwaitPassword
		st.pending.ExpiresAt = time.Now().Add(pendingTTL)
		st.expiresAt = st.pending.ExpiresAt
		b.stateMu.Unlock()
		b.answerCB(ctx, cb.ID, "", false)
		_, _ = b.send(ctx, userID, chatID, "Send your SSH password now. Bot API is not E2EE; your message will be deleted best-effort. Use /cancel to abort.", nil)
	case data == "auth:u":
		b.stateMu.Lock()
		st := b.states[userID]
		if st != nil && st.step == stepConnecting {
			b.stateMu.Unlock()
			b.answerCB(ctx, cb.ID, "Connection in progress", true)
			return
		}
		if st == nil || st.pending == nil {
			b.stateMu.Unlock()
			_, _ = b.send(ctx, userID, chatID, "Session expired. Run /connect again.", nil)
			return
		}
		st.step = stepAwaitKeyUpload
		st.pending.ExpiresAt = time.Now().Add(pendingTTL)
		st.expiresAt = st.pending.ExpiresAt
		b.stateMu.Unlock()
		b.answerCB(ctx, cb.ID, "", false)
		_, _ = b.send(ctx, userID, chatID, "Upload your private key file (max 64 KiB). It stays only in RAM and will be deleted best-effort.", nil)
	case strings.HasPrefix(data, "tofu:y:"):
		tid := strings.TrimPrefix(data, "tofu:y:")
		connID := randomTokenID()
		b.stateMu.Lock()
		st := b.states[userID]
		if st == nil || st.pending == nil || st.pending.TOFUId != tid {
			b.stateMu.Unlock()
			b.answerCB(ctx, cb.ID, "Prompt expired", true)
			return
		}
		p := st.pending
		b64 := p.TOFUB64
		st.pending = nil
		st.step = stepConnecting
		st.connectID = connID
		st.expiresAt = time.Now().Add(pendingTTL)
		b.stateMu.Unlock()
		b.answerCB(ctx, cb.ID, "Connecting…", false)
		b.attemptConnect(ctx, userID, chatID, p, b64, connID)
	case strings.HasPrefix(data, "tofu:n:"):
		tid := strings.TrimPrefix(data, "tofu:n:")
		b.stateMu.Lock()
		st := b.states[userID]
		if st == nil || st.pending == nil || st.pending.TOFUId != tid {
			b.stateMu.Unlock()
			b.answerCB(ctx, cb.ID, "Prompt expired", true)
			return
		}
		st.pending.wipe()
		delete(b.states, userID)
		b.stateMu.Unlock()
		b.answerCB(ctx, cb.ID, "Canceled", false)
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, "Connection aborted; host key not trusted.", nil)
	case data == "slist":
		b.answerCB(ctx, cb.ID, "", false)
		sessions, activeID := b.sshMgr.ListSessions(userID)
		text, markup := sessionsView(sessions, activeID)
		_, _ = b.send(ctx, userID, chatID, text, markup)
	case strings.HasPrefix(data, "ses:"):
		sid := strings.TrimPrefix(data, "ses:")
		sess, err := b.sshMgr.SetActive(userID, sid)
		if err != nil {
			b.answerCB(ctx, cb.ID, "Session not found", true)
			return
		}
		b.answerCB(ctx, cb.ID, "Switched to #"+sid, false)
		b.showBrowser(ctx, userID, chatID, sess, sess.CWD(), sess.Browser.Page())
	case strings.HasPrefix(data, "cls:"):
		sid := strings.TrimPrefix(data, "cls:")
		if err := b.sshMgr.Disconnect(userID, sid); err != nil {
			b.answerCB(ctx, cb.ID, "Session not found", true)
			return
		}
		b.stateMu.Lock()
		if st := b.states[userID]; st != nil && st.step == stepAwaitUploadFile && st.uploadSessionID == sid {
			st.pending.wipe()
			delete(b.states, userID)
		}
		b.stateMu.Unlock()
		b.clearSessionCache(sid)
		b.answerCB(ctx, cb.ID, "Closed #"+sid, false)
		sessions, activeID := b.sshMgr.ListSessions(userID)
		text, markup := sessionsView(sessions, activeID)
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, text, markup)
	default:
		b.handleSessionCallback(ctx, cb, userID, chatID, msgID, data)
	}
}

func (b *Bot) handleAuthEd25519(ctx context.Context, userID, chatID int64) {
	b.stateMu.Lock()
	st := b.states[userID]
	if st != nil && st.step == stepConnecting {
		b.stateMu.Unlock()
		_, _ = b.send(ctx, userID, chatID, "Connection in progress. Please wait or /cancel.", nil)
		return
	}
	if st == nil || st.pending == nil {
		b.stateMu.Unlock()
		_, _ = b.send(ctx, userID, chatID, "Session expired. Run /connect again.", nil)
		return
	}
	p := st.pending
	b.stateMu.Unlock()

	k, created, err := b.sshMgr.KeyVault.GetOrCreate(userID)
	if err != nil {
		b.clearState(userID)
		_, _ = b.send(ctx, userID, chatID, "Failed to generate Ed25519 key.", nil)
		return
	}
	if created {
		b.stateMu.Lock()
		if st := b.states[userID]; st != nil && st.pending == p {
			p.ExpiresAt = time.Now().Add(pendingTTL)
			st.expiresAt = p.ExpiresAt
		}
		b.stateMu.Unlock()
		text, markup := keygenView(k, true)
		markup.InlineKeyboard = append([][]bale.InlineKeyboardButton{
			{{Text: "Connect Now (after adding key)", CallbackData: "auth:k", Style: "success"}},
		}, markup.InlineKeyboard...)
		_, _ = b.send(ctx, userID, chatID, text+"\n\nAdd the key above to your server, then tap Connect Now.", markup)
		return
	}

	signer, cleanup, err := k.Signer()
	if err != nil {
		b.clearState(userID)
		_, _ = b.send(ctx, userID, chatID, "Key unavailable. Run /keygen again.", nil)
		return
	}

	connID := randomTokenID()
	b.stateMu.Lock()
	st = b.states[userID]
	if st == nil || st.pending != p {
		b.stateMu.Unlock()
		cleanup()
		return
	}
	p.AuthMethod = "ed25519"
	p.Signer = signer
	p.SignerCleanup = cleanup
	p.ExpiresAt = time.Now().Add(pendingTTL)
	st.pending = nil
	st.step = stepConnecting
	st.connectID = connID
	st.expiresAt = p.ExpiresAt
	b.stateMu.Unlock()

	b.attemptConnect(ctx, userID, chatID, p, "", connID)
}

func parseSessionCB(data string) (sessionID, action string) {
	if strings.HasPrefix(data, "s:") {
		rest := strings.TrimPrefix(data, "s:")
		if idx := strings.IndexByte(rest, ':'); idx > 0 {
			return rest[:idx], rest[idx+1:]
		}
	}
	return "", data
}

func (b *Bot) handleSessionCallback(ctx context.Context, cb *bale.CallbackQuery, userID, chatID, msgID int64, rawData string) {
	sid, data := parseSessionCB(rawData)
	var (
		sess *sshx.Session
		err  error
	)
	if sid != "" {
		sess, err = b.sshMgr.GetSession(userID, sid)
		if err != nil {
			b.clearSessionCache(sid)
			b.answerCB(ctx, cb.ID, "Session closed", true)
			return
		}
	} else {
		sess, err = b.sshMgr.ActiveSession(userID)
		if err != nil {
			b.answerCB(ctx, cb.ID, "Not connected", true)
			return
		}
	}

	switch {
	case data == "disc":
		b.stateMu.Lock()
		if st := b.states[userID]; st != nil && st.step == stepAwaitUploadFile && st.uploadSessionID == sess.ID {
			st.pending.wipe()
			delete(b.states, userID)
		}
		b.stateMu.Unlock()
		_ = b.sshMgr.Disconnect(userID, sess.ID)
		b.clearSessionCache(sess.ID)
		b.answerCB(ctx, cb.ID, "Disconnected", false)
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, "Disconnected from "+inlineCode(sess.Target())+". RAM credentials wiped.", nil)
	case data == "ccmd":
		if sess.CancelRunning() {
			b.answerCB(ctx, cb.ID, "Stopping command…", false)
		} else {
			b.answerCB(ctx, cb.ID, "No running command", false)
		}
	case data == "up":
		b.answerCB(ctx, cb.ID, "", false)
		parent := path.Dir(sess.CWD())
		b.editBrowser(ctx, userID, chatID, msgID, sess, parent, 0)
	case data == "ref", data == "back":
		b.answerCB(ctx, cb.ID, "", false)
		b.editBrowser(ctx, userID, chatID, msgID, sess, sess.CWD(), sess.Browser.Page())
	case strings.HasPrefix(data, "srt:"):
		mode := sshx.SortMode(strings.TrimPrefix(data, "srt:"))
		sess.Browser.SetSort(mode)
		b.answerCB(ctx, cb.ID, "Sorted by "+mode.Label(), false)
		b.editBrowser(ctx, userID, chatID, msgID, sess, sess.CWD(), 0)
	case strings.HasPrefix(data, "pg:"):
		pg, err := strconv.Atoi(strings.TrimPrefix(data, "pg:"))
		if err != nil {
			b.answerCB(ctx, cb.ID, "Invalid page", true)
			return
		}
		b.answerCB(ctx, cb.ID, "", false)
		b.editBrowser(ctx, userID, chatID, msgID, sess, sess.CWD(), pg)
	case strings.HasPrefix(data, "cd:"):
		tok, err := strconv.Atoi(strings.TrimPrefix(data, "cd:"))
		if err != nil {
			b.answerCB(ctx, cb.ID, "Invalid entry", true)
			return
		}
		target, ok := sess.Browser.PathFor(tok)
		if !ok {
			b.answerCB(ctx, cb.ID, "Entry expired — refreshed", false)
			b.editBrowser(ctx, userID, chatID, msgID, sess, sess.CWD(), sess.Browser.Page())
			return
		}
		b.answerCB(ctx, cb.ID, "", false)
		b.editBrowser(ctx, userID, chatID, msgID, sess, target, 0)
	case strings.HasPrefix(data, "fi:"):
		tok, err := strconv.Atoi(strings.TrimPrefix(data, "fi:"))
		if err != nil {
			b.answerCB(ctx, cb.ID, "Invalid entry", true)
			return
		}
		target, ok := sess.Browser.PathFor(tok)
		if !ok {
			b.answerCB(ctx, cb.ID, "Entry expired — refreshed", false)
			b.editBrowser(ctx, userID, chatID, msgID, sess, sess.CWD(), sess.Browser.Page())
			return
		}
		info, err := sess.StatFile(target)
		if err != nil {
			b.answerCB(ctx, cb.ID, "Stat failed", true)
			return
		}
		b.answerCB(ctx, cb.ID, "", false)
		text, markup := fileInfoView(sess.ID, target, tok, info.Size())
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, text, markup)
	case strings.HasPrefix(data, "vw:"):
		b.handlePreview(ctx, cb.ID, userID, chatID, msgID, sess, strings.TrimPrefix(data, "vw:"))
	case strings.HasPrefix(data, "dl:"):
		b.handleDownload(ctx, cb.ID, userID, chatID, sess, strings.TrimPrefix(data, "dl:"))
	case data == "upl":
		b.stateMu.Lock()
		if old := b.states[userID]; old != nil {
			old.pending.wipe()
		}
		b.states[userID] = &userState{
			step:            stepAwaitUploadFile,
			pending:         &pendingConnect{ExpiresAt: time.Now().Add(pendingTTL)},
			uploadSessionID: sess.ID,
			expiresAt:       time.Now().Add(pendingTTL),
		}
		b.stateMu.Unlock()
		b.answerCB(ctx, cb.ID, "", false)
		_, _ = b.send(ctx, userID, chatID, "Send a file attachment to upload into "+inlineCode(sess.CWD())+", or /cancel.", nil)
	case strings.HasPrefix(data, "opg:"):
		pg, err := strconv.Atoi(strings.TrimPrefix(data, "opg:"))
		if err != nil {
			b.answerCB(ctx, cb.ID, "Invalid page", true)
			return
		}
		b.stateMu.Lock()
		cached := b.outputs[sess.ID]
		b.stateMu.Unlock()
		if cached == nil {
			b.answerCB(ctx, cb.ID, "No cached output", true)
			return
		}
		b.answerCB(ctx, cb.ID, "", false)
		text, markup := commandOutputView(sess, cached, pg)
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, text, markup)
	case data == "olog":
		b.stateMu.Lock()
		cached := b.outputs[sess.ID]
		b.stateMu.Unlock()
		if cached == nil || cached.Paginated.FullText == "" {
			b.answerCB(ctx, cb.ID, "No output to attach", true)
			return
		}
		b.answerCB(ctx, cb.ID, "Sending log…", false)
		b.sendLogDocument(ctx, userID, chatID, sess.ID, cached.Paginated.FullText)
	default:
		b.answerCB(ctx, cb.ID, "Unknown action", false)
	}
}

func (b *Bot) handlePreview(ctx context.Context, cbID string, userID, chatID, msgID int64, sess *sshx.Session, rawTok string) {
	tok, err := strconv.Atoi(rawTok)
	if err != nil {
		b.answerCB(ctx, cbID, "Invalid entry", true)
		return
	}
	target, ok := sess.Browser.PathFor(tok)
	if !ok {
		b.answerCB(ctx, cbID, "Entry expired", true)
		return
	}
	if redact.IsPrivateKeyFilename(target) {
		b.answerCB(ctx, cbID, "Blocked for security", true)
		return
	}
	data, _, truncated, err := sess.ReadFile(target, previewMaxBytes)
	if err != nil {
		b.answerCB(ctx, cbID, "Read failed", true)
		return
	}
	markup := &bale.InlineKeyboardMarkup{
		InlineKeyboard: [][]bale.InlineKeyboardButton{
			{
				{Text: "Download", CallbackData: sessCB(sess.ID, fmt.Sprintf("dl:%d", tok)), Style: "primary"},
				{Text: "Back to Files", CallbackData: sessCB(sess.ID, "back")},
			},
		},
	}
	if isLikelyBinary(data, truncated) {
		b.answerCB(ctx, cbID, "", false)
		text := fmt.Sprintf("*Preview:* %s\n\nBinary file detected — use Download instead.", inlineCode(truncateLabel(target, 256)))
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, text, markup)
		return
	}
	var content string
	if redact.IsEnvFilename(target) {
		content = redact.RedactEnvContent(redact.StripANSI(string(data)))
	} else {
		content = redact.Sanitize(string(data))
	}
	note := ""
	if truncated {
		note = "\n(truncated to first 64 KiB)"
	}
	text := fmt.Sprintf("*Preview:* %s%s\n\n%s", inlineCode(truncateLabel(target, 256)), note, codeBlock(truncateOutputHead(content, 3400)))
	b.answerCB(ctx, cbID, "", false)
	_, _ = b.editOrSend(ctx, userID, chatID, msgID, text, markup)
}

func isLikelyBinary(data []byte, truncated bool) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	for _, c := range sample {
		if c == 0 {
			return true
		}
	}
	// Avoid misclassifying a valid UTF-8 file cut mid-rune at the preview limit.
	if truncated && len(sample) == len(data) {
		for trim := 1; trim <= 3 && trim < len(sample); trim++ {
			if utf8.Valid(sample[:len(sample)-trim]) {
				return false
			}
		}
	}
	return !utf8.Valid(sample)
}

func (b *Bot) handleDownload(ctx context.Context, cbID string, userID, chatID int64, sess *sshx.Session, rawTok string) {
	tok, err := strconv.Atoi(rawTok)
	if err != nil {
		b.answerCB(ctx, cbID, "Invalid entry", true)
		return
	}
	target, ok := sess.Browser.PathFor(tok)
	if !ok {
		b.answerCB(ctx, cbID, "Entry expired", true)
		return
	}
	if redact.IsPrivateKeyFilename(target) {
		b.answerCB(ctx, cbID, "Private key download blocked", true)
		return
	}
	data, totalSize, truncated, err := sess.ReadFile(target, b.cfg.MaxDownloadBytes)
	if err != nil {
		b.answerCB(ctx, cbID, "Download failed", true)
		return
	}
	if truncated {
		b.answerCB(ctx, cbID, fmt.Sprintf("File exceeds limit (%s)", formatBytes(totalSize)), true)
		return
	}

	filename := path.Base(target)
	caption := target
	if redact.IsEnvFilename(target) {
		data = []byte(redact.RedactEnvContent(string(data)))
		filename += ".redacted"
		caption += " (redacted)"
	}
	b.answerCB(ctx, cbID, "Sending file…", false)
	if err := b.queue.Do(ctx, userID, func(c context.Context) error {
		_, e := b.api.SendDocument(c, chatID, filename, data, caption, nil)
		return e
	}); err != nil {
		b.logger.Warn("failed to send downloaded file", "user_id", userID, "err", err)
		_, _ = b.send(ctx, userID, chatID, "Failed to send file to Bale: "+redact.Sanitize(err.Error()), nil)
	}
}

func (b *Bot) handleSFTPUpload(ctx context.Context, userID, chatID int64, doc *bale.Document) {
	b.stateMu.Lock()
	origState := b.states[userID]
	uploadSID := ""
	if origState != nil {
		uploadSID = origState.uploadSessionID
	}
	b.stateMu.Unlock()
	defer func() {
		b.stateMu.Lock()
		if origState != nil && b.states[userID] == origState {
			origState.pending.wipe()
			delete(b.states, userID)
		}
		b.stateMu.Unlock()
	}()

	var (
		sess *sshx.Session
		err  error
	)
	if uploadSID != "" {
		sess, err = b.sshMgr.GetSession(userID, uploadSID)
	} else {
		sess, err = b.sshMgr.ActiveSession(userID)
	}
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, "Target SSH session is no longer active.", nil)
		return
	}
	if doc.FileSize > b.cfg.MaxUploadBytes {
		_, _ = b.send(ctx, userID, chatID, fmt.Sprintf("File exceeds upload limit (%s).", formatBytes(b.cfg.MaxUploadBytes)), nil)
		return
	}
	fileInfo, err := b.api.GetFile(ctx, doc.FileID)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, "Could not fetch file metadata from Bale.", nil)
		return
	}
	if fileInfo.FileSize > b.cfg.MaxUploadBytes {
		_, _ = b.send(ctx, userID, chatID, fmt.Sprintf("File exceeds upload limit (%s).", formatBytes(b.cfg.MaxUploadBytes)), nil)
		return
	}
	data, err := b.api.DownloadFile(ctx, fileInfo.FilePath, b.cfg.MaxUploadBytes)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, "Failed to download file from Bale.", nil)
		return
	}
	name := doc.FileName
	if name == "" {
		name = path.Base(fileInfo.FilePath)
	}
	remotePath, err := sess.WriteFile(sess.CWD(), name, data)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, "Upload failed: "+redact.Sanitize(err.Error()), nil)
		return
	}
	_, _ = b.send(ctx, userID, chatID, fmt.Sprintf("Uploaded %s (%s).", inlineCode(remotePath), formatBytes(int64(len(data)))), nil)
	b.showBrowser(ctx, userID, chatID, sess, sess.CWD(), sess.Browser.Page())
}

func (b *Bot) showBrowser(ctx context.Context, userID, chatID int64, sess *sshx.Session, dir string, page int) {
	dirPage, err := sess.ListDir(dir, page, defaultBrowserItems)
	if err != nil {
		_, _ = b.send(ctx, userID, chatID, fmt.Sprintf("*Connected* to %s\n(SFTP browser unavailable: %s)\nSend a command to run it.", inlineCode(sess.Target()), redact.Sanitize(err.Error())), nil)
		return
	}
	text, markup := browserView(sess, dirPage, b.miniAppLaunchURL())
	sent, err := b.send(ctx, userID, chatID, text, markup)
	if err == nil && sent != nil {
		sess.SetCardMessageID(sent.MessageID)
	}
}

func (b *Bot) editBrowser(ctx context.Context, userID, chatID, msgID int64, sess *sshx.Session, dir string, page int) {
	dirPage, err := sess.ListDir(dir, page, defaultBrowserItems)
	if err != nil {
		_, _ = b.editOrSend(ctx, userID, chatID, msgID, "Directory error: "+redact.Sanitize(err.Error()), &bale.InlineKeyboardMarkup{
			InlineKeyboard: [][]bale.InlineKeyboardButton{{
				{Text: "Back to Files", CallbackData: sessCB(sess.ID, "back")},
			}},
		})
		return
	}
	text, markup := browserView(sess, dirPage, b.miniAppLaunchURL())
	newID, err := b.editOrSend(ctx, userID, chatID, msgID, text, markup)
	if err == nil && newID > 0 {
		sess.SetCardMessageID(newID)
	}
}

func (b *Bot) startCommand(userID, chatID int64, sess *sshx.Session, cmd string) {
	cmdCtx, release, err := sess.PrepareExec(b.baseCtx, b.sshMgr.CmdTimeout())
	if err != nil {
		if errors.Is(err, sshx.ErrCommandRunning) {
			_, _ = b.send(b.baseCtx, userID, chatID, "A command is already running on this session. Wait or tap Cancel Command.", nil)
			return
		}
		_, _ = b.send(b.baseCtx, userID, chatID, "Session is no longer active.", nil)
		return
	}

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer release()

		initText, initMarkup := runningView(sess, cmd, "")
		msgID, err := b.editOrSend(b.baseCtx, userID, chatID, sess.CardMessageID(), initText, initMarkup)
		if err != nil {
			b.logger.Warn("failed to send running card", "user_id", userID, "err", err)
			return
		}
		sess.SetCardMessageID(msgID)
		key := bale.EditKey{ChatID: chatID, MessageID: msgID}

		res, err := b.sshMgr.ExecPrepared(cmdCtx, userID, sess.ID, cmd, func(snap string) {
			text, markup := runningView(sess, cmd, snap)
			b.queue.ScheduleEdit(key, userID, func(c context.Context) error {
				_, e := b.api.EditMessageText(c, bale.EditMessageTextRequest{
					ChatID:      chatID,
					MessageID:   msgID,
					Text:        text,
					ReplyMarkup: markup,
				})
				return e
			})
		})
		if err != nil {
			_, _ = b.editOrSend(b.baseCtx, userID, chatID, msgID, "Command error: "+redact.Sanitize(err.Error()), &bale.InlineKeyboardMarkup{
				InlineKeyboard: [][]bale.InlineKeyboardButton{{
					{Text: "Files", CallbackData: sessCB(sess.ID, "back"), Style: "primary"},
					{Text: "Disconnect", CallbackData: sessCB(sess.ID, "disc"), Style: "danger"},
				}},
			})
			return
		}

		cached := &outputCache{
			UserID:    userID,
			Command:   cmd,
			Paginated: output.Paginate(res.Output),
			ExitCode:  res.ExitCode,
			Duration:  res.Duration,
			Canceled:  res.Canceled,
			Truncated: res.Truncated,
		}
		b.stateMu.Lock()
		b.outputs[sess.ID] = cached
		b.stateMu.Unlock()

		text, markup := commandOutputView(sess, cached, 0)
		_, _ = b.editOrSend(b.baseCtx, userID, chatID, msgID, text, markup)

		// Auto-attach full redacted .log file when output spans multiple pages or was capped.
		if (cached.Paginated.NeedsAttachment || cached.Truncated) && cached.Paginated.FullText != "" {
			b.sendLogDocument(b.baseCtx, userID, chatID, sess.ID, cached.Paginated.FullText)
		}
	}()
}

func (b *Bot) sendLogDocument(ctx context.Context, userID, chatID int64, sessionID, fullRedactedText string) {
	filename := fmt.Sprintf("bale-ssh-%s-%d.log", sessionID, time.Now().Unix())
	caption := "Full redacted command output"
	if err := b.queue.Do(ctx, userID, func(c context.Context) error {
		_, e := b.api.SendDocument(c, chatID, filename, []byte(fullRedactedText), caption, nil)
		return e
	}); err != nil {
		b.logger.Warn("failed to send log document", "user_id", userID, "err", err)
	}
}

func (b *Bot) clearSessionCache(sessionID string) {
	if sessionID == "" {
		return
	}
	b.stateMu.Lock()
	delete(b.outputs, sessionID)
	b.stateMu.Unlock()
}

func splitCommand(text string) (string, string) {
	parts := strings.SplitN(text, " ", 2)
	cmd := strings.ToLower(parts[0])
	// Strip @botname suffix if present.
	if i := strings.IndexByte(cmd, '@'); i > 0 {
		cmd = cmd[:i]
	}
	arg := ""
	if len(parts) > 1 {
		arg = strings.TrimSpace(parts[1])
	}
	return cmd, arg
}

func parseTarget(raw string) (user, host string, port int, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", 0, errors.New("target cannot be empty")
	}
	user = "root"
	hostPort := raw
	if at := strings.LastIndexByte(raw, '@'); at >= 0 {
		user = strings.TrimSpace(raw[:at])
		hostPort = strings.TrimSpace(raw[at+1:])
		if user == "" {
			return "", "", 0, errors.New("username cannot be empty")
		}
	}
	port = 22
	if h, p, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		host = h
		parsedPort, pErr := strconv.Atoi(p)
		if pErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return "", "", 0, fmt.Errorf("invalid port %q", p)
		}
		port = parsedPort
	} else {
		host = strings.Trim(hostPort, "[]")
	}
	if host == "" {
		return "", "", 0, errors.New("host cannot be empty")
	}
	if strings.ContainsAny(user, " \t\r\n") || strings.ContainsAny(host, " \t\r\n") ||
		hasControlChar(user) || hasControlChar(host) {
		return "", "", 0, errors.New("username and host must not contain whitespace or control characters")
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", "", 0, fmt.Errorf("invalid host %q", host)
		}
	}
	return user, host, port, nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func randomTokenID() string {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(buf[:])
}
