package relay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/redact"
	"github.com/TheBootSector/bale-ssh/internal/sshx"
)

const (
	defaultReadMaxBytes = 32 << 10
	hardReadMaxBytes    = 64 << 10
	maxExecTimeoutMs    = 120000
	maxRPCIDLen         = 128
)

// Sender delivers encrypted relay responses to Bale.
type Sender interface {
	SendMessage(ctx context.Context, req bale.SendMessageRequest) (*bale.Message, error)
}

// Request is the decrypted JSON RPC / LLM function-calling payload sent by a relay peer.
type Request struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// RPCError is a structured error returned inside Response.
type RPCError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the decrypted JSON RPC / LLM tool-call result returned by the gateway.
type Response struct {
	ID     string    `json:"id"`
	OK     bool      `json:"ok"`
	Result any       `json:"result,omitempty"`
	Error  *RPCError `json:"error,omitempty"`
}

// ToolDefinition describes an LLM function-calling schema exported by tools.list.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// HandlerConfig configures the encrypted Bale relay handler.
type HandlerConfig struct {
	Cipher      *Cipher
	SSH         *sshx.Manager
	Sender      Sender
	Queue       *bale.Queue
	ChatID      int64
	OwnerUserID int64
	AllowExec   bool
	Logger      *slog.Logger
}

// Handler decrypts authenticated relay frames from a single configured Bale chat/channel,
// executes owner-scoped SSH/SFTP tool calls through sshx.Manager, and replies encrypted.
type Handler struct {
	cipher      *Cipher
	reassembler *Reassembler
	sshMgr      *sshx.Manager
	sender      Sender
	queue       *bale.Queue
	chatID      int64
	ownerUserID int64
	allowExec   bool
	logger      *slog.Logger
}

// NewHandler constructs an encrypted relay Handler.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Cipher == nil {
		return nil, errors.New("relay cipher is required")
	}
	if cfg.SSH == nil {
		return nil, errors.New("relay SSH manager is required")
	}
	if cfg.ChatID == 0 {
		return nil, errors.New("relay chat ID must be non-zero")
	}
	if cfg.OwnerUserID <= 0 {
		return nil, errors.New("relay owner user ID must be positive")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		cipher:      cfg.Cipher,
		reassembler: NewReassembler(DefaultTransferTTL),
		sshMgr:      cfg.SSH,
		sender:      cfg.Sender,
		queue:       cfg.Queue,
		chatID:      cfg.ChatID,
		ownerUserID: cfg.OwnerUserID,
		allowExec:   cfg.AllowExec,
		logger:      logger,
	}, nil
}

// HandlesChat reports whether chatID matches this relay's configured transport chat/channel.
func (h *Handler) HandlesChat(chatID int64) bool {
	return chatID != 0 && chatID == h.chatID
}

// HandleMessage processes an incoming Bale message or channel_post for the relay chat.
// Non-relay messages and unauthenticated/replayed frames are dropped silently (never echoed).
func (h *Handler) HandleMessage(ctx context.Context, msg *bale.Message) {
	if msg == nil || !h.HandlesChat(msg.Chat.ID) {
		return
	}
	// In private relay chats, also enforce sender matches the configured owner.
	if msg.Chat.Type == "private" && (msg.From == nil || msg.From.ID != h.ownerUserID) {
		return
	}
	text := strings.TrimSpace(msg.Text)
	if !IsRelayFrame(text) {
		return
	}

	fullFrame, complete, err := h.reassembler.Push(text, time.Now())
	if err != nil {
		h.logger.Warn("relay chunk rejected", "chat_id", msg.Chat.ID, "err", err)
		return
	}
	if !complete {
		return
	}

	plaintext, err := h.cipher.Open(DirClientToGateway, fullFrame, time.Now())
	if err != nil {
		h.logger.Warn("relay frame rejected", "chat_id", msg.Chat.ID, "err", err)
		return
	}

	resp := h.Dispatch(ctx, plaintext)
	if err := h.sendEncrypted(ctx, resp); err != nil {
		h.logger.Warn("relay response send failed", "chat_id", msg.Chat.ID, "err", err)
	}
}

// Dispatch decodes and executes one decrypted JSON RPC request strictly scoped to ownerUserID.
func (h *Handler) Dispatch(ctx context.Context, plaintext []byte) Response {
	var req Request
	if err := json.Unmarshal(plaintext, &req); err != nil {
		return errResp("", "bad_request", "malformed JSON request")
	}
	if len(req.ID) > maxRPCIDLen {
		return errResp("", "bad_request", "request id too long")
	}

	switch req.Method {
	case "ping":
		return Response{
			ID: req.ID,
			OK: true,
			Result: map[string]any{
				"pong":       true,
				"ts":         time.Now().Unix(),
				"allow_exec": h.allowExec,
				"version":    ProtocolVersion,
			},
		}
	case "tools.list":
		return Response{
			ID:     req.ID,
			OK:     true,
			Result: map[string]any{"tools": h.toolDefinitions()},
		}
	case "sessions.list":
		return h.handleSessionsList(req.ID)
	case "sftp.list":
		return h.handleSFTPList(req.ID, req.Params)
	case "sftp.stat":
		return h.handleSFTPStat(req.ID, req.Params)
	case "sftp.read":
		return h.handleSFTPRead(req.ID, req.Params)
	case "ssh.exec":
		return h.handleSSHExec(ctx, req.ID, req.Params)
	default:
		return errResp(req.ID, "unknown_method", "unsupported relay method")
	}
}

func (h *Handler) sendEncrypted(ctx context.Context, resp Response) error {
	if h.sender == nil {
		return nil
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	frame, err := h.cipher.Seal(DirGatewayToClient, payload, time.Now())
	if err != nil {
		return err
	}
	chunks, err := SplitFrames(frame)
	if err != nil {
		return err
	}
	for _, ch := range chunks {
		sendFn := func(c context.Context) error {
			_, e := h.sender.SendMessage(c, bale.SendMessageRequest{
				ChatID: h.chatID,
				Text:   ch,
			})
			return e
		}
		if h.queue != nil {
			if err := h.queue.Do(ctx, h.ownerUserID, sendFn); err != nil {
				return err
			}
		} else {
			if err := sendFn(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

func (h *Handler) resolveSession(sessionID string) (*sshx.Session, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return h.sshMgr.ActiveSession(h.ownerUserID)
	}
	return h.sshMgr.GetSession(h.ownerUserID, sessionID)
}

func (h *Handler) handleSessionsList(id string) Response {
	sessions, activeID := h.sshMgr.ListSessions(h.ownerUserID)
	items := make([]map[string]any, 0, len(sessions))
	for _, s := range sessions {
		items = append(items, map[string]any{
			"id":          s.ID,
			"target":      s.Target(),
			"cwd":         s.CWD(),
			"auth_method": s.AuthMethod,
			"running":     s.IsRunning(),
		})
	}
	return Response{
		ID: id,
		OK: true,
		Result: map[string]any{
			"active_session_id": activeID,
			"sessions":          items,
		},
	}
}

func (h *Handler) handleSFTPList(id string, rawParams json.RawMessage) Response {
	var p struct {
		SessionID string `json:"session_id"`
		Path      string `json:"path"`
		Page      int    `json:"page"`
		PageSize  int    `json:"page_size"`
	}
	if len(rawParams) > 0 {
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return errResp(id, "bad_params", "invalid sftp.list params")
		}
	}
	if p.PageSize <= 0 || p.PageSize > 50 {
		p.PageSize = 20
	}
	sess, err := h.resolveSession(p.SessionID)
	if err != nil {
		return errResp(id, "no_session", "SSH session not found")
	}
	dirPage, err := sess.ListDir(p.Path, p.Page, p.PageSize)
	if err != nil {
		return errResp(id, "sftp_error", redact.Sanitize(err.Error()))
	}
	entries := make([]map[string]any, 0, len(dirPage.Entries))
	for _, e := range dirPage.Entries {
		entries = append(entries, map[string]any{
			"name":     e.Name,
			"path":     e.FullPath,
			"is_dir":   e.IsDir,
			"size":     e.Size,
			"mod_time": e.ModTime.UTC().Format(time.RFC3339),
			"redacted": redact.IsEnvFilename(e.Name),
			"blocked":  redact.IsPrivateKeyFilename(e.Name),
		})
	}
	return Response{
		ID: id,
		OK: true,
		Result: map[string]any{
			"dir":         dirPage.Dir,
			"page":        dirPage.Page,
			"total_pages": dirPage.TotalPages,
			"total_items": dirPage.TotalItems,
			"entries":     entries,
		},
	}
}

func (h *Handler) handleSFTPStat(id string, rawParams json.RawMessage) Response {
	var p struct {
		SessionID string `json:"session_id"`
		Path      string `json:"path"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil || strings.TrimSpace(p.Path) == "" {
		return errResp(id, "bad_params", "sftp.stat requires path")
	}
	sess, err := h.resolveSession(p.SessionID)
	if err != nil {
		return errResp(id, "no_session", "SSH session not found")
	}
	info, err := sess.StatFile(p.Path)
	if err != nil {
		return errResp(id, "sftp_error", redact.Sanitize(err.Error()))
	}
	return Response{
		ID: id,
		OK: true,
		Result: map[string]any{
			"path":     p.Path,
			"size":     info.Size(),
			"mode":     info.Mode().String(),
			"mod_time": info.ModTime().UTC().Format(time.RFC3339),
		},
	}
}

func (h *Handler) handleSFTPRead(id string, rawParams json.RawMessage) Response {
	var p struct {
		SessionID string `json:"session_id"`
		Path      string `json:"path"`
		MaxBytes  int64  `json:"max_bytes"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil || strings.TrimSpace(p.Path) == "" {
		return errResp(id, "bad_params", "sftp.read requires path")
	}
	if redact.IsPrivateKeyFilename(p.Path) {
		return errResp(id, "forbidden", "reading private keys or credential files is blocked")
	}
	if p.MaxBytes <= 0 || p.MaxBytes > hardReadMaxBytes {
		p.MaxBytes = defaultReadMaxBytes
	}
	sess, err := h.resolveSession(p.SessionID)
	if err != nil {
		return errResp(id, "no_session", "SSH session not found")
	}
	data, totalSize, truncated, err := sess.ReadFile(p.Path, p.MaxBytes)
	if err != nil {
		return errResp(id, "sftp_error", redact.Sanitize(err.Error()))
	}
	if data == nil && truncated {
		return errResp(id, "too_large", fmt.Sprintf("file size %d exceeds max_bytes %d", totalSize, p.MaxBytes))
	}

	isBinary := hasNullByte(data) || !utf8.Valid(data)
	if isBinary {
		if redact.IsEnvFilename(p.Path) {
			return errResp(id, "forbidden", "binary .env file cannot be exported unredacted")
		}
		return Response{
			ID: id,
			OK: true,
			Result: map[string]any{
				"path":           p.Path,
				"size":           totalSize,
				"truncated":      truncated,
				"encoding":       "base64",
				"content_base64": base64.StdEncoding.EncodeToString(data),
			},
		}
	}

	content := string(data)
	redactedEnv := false
	if redact.IsEnvFilename(p.Path) {
		content = redact.RedactEnvContent(redact.StripANSI(content))
		redactedEnv = true
	} else {
		content = redact.Sanitize(content)
	}
	return Response{
		ID: id,
		OK: true,
		Result: map[string]any{
			"path":      p.Path,
			"size":      totalSize,
			"truncated": truncated,
			"encoding":  "utf-8",
			"redacted":  redactedEnv,
			"content":   content,
		},
	}
}

func (h *Handler) handleSSHExec(ctx context.Context, id string, rawParams json.RawMessage) Response {
	if !h.allowExec {
		return errResp(id, "forbidden", "ssh.exec is disabled (set RELAY_ALLOW_EXEC=true to enable)")
	}
	var p struct {
		SessionID string `json:"session_id"`
		Command   string `json:"command"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil || strings.TrimSpace(p.Command) == "" {
		return errResp(id, "bad_params", "ssh.exec requires command")
	}
	sess, err := h.resolveSession(p.SessionID)
	if err != nil {
		return errResp(id, "no_session", "SSH session not found")
	}
	timeout := h.sshMgr.CmdTimeout()
	if p.TimeoutMs > 0 {
		if p.TimeoutMs > maxExecTimeoutMs {
			p.TimeoutMs = maxExecTimeoutMs
		}
		custom := time.Duration(p.TimeoutMs) * time.Millisecond
		if custom < timeout {
			timeout = custom
		}
	}
	cmdCtx, release, err := sess.PrepareExec(ctx, timeout)
	if err != nil {
		return errResp(id, "exec_busy", redact.Sanitize(err.Error()))
	}
	defer release()

	res, err := h.sshMgr.ExecPrepared(cmdCtx, h.ownerUserID, sess.ID, p.Command, nil)
	if err != nil {
		return errResp(id, "exec_error", redact.Sanitize(err.Error()))
	}
	return Response{
		ID: id,
		OK: true,
		Result: map[string]any{
			"session_id":  sess.ID,
			"cwd":         res.CWD,
			"output":      res.Output,
			"truncated":   res.Truncated,
			"exit_code":   res.ExitCode,
			"canceled":    res.Canceled,
			"duration_ms": res.Duration.Milliseconds(),
		},
	}
}

func (h *Handler) toolDefinitions() []ToolDefinition {
	tools := []ToolDefinition{
		{
			Name:        "sessions.list",
			Description: "List active SSH sessions owned by the relay operator.",
			Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "sftp.list",
			Description: "List a directory over SFTP on an active SSH session.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"path":       map[string]any{"type": "string"},
					"page":       map[string]any{"type": "integer"},
					"page_size":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "sftp.stat",
			Description: "Fetch metadata for a remote file over SFTP.",
			Parameters: map[string]any{
				"type":     "object",
				"required": []string{"path"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"path":       map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "sftp.read",
			Description: "Read up to 64 KiB of a remote file with secret/env redaction and private-key blocking.",
			Parameters: map[string]any{
				"type":     "object",
				"required": []string{"path"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"path":       map[string]any{"type": "string"},
					"max_bytes":  map[string]any{"type": "integer"},
				},
			},
		},
	}
	if h.allowExec {
		tools = append(tools, ToolDefinition{
			Name:        "ssh.exec",
			Description: "Execute a command on an active SSH session with timeout, output cap, and RE2 secret redaction.",
			Parameters: map[string]any{
				"type":     "object",
				"required": []string{"command"},
				"properties": map[string]any{
					"session_id": map[string]any{"type": "string"},
					"command":    map[string]any{"type": "string"},
					"timeout_ms": map[string]any{"type": "integer"},
				},
			},
		})
	}
	return tools
}

func errResp(id, code, msg string) Response {
	return Response{
		ID: id,
		OK: false,
		Error: &RPCError{
			Code:    code,
			Message: msg,
		},
	}
}

func hasNullByte(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}
