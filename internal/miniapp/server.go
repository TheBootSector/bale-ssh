package miniapp

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/sshx"
)

//go:embed static/* static/vendor/*
var embeddedAssets embed.FS

const (
	wsMaxMessageBytes = 64 << 10
	wsAuthTimeout     = 10 * time.Second
	wsPingInterval    = 25 * time.Second
	wsReadIdleTimeout = 70 * time.Second
	ptyReadChunkBytes = 16 << 10
)

// Config configures the optional Bale Mini App terminal server.
type Config struct {
	BotToken       string
	PublicURL      string
	BasePath       string
	InitDataMaxAge time.Duration
	MaxPTYPerUser  int
	MaxTotalPTY    int
	AllowedUserFn  func(int64) bool
	SSH            *sshx.Manager
	Logger         *slog.Logger
}

type wsClientMsg struct {
	Type      string `json:"type"`
	InitData  string `json:"init_data,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Term      string `json:"term,omitempty"`
	Cols      int    `json:"cols,omitempty"`
	Rows      int    `json:"rows,omitempty"`
	Data      string `json:"data,omitempty"`
}

type wsSessionSummary struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	CWD    string `json:"cwd"`
}

type wsServerMsg struct {
	Type      string             `json:"type"`
	Code      string             `json:"code,omitempty"`
	Message   string             `json:"message,omitempty"`
	SessionID string             `json:"session_id,omitempty"`
	Target    string             `json:"target,omitempty"`
	CWD       string             `json:"cwd,omitempty"`
	Sessions  []wsSessionSummary `json:"sessions,omitempty"`
}

// Server serves the embedded xterm.js Bale Mini App UI and authenticated wss:// PTY bridge.
type Server struct {
	cfg           Config
	basePath      string
	allowedOrigin string
	cspHeader     string
	staticFS      fs.FS
	logger        *slog.Logger
	baseCtx       context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup

	quotaMu  sync.Mutex
	totalPTY int
	userPTY  map[int64]int
}

// NewServer constructs a Mini App Server and validates origin/CSP settings.
func NewServer(cfg Config) (*Server, error) {
	if cfg.BotToken == "" {
		return nil, errors.New("miniapp bot token is required")
	}
	if cfg.SSH == nil {
		return nil, errors.New("miniapp SSH manager is required")
	}
	u, err := url.Parse(strings.TrimRight(cfg.PublicURL, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid miniapp public URL %q", cfg.PublicURL)
	}
	origin := normalizeOrigin(u)
	wsScheme := "wss"
	if u.Scheme == "http" {
		wsScheme = "ws"
	}

	bp := strings.TrimSpace(cfg.BasePath)
	if bp == "" {
		bp = "/terminal"
	}
	if !strings.HasPrefix(bp, "/") {
		bp = "/" + bp
	}
	bp = strings.TrimRight(bp, "/")
	if bp == "" {
		bp = "/"
	}
	if cfg.InitDataMaxAge <= 0 {
		cfg.InitDataMaxAge = 15 * time.Minute
	}
	if cfg.MaxPTYPerUser <= 0 {
		cfg.MaxPTYPerUser = 1
	}
	if cfg.MaxTotalPTY <= 0 {
		cfg.MaxTotalPTY = 50
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	sub, err := fs.Sub(embeddedAssets, "static")
	if err != nil {
		return nil, err
	}

	csp := fmt.Sprintf(
		"default-src 'none'; script-src 'self' https://tapi.bale.ai; style-src 'self' 'unsafe-inline'; connect-src 'self' %s://%s; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self' https://*.bale.ai https://*.ble.ir",
		wsScheme, u.Host,
	)
	ctx, cancel := context.WithCancel(context.Background())

	return &Server{
		cfg:           cfg,
		basePath:      bp,
		allowedOrigin: origin,
		cspHeader:     csp,
		staticFS:      sub,
		logger:        logger,
		baseCtx:       ctx,
		cancel:        cancel,
		userPTY:       make(map[int64]int),
	}, nil
}

// BasePath returns the normalized mount path (e.g. "/terminal").
func (s *Server) BasePath() string {
	return s.basePath
}

// Shutdown cancels all active WebSocket PTY sessions and waits for cleanup.
func (s *Server) Shutdown() {
	s.cancel()
	s.wg.Wait()
}

// ServeHTTP serves /healthz, embedded Mini App assets, and the authenticated /ws PTY endpoint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}

	rel, ok := s.stripBasePath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}

	switch rel {
	case "", "/":
		if s.basePath != "/" && r.URL.Path == s.basePath {
			target := s.basePath + "/"
			if sid := r.URL.Query().Get("sid"); isSafeSessionID(sid) {
				target += "?sid=" + url.QueryEscape(sid)
			}
			// #nosec G710 -- target is anchored to normalized basePath with a strictly validated sid query param.
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		s.serveStaticFile(w, r, "index.html", "text/html; charset=utf-8", "no-cache")
	case "/ws":
		s.handleWS(w, r)
	default:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		clean := strings.TrimPrefix(path.Clean(rel), "/")
		switch clean {
		case "app.js":
			s.serveStaticFile(w, r, clean, "text/javascript; charset=utf-8", "no-cache")
		case "app.css":
			s.serveStaticFile(w, r, clean, "text/css; charset=utf-8", "no-cache")
		case "vendor/xterm.js", "vendor/addon-fit.js":
			s.serveStaticFile(w, r, clean, "text/javascript; charset=utf-8", "public, max-age=86400")
		case "vendor/xterm.css":
			s.serveStaticFile(w, r, clean, "text/css; charset=utf-8", "public, max-age=86400")
		default:
			http.NotFound(w, r)
		}
	}
}

func (s *Server) stripBasePath(p string) (string, bool) {
	if s.basePath == "/" {
		return p, true
	}
	if p == s.basePath {
		return "", true
	}
	if strings.HasPrefix(p, s.basePath+"/") {
		return strings.TrimPrefix(p, s.basePath), true
	}
	return "", false
}

func (s *Server) setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", s.cspHeader)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func (s *Server) serveStaticFile(w http.ResponseWriter, r *http.Request, name, contentType, cacheControl string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	data, err := fs.ReadFile(s.staticFS, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.setSecurityHeaders(w)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		// #nosec G705 -- data is served exclusively from compile-time go:embed static assets via explicit allowlist.
		_, _ = w.Write(data)
	}
}

func isSafeSessionID(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		if !isDigit && !isLower && !isUpper && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func (s *Server) reservePTY(userID int64) bool {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if s.totalPTY >= s.cfg.MaxTotalPTY || s.userPTY[userID] >= s.cfg.MaxPTYPerUser {
		return false
	}
	s.totalPTY++
	s.userPTY[userID]++
	return true
}

func (s *Server) releasePTY(userID int64) {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if s.totalPTY > 0 {
		s.totalPTY--
	}
	if s.userPTY[userID] <= 1 {
		delete(s.userPTY, userID)
	} else {
		s.userPTY[userID]--
	}
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	// Strict CSWSH defense: reject missing or mismatched Origin headers.
	originHeader := strings.TrimSpace(r.Header.Get("Origin"))
	if !originMatches(originHeader, s.allowedOrigin) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}

	ws, err := upgradeWebSocket(w, r, wsMaxMessageBytes)
	if err != nil {
		return
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.serveWSConn(ws)
	}()
}

func (s *Server) serveWSConn(ws *wsConn) {
	defer ws.CloseWithCode(wsCloseNormal, "")

	// Authenticate exclusively via the first JSON frame (never via URL query string).
	_ = ws.SetReadDeadline(time.Now().Add(wsAuthTimeout))
	op, payload, err := ws.ReadMessage(nil)
	if err != nil || op != wsOpText {
		sendWSJSON(ws, wsServerMsg{Type: "error", Code: "auth_required", Message: "Expected JSON auth frame."})
		ws.CloseWithCode(wsClosePolicyViolation, "auth required")
		return
	}

	var authMsg wsClientMsg
	if err := json.Unmarshal(payload, &authMsg); err != nil || authMsg.Type != "auth" {
		sendWSJSON(ws, wsServerMsg{Type: "error", Code: "auth_invalid", Message: "Malformed auth frame."})
		ws.CloseWithCode(wsClosePolicyViolation, "invalid auth")
		return
	}

	initData, err := ValidateInitData(authMsg.InitData, s.cfg.BotToken, s.cfg.InitDataMaxAge, time.Now())
	if err != nil {
		s.logger.Info("miniapp initData rejected", "err", err)
		sendWSJSON(ws, wsServerMsg{Type: "error", Code: "auth_failed", Message: "Bale session verification failed. Reopen the Mini App from chat."})
		ws.CloseWithCode(wsClosePolicyViolation, "auth failed")
		return
	}
	userID := initData.User.ID
	if s.cfg.AllowedUserFn != nil && !s.cfg.AllowedUserFn(userID) {
		sendWSJSON(ws, wsServerMsg{Type: "error", Code: "forbidden", Message: "Access denied for this gateway instance."})
		ws.CloseWithCode(wsClosePolicyViolation, "forbidden")
		return
	}

	sess, err := s.resolveUserSession(userID, authMsg.SessionID)
	if err != nil {
		sendWSJSON(ws, wsServerMsg{Type: "error", Code: "no_session", Message: "No active SSH session found. Run /connect in Bale chat first."})
		return
	}

	if !s.reservePTY(userID) {
		sendWSJSON(ws, wsServerMsg{Type: "error", Code: "quota_exceeded", Message: "Maximum concurrent interactive terminals reached."})
		return
	}
	defer s.releasePTY(userID)

	ctx, cancel := context.WithCancel(s.baseCtx)
	defer cancel()

	pty, err := sess.OpenPTY(ctx, authMsg.Term, authMsg.Cols, authMsg.Rows)
	if err != nil {
		s.logger.Info("miniapp open PTY failed", "user_id", userID, "session_id", sess.ID, "err", err)
		sendWSJSON(ws, wsServerMsg{Type: "error", Code: "pty_failed", Message: "Could not open interactive shell on target host."})
		return
	}
	defer func() { _ = pty.Close() }()

	// Build session list scoped strictly to the verified userID.
	allSess, _ := s.cfg.SSH.ListSessions(userID)
	summaries := make([]wsSessionSummary, 0, len(allSess))
	for _, item := range allSess {
		summaries = append(summaries, wsSessionSummary{
			ID:     item.ID,
			Target: item.Target(),
			CWD:    item.CWD(),
		})
	}
	sendWSJSON(ws, wsServerMsg{
		Type:      "ready",
		SessionID: sess.ID,
		Target:    sess.Target(),
		CWD:       sess.CWD(),
		Sessions:  summaries,
	})

	done := make(chan struct{})
	var closeDone sync.Once
	stop := func() {
		closeDone.Do(func() {
			cancel()
			_ = pty.Close()
			ws.CloseWithCode(wsCloseNormal, "")
			close(done)
		})
	}
	defer stop()

	// Shutdown watcher + keepalive pings.
	var bgWG sync.WaitGroup
	bgWG.Add(2)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(wsPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := ws.WritePing(); err != nil {
					stop()
					return
				}
			}
		}
	}()

	// PTY -> WebSocket (binary frames preserve partial UTF-8 and raw ANSI sequences).
	go func() {
		defer bgWG.Done()
		buf := make([]byte, ptyReadChunkBytes)
		for {
			n, rErr := pty.Read(buf)
			if n > 0 {
				if wErr := ws.WriteBinary(buf[:n]); wErr != nil {
					stop()
					return
				}
			}
			if rErr != nil {
				sendWSJSON(ws, wsServerMsg{Type: "exit", Message: "Remote shell closed."})
				stop()
				return
			}
		}
	}()

	// WebSocket -> PTY (runs on this goroutine).
	refreshDeadline := func() {
		_ = ws.SetReadDeadline(time.Now().Add(wsReadIdleTimeout))
	}
	refreshDeadline()

	for {
		op, msg, rErr := ws.ReadMessage(refreshDeadline)
		if rErr != nil {
			stop()
			break
		}
		refreshDeadline()

		switch op {
		case wsOpBinary:
			if len(msg) > 0 {
				if _, wErr := pty.Write(msg); wErr != nil {
					stop()
					bgWG.Wait()
					return
				}
			}
		case wsOpText:
			var ctrl wsClientMsg
			if err := json.Unmarshal(msg, &ctrl); err != nil {
				continue
			}
			switch ctrl.Type {
			case "input":
				if ctrl.Data != "" {
					if _, wErr := pty.Write([]byte(ctrl.Data)); wErr != nil {
						stop()
						bgWG.Wait()
						return
					}
				}
			case "resize":
				_ = pty.Resize(ctrl.Cols, ctrl.Rows)
			case "ping":
				sendWSJSON(ws, wsServerMsg{Type: "pong"})
			}
		}
	}

	bgWG.Wait()
}

func (s *Server) resolveUserSession(userID int64, sessionID string) (*sshx.Session, error) {
	if strings.TrimSpace(sessionID) != "" {
		return s.cfg.SSH.GetSession(userID, strings.TrimSpace(sessionID))
	}
	return s.cfg.SSH.ActiveSession(userID)
}

func sendWSJSON(ws *wsConn, msg wsServerMsg) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	_ = ws.WriteText(data)
}

func normalizeOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") || port == "" {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}

func originMatches(rawHeader, allowedOrigin string) bool {
	if rawHeader == "" {
		return false
	}
	u, err := url.Parse(rawHeader)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return normalizeOrigin(u) == allowedOrigin
}
