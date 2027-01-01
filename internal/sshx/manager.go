package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/netguard"
	"github.com/TheBootSector/bale-ssh/internal/redact"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

var (
	// ErrUserQuotaExceeded is returned when a user already has MaxSessionsPerUser open.
	ErrUserQuotaExceeded = errors.New("maximum concurrent SSH sessions per user reached")
	// ErrGlobalQuotaExceeded is returned when the gateway hits MaxTotalSessions.
	ErrGlobalQuotaExceeded = errors.New("gateway session capacity reached")
	// ErrSessionNotFound indicates the session ID does not exist or belongs to another user.
	ErrSessionNotFound = errors.New("SSH session not found")
	// ErrCommandRunning indicates a command is already executing on the session.
	ErrCommandRunning = errors.New("a command is already running on this session")
)

// DialFunc dials the target SSH TCP socket (defaults to SSRF-safe netguard dialer).
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ManagerConfig configures multi-tenant SSH/SFTP session limits and timeouts.
type ManagerConfig struct {
	AllowPrivateLAN bool
	MaxPerUser      int
	MaxTotal        int
	IdleTimeout     time.Duration
	ConnectTimeout  time.Duration
	CmdTimeout      time.Duration
	MaxOutputBytes  int
	KnownHostsFile  string
	DialFunc        DialFunc
}

// ConnectRequest carries ephemeral parameters for opening a single SSH session.
// Password bytes are zeroed immediately inside Connect before returning.
type ConnectRequest struct {
	UserID           int64
	ChatID           int64
	Host             string
	Port             int
	Username         string
	AuthMethod       string // "ed25519", "key", "password"
	Password         []byte
	Signer           ssh.Signer
	SignerCleanup    func()
	ConfirmedHostB64 string // Set only after user explicitly approved SHA256 TOFU prompt.
}

// ExecResult summarizes a completed SSH command.
type ExecResult struct {
	Command   string
	Output    string // Already ANSI-stripped and RE2-redacted.
	Truncated bool
	ExitCode  int
	Duration  time.Duration
	Canceled  bool
	CWD       string
}

// Session represents one active RAM-only SSH/SFTP connection owned by a single user.
type Session struct {
	ID         string
	UserID     int64
	ChatID     int64
	Host       string
	Port       int
	Username   string
	AuthMethod string
	CreatedAt  time.Time
	Browser    *BrowserState

	mu            sync.Mutex
	cwd           string
	lastActive    time.Time
	cardMessageID int64
	client        *ssh.Client
	sftpClient    *sftp.Client
	closed        bool
	execRunning   bool
	cancelCmd     context.CancelFunc
	signerCleanup func()
	ptys          map[*PTYSession]struct{}
}

// Target returns user@host:port.
func (s *Session) Target() string {
	return fmt.Sprintf("%s@%s", s.Username, NormalizeHostPort(s.Host, s.Port))
}

// CWD returns the session's current working directory.
func (s *Session) CWD() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cwd
}

// SetCWD updates the session's current working directory.
func (s *Session) SetCWD(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := path.Clean(dir)
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	s.cwd = clean
	s.lastActive = time.Now()
}

// CardMessageID returns the Bale message_id of this session's live control card.
func (s *Session) CardMessageID() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cardMessageID
}

// SetCardMessageID stores the Bale message_id of this session's live control card.
func (s *Session) SetCardMessageID(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cardMessageID = id
}

// Touch updates LastActive timestamp.
func (s *Session) Touch() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastActive = time.Now()
}

// LastActive returns the timestamp of last user/command activity.
func (s *Session) LastActive() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastActive
}

// IsRunning reports whether a command is currently running on this session.
func (s *Session) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execRunning
}

// CancelRunning aborts an in-flight command if one is executing.
func (s *Session) CancelRunning() bool {
	s.mu.Lock()
	cancel := s.cancelCmd
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// ListDir returns a sorted, paginated directory listing via SFTP.
func (s *Session) ListDir(dir string, page, pageSize int) (*DirPage, error) {
	s.mu.Lock()
	sc := s.sftpClient
	if dir == "" {
		dir = s.cwd
	}
	s.lastActive = time.Now()
	s.mu.Unlock()

	res, err := ListDirectory(sc, dir, s.Browser, page, pageSize)
	if err != nil {
		return nil, err
	}
	s.SetCWD(res.Dir)
	return res, nil
}

// StatFile returns remote file metadata over SFTP without opening or reading file contents.
func (s *Session) StatFile(remotePath string) (os.FileInfo, error) {
	s.mu.Lock()
	sc := s.sftpClient
	s.lastActive = time.Now()
	s.mu.Unlock()

	if sc == nil {
		return nil, errors.New("SFTP subsystem is not available on this server")
	}
	info, err := sc.Stat(remotePath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, errors.New("selected path is a directory")
	}
	return info, nil
}

// ReadFile reads up to maxBytes from a remote file via SFTP.
// If the file's size already exceeds maxBytes, it returns (nil, info.Size(), true, nil)
// without opening or buffering the file contents.
func (s *Session) ReadFile(remotePath string, maxBytes int64) ([]byte, int64, bool, error) {
	s.mu.Lock()
	sc := s.sftpClient
	s.lastActive = time.Now()
	s.mu.Unlock()

	if sc == nil {
		return nil, 0, false, errors.New("SFTP subsystem is not available on this server")
	}
	info, err := sc.Stat(remotePath)
	if err != nil {
		return nil, 0, false, err
	}
	if info.IsDir() {
		return nil, 0, false, errors.New("selected path is a directory")
	}
	if info.Size() > maxBytes {
		return nil, info.Size(), true, nil
	}
	f, err := sc.Open(remotePath)
	if err != nil {
		return nil, 0, false, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, 0, false, err
	}
	truncated := false
	if int64(len(data)) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	return data, info.Size(), truncated, nil
}

// WriteFile writes uploaded bytes into remoteDir/filename via SFTP.
func (s *Session) WriteFile(remoteDir, filename string, data []byte) (string, error) {
	s.mu.Lock()
	sc := s.sftpClient
	if remoteDir == "" {
		remoteDir = s.cwd
	}
	s.lastActive = time.Now()
	s.mu.Unlock()

	if sc == nil {
		return "", errors.New("SFTP subsystem is not available on this server")
	}
	safeName, err := SanitizeUploadName(filename)
	if err != nil {
		return "", err
	}
	target := path.Join(remoteDir, safeName)
	f, err := sc.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return target, nil
}

func (s *Session) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	cancel := s.cancelCmd
	sc := s.sftpClient
	cl := s.client
	cleanup := s.signerCleanup
	var ptys []*PTYSession
	for p := range s.ptys {
		ptys = append(ptys, p)
	}
	s.ptys = nil
	s.sftpClient = nil
	s.client = nil
	s.cancelCmd = nil
	s.signerCleanup = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, p := range ptys {
		_ = p.Close()
	}
	if sc != nil {
		_ = sc.Close()
	}
	if cl != nil {
		_ = cl.Close()
	}
	if cleanup != nil {
		cleanup()
	}
}

// Manager owns all multi-tenant SSH sessions, per-user active selection,
// the RAM-only KeyVault, and per-user TOFU KnownHostsStore.
type Manager struct {
	cfg        ManagerConfig
	dialFunc   DialFunc
	KeyVault   *KeyVault
	KnownHosts *KnownHostsStore

	mu          sync.Mutex
	nextID      uint64
	sessions    map[int64]map[string]*Session
	active      map[int64]string
	totalCount  int
	stopReaper  chan struct{}
	reaperDone  chan struct{}
	reaperClose sync.Once
	watchWG     sync.WaitGroup
}

// NewManager initializes a multi-tenant SSH/SFTP manager and starts idle session reaping.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.MaxPerUser <= 0 {
		cfg.MaxPerUser = 2
	}
	if cfg.MaxTotal <= 0 {
		cfg.MaxTotal = 100
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 15 * time.Minute
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 15 * time.Second
	}
	if cfg.CmdTimeout <= 0 {
		cfg.CmdTimeout = 60 * time.Second
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = 1 << 20
	}
	df := cfg.DialFunc
	if df == nil {
		df = netguard.NewDialer(cfg.AllowPrivateLAN, cfg.ConnectTimeout).DialContext
	}
	kh, err := NewKnownHostsStore(cfg.KnownHostsFile)
	if err != nil {
		return nil, err
	}

	m := &Manager{
		cfg:        cfg,
		dialFunc:   df,
		KeyVault:   NewKeyVault(cfg.IdleTimeout),
		KnownHosts: kh,
		sessions:   make(map[int64]map[string]*Session),
		active:     make(map[int64]string),
		stopReaper: make(chan struct{}),
		reaperDone: make(chan struct{}),
	}
	go m.reapLoop()
	return m, nil
}

// Close shuts down the reaper, closes every SSH session, and wipes the KeyVault.
func (m *Manager) Close() {
	m.reaperClose.Do(func() {
		close(m.stopReaper)
		<-m.reaperDone
	})

	m.mu.Lock()
	var toClose []*Session
	for uid, umap := range m.sessions {
		for _, s := range umap {
			toClose = append(toClose, s)
		}
		delete(m.sessions, uid)
	}
	m.active = make(map[int64]string)
	m.totalCount = 0
	m.mu.Unlock()

	for _, s := range toClose {
		s.close()
	}
	m.watchWG.Wait()
	m.KeyVault.WipeAll()
}

func (m *Manager) reapLoop() {
	defer close(m.reaperDone)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopReaper:
			return
		case now := <-ticker.C:
			m.ReapIdle(now)
		}
	}
}

// ReapIdle closes sessions and wipes ephemeral keys older than IdleTimeout.
func (m *Manager) ReapIdle(now time.Time) int {
	m.mu.Lock()
	var expired []*Session
	for uid, umap := range m.sessions {
		for sid, s := range umap {
			if !s.IsRunning() && now.Sub(s.LastActive()) > m.cfg.IdleTimeout {
				expired = append(expired, s)
				delete(umap, sid)
				m.totalCount--
				if m.active[uid] == sid {
					delete(m.active, uid)
					for nextID := range umap {
						m.active[uid] = nextID
						break
					}
				}
			}
		}
		if len(umap) == 0 {
			delete(m.sessions, uid)
		}
	}
	m.mu.Unlock()

	for _, s := range expired {
		s.close()
	}
	m.KeyVault.ReapExpired(now)
	return len(expired)
}

// Connect establishes an SSRF-checked, TOFU-verified SSH/SFTP session strictly in RAM.
func (m *Manager) Connect(ctx context.Context, req ConnectRequest) (*Session, error) {
	// Zero password buffer immediately when Connect returns.
	defer ZeroBytes(req.Password)

	cleanupSigner := req.SignerCleanup
	if cleanupSigner == nil {
		cleanupSigner = func() {}
	}
	keepSigner := false
	defer func() {
		if !keepSigner {
			cleanupSigner()
		}
	}()

	if req.Port < 1 || req.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d", req.Port)
	}
	if strings.TrimSpace(req.Username) == "" || strings.TrimSpace(req.Host) == "" {
		return nil, errors.New("username and host are required")
	}

	// Check quotas before dialing.
	m.mu.Lock()
	if m.totalCount >= m.cfg.MaxTotal {
		m.mu.Unlock()
		return nil, ErrGlobalQuotaExceeded
	}
	if len(m.sessions[req.UserID]) >= m.cfg.MaxPerUser {
		m.mu.Unlock()
		return nil, ErrUserQuotaExceeded
	}
	m.mu.Unlock()

	var (
		authMethods []ssh.AuthMethod
		pwBuf       []byte
	)
	defer func() {
		ZeroBytes(pwBuf)
	}()

	switch req.AuthMethod {
	case "ed25519", "key":
		if req.Signer == nil {
			return nil, errors.New("missing SSH signer for key auth")
		}
		authMethods = append(authMethods, ssh.PublicKeys(req.Signer))
	case "password":
		if len(req.Password) == 0 {
			return nil, errors.New("password cannot be empty")
		}
		// Copy into a local mutable buffer wiped on return; x/crypto/ssh requires
		// returning a Go string from PasswordCallback/KeyboardInteractive.
		pwBuf = make([]byte, len(req.Password))
		copy(pwBuf, req.Password)
		ZeroBytes(req.Password)
		authMethods = append(authMethods, ssh.PasswordCallback(func() (string, error) {
			return string(pwBuf), nil
		}))
		var kbiTried bool
		authMethods = append(authMethods, ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			if kbiTried || len(questions) != 1 || len(echos) != 1 || echos[0] {
				return make([]string, len(questions)), nil
			}
			if !strings.Contains(strings.ToLower(questions[0]), "password") {
				return make([]string, len(questions)), nil
			}
			kbiTried = true
			return []string{string(pwBuf)}, nil
		}))
	default:
		return nil, fmt.Errorf("unsupported auth method %q", req.AuthMethod)
	}

	hostPort := NormalizeHostPort(req.Host, req.Port)
	dialCtx, cancel := context.WithTimeout(ctx, m.cfg.ConnectTimeout)
	defer cancel()

	rawConn, err := m.dialFunc(dialCtx, "tcp", hostPort)
	if err != nil {
		return nil, err
	}

	sshCfg := &ssh.ClientConfig{
		User:            req.Username,
		Auth:            authMethods,
		HostKeyCallback: m.KnownHosts.HostKeyCallback(req.UserID, hostPort, req.ConfirmedHostB64),
		Timeout:         m.cfg.ConnectTimeout,
	}

	// Bound handshake with context deadline.
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, hostPort, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})

	client := ssh.NewClient(c, chans, reqs)
	sftpClient, cwd, sftpInitErr := initSFTPWithContext(dialCtx, client)
	if sftpInitErr != nil {
		return nil, fmt.Errorf("initialize SFTP subsystem: %w", sftpInitErr)
	}

	now := time.Now()
	m.mu.Lock()
	if m.totalCount >= m.cfg.MaxTotal {
		m.mu.Unlock()
		if sftpClient != nil {
			_ = sftpClient.Close()
		}
		_ = client.Close()
		return nil, ErrGlobalQuotaExceeded
	}
	if len(m.sessions[req.UserID]) >= m.cfg.MaxPerUser {
		m.mu.Unlock()
		if sftpClient != nil {
			_ = sftpClient.Close()
		}
		_ = client.Close()
		return nil, ErrUserQuotaExceeded
	}
	m.nextID++
	sid := strconv.FormatUint(m.nextID, 10)
	sess := &Session{
		ID:            sid,
		UserID:        req.UserID,
		ChatID:        req.ChatID,
		Host:          strings.ToLower(strings.TrimSpace(req.Host)),
		Port:          req.Port,
		Username:      req.Username,
		AuthMethod:    req.AuthMethod,
		CreatedAt:     now,
		lastActive:    now,
		cwd:           cwd,
		client:        client,
		sftpClient:    sftpClient,
		Browser:       NewBrowserState(),
		signerCleanup: cleanupSigner,
	}
	if m.sessions[req.UserID] == nil {
		m.sessions[req.UserID] = make(map[string]*Session)
	}
	m.sessions[req.UserID][sid] = sess
	m.active[req.UserID] = sid
	m.totalCount++
	keepSigner = true
	m.watchWG.Add(1)
	m.mu.Unlock()

	go m.watchSession(sess, client)

	return sess, nil
}

type sftpInitResult struct {
	client *sftp.Client
	cwd    string
	err    error
}

// initSFTPWithContext bounds SFTP subsystem negotiation so a stalled server
// cannot hang Connect indefinitely. Returns a non-nil error only when ctx expires
// (after closing client); servers without SFTP fall back to shell-only mode.
func initSFTPWithContext(ctx context.Context, client *ssh.Client) (*sftp.Client, string, error) {
	ch := make(chan sftpInitResult, 1)
	go func() {
		sc, err := sftp.NewClient(client)
		if err != nil {
			ch <- sftpInitResult{err: err}
			return
		}
		cwd := "/"
		if wd, err := sc.Getwd(); err == nil && wd != "" {
			cwd = path.Clean(wd)
		}
		ch <- sftpInitResult{client: sc, cwd: cwd}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, "/", nil
		}
		return res.client, res.cwd, nil
	case <-ctx.Done():
		_ = client.Close()
		go func() {
			if res := <-ch; res.client != nil {
				_ = res.client.Close()
			}
		}()
		return nil, "/", ctx.Err()
	}
}

func (m *Manager) watchSession(s *Session, client *ssh.Client) {
	defer m.watchWG.Done()
	_ = client.Wait()
	m.evictSessionIfCurrent(s)
}

func (m *Manager) evictSessionIfCurrent(s *Session) {
	m.mu.Lock()
	umap := m.sessions[s.UserID]
	removed := false
	if umap != nil && umap[s.ID] == s {
		delete(umap, s.ID)
		m.totalCount--
		removed = true
		if m.active[s.UserID] == s.ID {
			delete(m.active, s.UserID)
			for nextID := range umap {
				m.active[s.UserID] = nextID
				break
			}
		}
		if len(umap) == 0 {
			delete(m.sessions, s.UserID)
		}
	}
	m.mu.Unlock()
	if removed {
		s.close()
	}
}

// GetSession returns a session owned by userID.
func (m *Manager) GetSession(userID int64, sessionID string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	umap := m.sessions[userID]
	if umap == nil {
		return nil, ErrSessionNotFound
	}
	s, ok := umap[sessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	return s, nil
}

// ActiveSession returns the user's currently selected session.
func (m *Manager) ActiveSession(userID int64) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sid, ok := m.active[userID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	umap := m.sessions[userID]
	s, ok := umap[sid]
	if !ok {
		return nil, ErrSessionNotFound
	}
	return s, nil
}

// SetActive switches the user's active session.
func (m *Manager) SetActive(userID int64, sessionID string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	umap := m.sessions[userID]
	s, ok := umap[sessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	m.active[userID] = sessionID
	return s, nil
}

// ListSessions lists active sessions for a single user.
func (m *Manager) ListSessions(userID int64) ([]*Session, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	umap := m.sessions[userID]
	out := make([]*Session, 0, len(umap))
	for _, s := range umap {
		out = append(out, s)
	}
	return out, m.active[userID]
}

// Disconnect closes a session owned by userID and frees its quota slot.
func (m *Manager) Disconnect(userID int64, sessionID string) error {
	m.mu.Lock()
	umap := m.sessions[userID]
	if umap == nil {
		m.mu.Unlock()
		return ErrSessionNotFound
	}
	if sessionID == "" {
		sessionID = m.active[userID]
	}
	s, ok := umap[sessionID]
	if !ok {
		m.mu.Unlock()
		return ErrSessionNotFound
	}
	delete(umap, sessionID)
	m.totalCount--
	if m.active[userID] == sessionID {
		delete(m.active, userID)
		for nextID := range umap {
			m.active[userID] = nextID
			break
		}
	}
	if len(umap) == 0 {
		delete(m.sessions, userID)
	}
	m.mu.Unlock()

	s.close()
	return nil
}

// PrepareExec atomically reserves the session's execution slot so concurrent
// callers cannot collide while UI cards are sent/edited, and returns a cancellable
// context plus a release function that must be called once the command finishes.
func (s *Session) PrepareExec(parent context.Context, cmdTimeout time.Duration) (context.Context, func(), error) {
	if cmdTimeout <= 0 {
		cmdTimeout = 60 * time.Second
	}
	s.mu.Lock()
	if s.closed || s.client == nil {
		s.mu.Unlock()
		return nil, func() {}, ErrSessionNotFound
	}
	if s.execRunning {
		s.mu.Unlock()
		return nil, func() {}, ErrCommandRunning
	}
	cmdCtx, cancel := context.WithTimeout(parent, cmdTimeout)
	s.execRunning = true
	s.cancelCmd = cancel
	s.lastActive = time.Now()
	s.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			cancel()
			s.mu.Lock()
			s.execRunning = false
			s.cancelCmd = nil
			s.lastActive = time.Now()
			s.mu.Unlock()
		})
	}
	return cmdCtx, release, nil
}

// CmdTimeout returns the configured per-command timeout.
func (m *Manager) CmdTimeout() time.Duration {
	return m.cfg.CmdTimeout
}

// Exec runs a command on the session with output cap, timeout, ANSI stripping,
// and RE2 secret redaction applied to both live snapshots and final output.
func (m *Manager) Exec(ctx context.Context, userID int64, sessionID, command string, onSnapshot func(string)) (*ExecResult, error) {
	s, err := m.GetSession(userID, sessionID)
	if err != nil {
		return nil, err
	}
	cmdCtx, release, err := s.PrepareExec(ctx, m.cfg.CmdTimeout)
	if err != nil {
		return nil, err
	}
	defer release()
	return m.ExecPrepared(cmdCtx, userID, sessionID, command, onSnapshot)
}

// ExecPrepared executes command using a context already reserved by Session.PrepareExec.
// Callers remain responsible for invoking the release function returned by PrepareExec.
func (m *Manager) ExecPrepared(cmdCtx context.Context, userID int64, sessionID, command string, onSnapshot func(string)) (*ExecResult, error) {
	s, err := m.GetSession(userID, sessionID)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.closed || s.client == nil {
		s.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	client := s.client
	cwd := s.cwd
	s.mu.Unlock()

	start := time.Now()
	if cmdCtx.Err() != nil {
		return &ExecResult{
			Command:  command,
			ExitCode: 130,
			Duration: time.Since(start),
			Canceled: true,
			CWD:      cwd,
		}, nil
	}
	trimmed := strings.TrimSpace(command)

	// Fast-path simple standalone cd so the inline SFTP browser stays synced.
	if target, ok := parseSimpleCD(trimmed); ok {
		newCWD, cdErr := resolveRemoteCD(cmdCtx, client, cwd, target)
		if cdErr != nil {
			return &ExecResult{
				Command:  command,
				Output:   redact.Sanitize(cdErr.Error()),
				ExitCode: 1,
				Duration: time.Since(start),
				CWD:      cwd,
			}, nil
		}
		s.SetCWD(newCWD)
		return &ExecResult{
			Command:  command,
			Output:   "",
			ExitCode: 0,
			Duration: time.Since(start),
			CWD:      newCWD,
		}, nil
	}

	sshSess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open ssh session: %w", err)
	}
	defer func() { _ = sshSess.Close() }()

	buf := newCappedBuffer(m.cfg.MaxOutputBytes)
	sshSess.Stdout = buf
	sshSess.Stderr = buf

	remoteCmd := fmt.Sprintf("cd %s && %s", shellQuote(cwd), command)
	if err := sshSess.Start(remoteCmd); err != nil {
		return nil, fmt.Errorf("start command: %w", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- sshSess.Wait()
	}()

	var waitErr error
	canceled := false
	ticker := time.NewTicker(600 * time.Millisecond)
	defer ticker.Stop()

	lastLen := 0
	lastSnap := ""
loop:
	for {
		select {
		case waitErr = <-done:
			break loop
		case <-cmdCtx.Done():
			canceled = true
			_ = sshSess.Signal(ssh.SIGTERM)
			_ = sshSess.Close()
			grace := time.NewTimer(2 * time.Second)
			select {
			case waitErr = <-done:
			case <-grace.C:
			}
			grace.Stop()
			break loop
		case <-ticker.C:
			if onSnapshot != nil {
				curLen := buf.Len()
				if curLen == lastLen {
					continue
				}
				lastLen = curLen
				cur := redact.SanitizeTail(buf.String(), 32<<10)
				if cur != lastSnap {
					lastSnap = cur
					onSnapshot(cur)
				}
			}
		}
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitStatus()
		} else if canceled {
			exitCode = 130
		} else {
			exitCode = 1
		}
	}

	return &ExecResult{
		Command:   command,
		Output:    redact.Sanitize(buf.String()),
		Truncated: buf.Truncated(),
		ExitCode:  exitCode,
		Duration:  time.Since(start),
		Canceled:  canceled,
		CWD:       s.CWD(),
	}, nil
}

func parseSimpleCD(cmd string) (string, bool) {
	if cmd == "cd" {
		return "~", true
	}
	if !strings.HasPrefix(cmd, "cd ") && !strings.HasPrefix(cmd, "cd\t") {
		return "", false
	}
	target := strings.TrimSpace(cmd[2:])
	if target == "" {
		return "~", true
	}
	// Strip a single matching pair of outer quotes if no shell metacharacters appear inside.
	if len(target) >= 2 && (target[0] == '"' || target[0] == '\'') && target[len(target)-1] == target[0] {
		inner := target[1 : len(target)-1]
		if strings.ContainsAny(inner, `"'`+"$`\\\n;&|") {
			return "", false
		}
		if target[0] == '"' && strings.ContainsAny(inner, "*?[") {
			return "", false
		}
		return inner, true
	}
	if strings.ContainsAny(target, ";|&\n`$<>*?[{}#\\()'\"") {
		return "", false
	}
	return target, true
}

func resolveRemoteCD(ctx context.Context, client *ssh.Client, cwd, target string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()

	var cmd string
	if target == "~" || strings.HasPrefix(target, "~/") {
		rest := strings.TrimPrefix(target, "~")
		cmd = fmt.Sprintf("cd \"$HOME\"%s && pwd", shellQuote(rest))
	} else {
		cmd = fmt.Sprintf("cd %s && cd %s && pwd", shellQuote(cwd), shellQuote(target))
	}

	var out bytes.Buffer
	var errBuf bytes.Buffer
	sess.Stdout = &out
	sess.Stderr = &errBuf

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	select {
	case err := <-done:
		if err != nil {
			msg := strings.TrimSpace(errBuf.String())
			if msg == "" {
				msg = err.Error()
			}
			return "", errors.New(msg)
		}
		dir := strings.TrimSpace(out.String())
		if dir == "" {
			return cwd, nil
		}
		return path.Clean(dir), nil
	case <-ctx.Done():
		_ = sess.Close()
		return "", ctx.Err()
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cappedBuffer is a thread-safe byte buffer capped at maxBytes.
type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func newCappedBuffer(maxBytes int) *cappedBuffer {
	return &cappedBuffer{maxBytes: maxBytes}
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	remain := b.maxBytes - b.buf.Len()
	if remain <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > remain {
		b.buf.Write(p[:remain])
		b.truncated = true
		return origLen, nil
	}
	b.buf.Write(p)
	return origLen, nil
}

func (b *cappedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *cappedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
