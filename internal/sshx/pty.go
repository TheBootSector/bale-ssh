package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	DefaultPTYCols = 80
	DefaultPTYRows = 24
	DefaultPTYTerm = "xterm-256color"
	minPTYCols     = 20
	maxPTYCols     = 400
	minPTYRows     = 5
	maxPTYRows     = 200
)

var allowedPTYTerms = map[string]struct{}{
	"xterm-256color": {},
	"xterm":          {},
	"vt100":          {},
	"linux":          {},
}

// PTYSession wraps an interactive SSH PTY shell channel tied to a parent Session.
// It updates parent Session activity on reads/writes and is automatically closed
// when the parent Session disconnects or expires.
type PTYSession struct {
	parent    *Session
	sshSess   *ssh.Session
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	closeOnce sync.Once
	closeErr  error
}

// SanitizePTYTerm enforces a safe terminal identifier allowlist.
func SanitizePTYTerm(term string) string {
	if _, ok := allowedPTYTerms[term]; ok {
		return term
	}
	return DefaultPTYTerm
}

// ClampPTYSize clamps terminal columns and rows to safe bounds.
func ClampPTYSize(cols, rows int) (int, int) {
	if cols <= 0 {
		cols = DefaultPTYCols
	} else if cols < minPTYCols {
		cols = minPTYCols
	} else if cols > maxPTYCols {
		cols = maxPTYCols
	}
	if rows <= 0 {
		rows = DefaultPTYRows
	} else if rows < minPTYRows {
		rows = minPTYRows
	} else if rows > maxPTYRows {
		rows = maxPTYRows
	}
	return cols, rows
}

// OpenPTY opens an interactive shell channel with a pseudo-terminal attached.
// It does not collide with chat exec commands and does not persist any data to disk.
func (s *Session) OpenPTY(ctx context.Context, term string, cols, rows int) (*PTYSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	term = SanitizePTYTerm(term)
	cols, rows = ClampPTYSize(cols, rows)

	s.mu.Lock()
	if s.closed || s.client == nil {
		s.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	client := s.client
	s.lastActive = time.Now()
	s.mu.Unlock()

	sshSess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open pty session: %w", err)
	}

	cleanup := func() {
		_ = sshSess.Close()
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSess.RequestPty(term, rows, cols, modes); err != nil {
		cleanup()
		return nil, fmt.Errorf("request pty: %w", err)
	}

	stdin, err := sshSess.StdinPipe()
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("pty stdin pipe: %w", err)
	}
	stdout, err := sshSess.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cleanup()
		return nil, fmt.Errorf("pty stdout pipe: %w", err)
	}
	stderr, err := sshSess.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		cleanup()
		return nil, fmt.Errorf("pty stderr pipe: %w", err)
	}

	if err := sshSess.Shell(); err != nil {
		_ = stdin.Close()
		cleanup()
		return nil, fmt.Errorf("start shell: %w", err)
	}

	if err := ctx.Err(); err != nil {
		_ = stdin.Close()
		cleanup()
		return nil, err
	}

	pr, pw := io.Pipe()
	var copyWG sync.WaitGroup
	copyWG.Add(2)
	var writeMu sync.Mutex
	pipeStream := func(r io.Reader) {
		defer copyWG.Done()
		buf := make([]byte, 8192)
		for {
			n, rErr := r.Read(buf)
			if n > 0 {
				writeMu.Lock()
				_, wErr := pw.Write(buf[:n])
				writeMu.Unlock()
				if wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}
	go pipeStream(stdout)
	go pipeStream(stderr)
	go func() {
		copyWG.Wait()
		_ = pw.Close()
	}()

	p := &PTYSession{
		parent:  s,
		sshSess: sshSess,
		stdin:   stdin,
		stdout:  pr,
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = p.Close()
		return nil, ErrSessionNotFound
	}
	if s.ptys == nil {
		s.ptys = make(map[*PTYSession]struct{})
	}
	s.ptys[p] = struct{}{}
	s.lastActive = time.Now()
	s.mu.Unlock()

	return p, nil
}

// Read reads raw PTY output bytes (preserving ANSI/TUI control sequences).
func (p *PTYSession) Read(buf []byte) (int, error) {
	n, err := p.stdout.Read(buf)
	if n > 0 {
		p.parent.Touch()
	}
	return n, err
}

// Write sends raw keyboard input bytes to the remote PTY stdin.
func (p *PTYSession) Write(buf []byte) (int, error) {
	p.parent.Touch()
	return p.stdin.Write(buf)
}

// Resize updates the remote PTY window dimensions.
func (p *PTYSession) Resize(cols, rows int) error {
	cols, rows = ClampPTYSize(cols, rows)
	p.parent.Touch()
	return p.sshSess.WindowChange(rows, cols)
}

// Wait blocks until the remote shell exits.
func (p *PTYSession) Wait() error {
	return p.sshSess.Wait()
}

// Close closes the PTY channel idempotently and unregisters it from its parent session.
func (p *PTYSession) Close() error {
	p.closeOnce.Do(func() {
		p.parent.mu.Lock()
		if p.parent.ptys != nil {
			delete(p.parent.ptys, p)
		}
		p.parent.mu.Unlock()

		errIn := p.stdin.Close()
		errOut := p.stdout.Close()
		errSess := p.sshSess.Close()
		p.closeErr = errors.Join(errIn, errOut, errSess)
	})
	return p.closeErr
}
