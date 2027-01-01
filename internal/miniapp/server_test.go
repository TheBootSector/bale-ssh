package miniapp

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/sshx"
	"golang.org/x/crypto/ssh"
)

func startMiniAppTestSSH(t *testing.T) (string, func()) {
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
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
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
							case "pty-req", "window-change":
								_ = req.Reply(true, nil)
							case "shell":
								_ = req.Reply(true, nil)
								_, _ = io.WriteString(ch, "\x1b[32mSHELL\x1b[0m")
								go func() {
									_, _ = io.Copy(ch, ch)
									_ = ch.Close()
								}()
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

func dialTestWS(t *testing.T, serverURL, path, origin string) (net.Conn, *bufio.Reader) {
	t.Helper()
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nOrigin: %s\r\n\r\n",
		path, u.Host, wsKey, origin,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		_ = conn.Close()
		t.Fatalf("expected 101 upgrade, got %q (err=%v)", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read handshake header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	return conn, br
}

func writeMaskedClientFrame(t *testing.T, conn net.Conn, op byte, payload []byte, masked bool) {
	t.Helper()
	var hdr [10]byte
	hdr[0] = 0x80 | op
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	n := len(payload)
	hl := 2
	switch {
	case n < 126:
		hdr[1] = maskBit | byte(n)
	default:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hl = 4
	}
	if _, err := conn.Write(hdr[:hl]); err != nil {
		t.Fatalf("write frame hdr: %v", err)
	}
	if masked {
		mask := [4]byte{1, 2, 3, 4}
		if _, err := conn.Write(mask[:]); err != nil {
			t.Fatalf("write mask: %v", err)
		}
		out := make([]byte, n)
		for i, b := range payload {
			out[i] = b ^ mask[i&3]
		}
		if _, err := conn.Write(out); err != nil {
			t.Fatalf("write masked payload: %v", err)
		}
		return
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write unmasked payload: %v", err)
	}
}

func readServerFrame(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read server frame hdr: %v", err)
	}
	op := hdr[0] & 0x0F
	n := int(hdr[1] & 0x7F)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			t.Fatalf("read ext len: %v", err)
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return op, buf
}

func TestMiniAppStaticHeadersAndCSWSH(t *testing.T) {
	mgr, err := sshx.NewManager(sshx.ManagerConfig{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	srv, err := NewServer(Config{
		BotToken:  "123:TOKEN",
		PublicURL: "https://app.example.com/terminal",
		BasePath:  "/terminal",
		SSH:       mgr,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Shutdown()

	// Redirect /terminal -> /terminal/?sid=1.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/terminal?sid=1", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/terminal/?sid=1" {
		t.Fatalf("expected 301 redirect preserving sid, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// Serve index.html with strict CSP.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/terminal/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://tapi.bale.ai/miniapp.js") {
		t.Fatalf("unexpected index.html response: %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "wss://app.example.com") {
		t.Fatalf("missing wss connect-src in CSP: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}

	// Vendored xterm.js assets served cleanly.
	for _, p := range []string{"/terminal/vendor/xterm.js", "/terminal/vendor/xterm.css", "/terminal/vendor/addon-fit.js", "/terminal/app.js", "/terminal/app.css"} {
		r := httptest.NewRecorder()
		srv.ServeHTTP(r, httptest.NewRequest(http.MethodGet, p, nil))
		if r.Code != http.StatusOK || r.Body.Len() == 0 {
			t.Fatalf("asset %s failed: code=%d len=%d", p, r.Code, r.Body.Len())
		}
	}

	// Traversal rejected.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/terminal/vendor/../../secret", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on traversal, got %d", rec.Code)
	}

	// CSWSH: mismatched or missing Origin must return 403.
	for _, origin := range []string{"", "https://evil.example.com"} {
		req := httptest.NewRequest(http.MethodGet, "/terminal/ws", nil)
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")))
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		r := httptest.NewRecorder()
		srv.ServeHTTP(r, req)
		if r.Code != http.StatusForbidden {
			t.Fatalf("origin %q: expected 403, got %d", origin, r.Code)
		}
	}
}

func TestMiniAppWebSocketAuthTenantIsolationAndPTY(t *testing.T) {
	sshAddr, stopSSH := startMiniAppTestSSH(t)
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
		DialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// Open session owned by user 100.
	_, err = mgr.Connect(context.Background(), sshx.ConnectRequest{
		UserID: 100, ChatID: 100, Host: host, Port: port, Username: "u", AuthMethod: "password", Password: []byte("pw"),
	})
	var unk *sshx.HostKeyUnknownError
	if !errors.As(err, &unk) {
		t.Fatalf("expected HostKeyUnknownError, got %v", err)
	}
	sess, err := mgr.Connect(context.Background(), sshx.ConnectRequest{
		UserID: 100, ChatID: 100, Host: host, Port: port, Username: "u", AuthMethod: "password", Password: []byte("pw"), ConfirmedHostB64: unk.Base64Key,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	token := "123:SECRET_TOKEN"
	var miniSrv *Server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		miniSrv.ServeHTTP(w, r)
	}))
	defer ts.Close()

	miniSrv, err = NewServer(Config{
		BotToken:      token,
		PublicURL:     ts.URL + "/terminal",
		BasePath:      "/terminal",
		MaxPTYPerUser: 1,
		MaxTotalPTY:   10,
		SSH:           mgr,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer miniSrv.Shutdown()

	// 1. Unmasked client frame rejected with close code 1002 (RFC 6455 §5.1).
	cBad, brBad := dialTestWS(t, ts.URL, "/terminal/ws", ts.URL)
	writeMaskedClientFrame(t, cBad, wsOpText, []byte(`{"type":"auth"}`), false)
	_ = cBad.SetReadDeadline(time.Now().Add(2 * time.Second))
	op, closePayload := readServerFrame(t, brBad)
	if op != wsOpClose || len(closePayload) < 2 || binary.BigEndian.Uint16(closePayload[:2]) != wsCloseProtocolError {
		t.Fatalf("expected close frame 1002 for unmasked client frame, got op=%d payload=%v", op, closePayload)
	}
	_ = cBad.Close()

	// 2. Tenant isolation: user 200 cannot attach to user 100's session ID.
	otherAuth := signTestInitData(token, map[string]string{
		"auth_date": strconv.FormatInt(time.Now().Unix(), 10),
		"user":      `{"id":200}`,
	})
	cIso, brIso := dialTestWS(t, ts.URL, "/terminal/ws", ts.URL)
	authFrame, _ := json.Marshal(wsClientMsg{Type: "auth", InitData: otherAuth, SessionID: sess.ID})
	writeMaskedClientFrame(t, cIso, wsOpText, authFrame, true)
	_ = cIso.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, rawMsg := readServerFrame(t, brIso)
	var isoResp wsServerMsg
	_ = json.Unmarshal(rawMsg, &isoResp)
	if isoResp.Type != "error" || isoResp.Code != "no_session" {
		t.Fatalf("expected tenant isolation no_session error, got %+v", isoResp)
	}
	_ = cIso.Close()

	// 3. Valid owner connects, receives ready + raw ANSI PTY output, echoes binary stdin, enforces MaxPTYPerUser=1.
	ownerAuth := signTestInitData(token, map[string]string{
		"auth_date": strconv.FormatInt(time.Now().Unix(), 10),
		"user":      `{"id":100}`,
	})
	c, br := dialTestWS(t, ts.URL, "/terminal/ws", ts.URL)
	defer func() { _ = c.Close() }()
	ownerFrame, _ := json.Marshal(wsClientMsg{Type: "auth", InitData: ownerAuth, SessionID: sess.ID, Cols: 90, Rows: 30})
	writeMaskedClientFrame(t, c, wsOpText, ownerFrame, true)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))

	op, readyBytes := readServerFrame(t, br)
	if op != wsOpText {
		t.Fatalf("expected text ready frame, got opcode %d", op)
	}
	var ready wsServerMsg
	if err := json.Unmarshal(readyBytes, &ready); err != nil || ready.Type != "ready" || ready.SessionID != sess.ID {
		t.Fatalf("unexpected ready frame: %s (err=%v)", readyBytes, err)
	}

	op, ptyBytes := readServerFrame(t, br)
	if op != wsOpBinary || !strings.Contains(string(ptyBytes), "\x1b[32mSHELL\x1b[0m") {
		t.Fatalf("expected binary ANSI PTY frame, got op=%d data=%q", op, string(ptyBytes))
	}

	// Second concurrent PTY for same user must fail quota_exceeded.
	c2, br2 := dialTestWS(t, ts.URL, "/terminal/ws", ts.URL)
	writeMaskedClientFrame(t, c2, wsOpText, ownerFrame, true)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, qBytes := readServerFrame(t, br2)
	var qResp wsServerMsg
	_ = json.Unmarshal(qBytes, &qResp)
	if qResp.Type != "error" || qResp.Code != "quota_exceeded" {
		t.Fatalf("expected quota_exceeded, got %+v", qResp)
	}
	_ = c2.Close()

	// Send binary stdin and verify echo.
	writeMaskedClientFrame(t, c, wsOpBinary, []byte("ping\n"), true)
	op, echoBytes := readServerFrame(t, br)
	if op != wsOpBinary || string(echoBytes) != "ping\n" {
		t.Fatalf("expected echoed binary frame, got op=%d data=%q", op, string(echoBytes))
	}
}
