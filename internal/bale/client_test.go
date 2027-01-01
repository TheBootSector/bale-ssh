package bale

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEditMessageTextPermissiveParsing(t *testing.T) {
	responses := []string{
		`{"ok":true,"result":true}`,
		`  {"ok":true,"result":{}}`,
		`{"ok":true,"result":{"message_id":77,"chat":{"id":9000000000001,"type":"private"}}}`,
	}
	idx := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "parse_mode") {
			t.Errorf("request must never send parse_mode: %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(responses[idx]))
		idx++
	}))
	defer srv.Close()

	c, err := NewClient(ClientOptions{Token: "123:SECRET_TOKEN", APIBase: srv.URL, ForceIPv4: false})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	for i := range responses {
		msg, err := c.EditMessageText(context.Background(), EditMessageTextRequest{
			ChatID:    9000000000001,
			MessageID: 55,
			Text:      "updated",
		})
		if err != nil {
			t.Fatalf("case %d: unexpected error: %v", i, err)
		}
		if msg.Chat.ID != 9000000000001 {
			t.Fatalf("case %d: chat id = %d", i, msg.Chat.ID)
		}
		if i < 2 && msg.MessageID != 55 {
			t.Fatalf("case %d: expected fallback message_id 55, got %d", i, msg.MessageID)
		}
		if i == 2 && msg.MessageID != 77 {
			t.Fatalf("case %d: expected message_id 77, got %d", i, msg.MessageID)
		}
	}
}

func TestDeleteMessageBestEffort(t *testing.T) {
	status := http.StatusForbidden
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          false,
			"error_code":  status,
			"description": "forbidden",
		})
	}))
	defer srv.Close()

	c, _ := NewClient(ClientOptions{Token: "123:SECRET_TOKEN", APIBase: srv.URL, ForceIPv4: false})
	if err := c.DeleteMessageBestEffort(context.Background(), 1, 2); err != nil {
		t.Fatalf("expected 403 ignored, got %v", err)
	}
	status = http.StatusBadRequest
	if err := c.DeleteMessageBestEffort(context.Background(), 1, 2); err != nil {
		t.Fatalf("expected 400 ignored, got %v", err)
	}
	status = http.StatusInternalServerError
	if err := c.DeleteMessageBestEffort(context.Background(), 1, 2); err == nil {
		t.Fatalf("expected 500 returned as error")
	}
}

func TestCallbackDataLimitAndTokenScrubbing(t *testing.T) {
	tok := "987654:VERY_SECRET_TOKEN_1234567890"
	c, _ := NewClient(ClientOptions{Token: tok, APIBase: "http://127.0.0.1:1", ForceIPv4: false})

	_, err := c.SendMessage(context.Background(), SendMessageRequest{
		ChatID: 1,
		Text:   "hi",
		ReplyMarkup: &InlineKeyboardMarkup{
			InlineKeyboard: [][]InlineKeyboardButton{{
				{Text: "bad", CallbackData: strings.Repeat("x", 65)},
			}},
		},
	})
	if !errors.Is(err, ErrCallbackDataTooLong) {
		t.Fatalf("expected ErrCallbackDataTooLong, got %v", err)
	}

	_, err = c.GetMe(context.Background())
	if err == nil {
		t.Fatalf("expected connection error")
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatalf("bot token leaked in error: %v", err)
	}
}

func TestRetryAfterHeaderFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":429,"description":"slow down"}`))
	}))
	defer srv.Close()

	c, err := NewClient(ClientOptions{Token: "123:SECRET_TOKEN", APIBase: srv.URL, ForceIPv4: false})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = c.GetMe(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 7 {
		t.Fatalf("expected RetryAfter=7 from header fallback, got %v", err)
	}

	httpDate := time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat)
	if secs := parseRetryAfterHeader(httpDate); secs < 1 || secs > 10 {
		t.Fatalf("expected HTTP-date Retry-After in [1,10], got %d", secs)
	}
}

func TestClientFilesWebhookAndSOCKS5(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("ParseMultipartForm: %v", err)
			}
			if r.FormValue("parse_mode") != "" {
				t.Errorf("sendDocument must not include parse_mode")
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":11,"chat":{"id":42,"type":"private"}}}`))
		case strings.HasSuffix(r.URL.Path, "/getFile"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"file_id":"f1","file_size":5,"file_path":"docs/hello.txt"}}`))
		case strings.HasSuffix(r.URL.Path, "/docs/hello.txt"):
			_, _ = w.Write([]byte("hello"))
		case strings.HasSuffix(r.URL.Path, "/setWebhook"):
			_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tok := "123:SECRET_TOKEN"
	c, err := NewClient(ClientOptions{Token: tok, APIBase: srv.URL, ForceIPv4: false})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.SetWebhook(context.Background(), "https://bot.example.com/"+tok); err == nil {
		t.Fatalf("expected SetWebhook to reject bot token in URL")
	}
	if err := c.SetWebhook(context.Background(), "https://bot.example.com/wh/safe"); err != nil {
		t.Fatalf("SetWebhook failed: %v", err)
	}
	if _, err := c.SendDocument(context.Background(), 42, "out.log", []byte("abc"), "cap", nil); err != nil {
		t.Fatalf("SendDocument failed: %v", err)
	}
	f, err := c.GetFile(context.Background(), "f1")
	if err != nil || f.FilePath != "docs/hello.txt" {
		t.Fatalf("GetFile failed: f=%+v err=%v", f, err)
	}
	data, err := c.DownloadFile(context.Background(), f.FilePath, 10)
	if err != nil || string(data) != "hello" {
		t.Fatalf("DownloadFile failed: data=%q err=%v", data, err)
	}
	if _, err := c.DownloadFile(context.Background(), f.FilePath, 4); err == nil {
		t.Fatalf("expected DownloadFile size limit enforced")
	}
	for _, bad := range []string{"../secret", "a/%2e%2e/b", "a?x=1", "a#b", `a\b`, "http://evil"} {
		if _, err := c.DownloadFile(context.Background(), bad, 10); err == nil {
			t.Fatalf("expected unsafe filePath %q rejected", bad)
		}
	}

	// Minimal in-process SOCKS5 server verifying ForceIPv4 ("tcp4") works through proxy.FromURL.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	defer func() { _ = ln.Close() }()
	_, targetPortStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	_ = targetPortStr
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		hdr := make([]byte, 3)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00}) // no auth
		req := make([]byte, 4)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		var dstLen int
		switch req[3] {
		case 0x01:
			dstLen = 4 + 2
		case 0x03:
			var l [1]byte
			_, _ = io.ReadFull(conn, l[:])
			dstLen = int(l[0]) + 2
		case 0x04:
			dstLen = 16 + 2
		}
		_, _ = io.ReadFull(conn, make([]byte, dstLen))
		// Reply succeeded and tunnel straight to httptest server.
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		up, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			return
		}
		defer func() { _ = up.Close() }()
		go func() { _, _ = io.Copy(up, conn) }()
		_, _ = io.Copy(conn, up)
	}()

	pc, err := NewClient(ClientOptions{
		Token:     tok,
		APIBase:   srv.URL,
		ProxyURL:  "socks5://" + ln.Addr().String(),
		ForceIPv4: true,
	})
	if err != nil {
		t.Fatalf("NewClient SOCKS5: %v", err)
	}
	if err := pc.SetWebhook(context.Background(), "https://bot.example.com/wh/safe"); err != nil {
		t.Fatalf("SOCKS5 request with ForceIPv4 failed: %v", err)
	}
}

func TestClientCoreMethodsRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "parse_mode") {
			t.Errorf("%s must not send parse_mode: %s", r.URL.Path, body)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getMe"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":9000000000001,"is_bot":true,"username":"bale_ssh_bot"}}`))
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42,"chat":{"id":9000000000002,"type":"private"}}}`))
		case strings.HasSuffix(r.URL.Path, "/deleteWebhook"):
			_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			_, _ = w.Write([]byte(`{"ok":true,"result":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientOptions{Token: "123:TOK", APIBase: srv.URL, ForceIPv4: false})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	me, err := c.GetMe(context.Background())
	if err != nil || me.ID != 9000000000001 || me.Username != "bale_ssh_bot" {
		t.Fatalf("GetMe unexpected: me=%+v err=%v", me, err)
	}
	msg, err := c.SendMessage(context.Background(), SendMessageRequest{ChatID: 9000000000002, Text: "hi"})
	if err != nil || msg.MessageID != 42 || msg.Chat.ID != 9000000000002 {
		t.Fatalf("SendMessage unexpected: msg=%+v err=%v", msg, err)
	}
	if err := c.DeleteWebhook(context.Background()); err != nil {
		t.Fatalf("DeleteWebhook failed: %v", err)
	}
	if err := c.AnswerCallbackQuery(context.Background(), AnswerCallbackQueryRequest{CallbackQueryID: "cb1", Text: "ok"}); err != nil {
		t.Fatalf("AnswerCallbackQuery failed: %v", err)
	}
	updates, err := c.GetUpdates(context.Background(), GetUpdatesRequest{Timeout: 1})
	if err != nil || len(updates) != 0 {
		t.Fatalf("GetUpdates unexpected: updates=%v err=%v", updates, err)
	}
}
