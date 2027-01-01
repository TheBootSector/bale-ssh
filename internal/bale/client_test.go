package bale

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEditMessageTextPermissiveParsing(t *testing.T) {
	responses := []string{
		`{"ok":true,"result":true}`,
		`{"ok":true,"result":{}}`,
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
}
