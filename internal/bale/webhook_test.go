package bale

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookHandler(t *testing.T) {
	var got atomic.Int64
	h := NewWebhookHandler("/wh/0123456789abcdef0123456789abcdef", func(u Update) {
		got.Store(u.UpdateID)
	})

	// /healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}

	// Wrong path -> 404
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/wh/wrong", bytes.NewReader([]byte(`{}`))))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("wrong path status = %d", rec.Code)
	}

	// Wrong method -> 405
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wh/0123456789abcdef0123456789abcdef", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method status = %d", rec.Code)
	}

	// Valid POST -> 200
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/wh/0123456789abcdef0123456789abcdef", bytes.NewReader([]byte(`{"update_id":42}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid POST status = %d", rec.Code)
	}

	deadline := time.Now().Add(time.Second)
	for got.Load() != 42 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got.Load() != 42 {
		t.Fatalf("expected update_id 42, got %d", got.Load())
	}
}
