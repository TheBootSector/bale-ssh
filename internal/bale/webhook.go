package bale

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
)

const (
	maxWebhookBodyBytes   = 1 << 20 // 1 MiB
	maxConcurrentHandlers = 256
)

// WebhookHandler serves Bale webhook POST updates on a high-entropy secret path
// (since Bale's setWebhook API has no X-Telegram-Bot-Api-Secret-Token header).
type WebhookHandler struct {
	secretPath []byte
	onUpdate   func(Update)
	sem        chan struct{}
	wg         sync.WaitGroup
}

// Wait blocks until all accepted asynchronous webhook update callbacks return.
func (h *WebhookHandler) Wait() {
	h.wg.Wait()
}

// NewWebhookHandler constructs an http.Handler listening on secretPath and /healthz.
func NewWebhookHandler(secretPath string, onUpdate func(Update)) *WebhookHandler {
	return &WebhookHandler{
		secretPath: []byte(secretPath),
		onUpdate:   onUpdate,
		sem:        make(chan struct{}, maxConcurrentHandlers),
	}
}

// ServeHTTP validates path in constant time, decodes the update, and responds quickly.
func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}

	if subtle.ConstantTimeCompare([]byte(r.URL.Path), h.secretPath) != 1 {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}

	var upd Update
	if err := json.Unmarshal(data, &upd); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	w.WriteHeader(http.StatusOK)
	if h.onUpdate != nil {
		select {
		case h.sem <- struct{}{}:
			h.wg.Add(1)
			go func() {
				defer h.wg.Done()
				defer func() { <-h.sem }()
				h.onUpdate(upd)
			}()
		default:
			// Shed load rather than spawning unbounded goroutines.
		}
	}
}
