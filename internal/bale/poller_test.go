package bale

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestPollerAdvancesOffsetAndHandles429(t *testing.T) {
	var call atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := call.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":10},{"update_id":12}]}`))
		case 2:
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":429,"description":"slow down","parameters":{"retry_after":1}}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":13}]}`))
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientOptions{Token: "123:TOKEN", APIBase: srv.URL, ForceIPv4: false})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var seen []int64
	p := NewPoller(c, nil, func(_ context.Context, upd Update) {
		seen = append(seen, upd.UpdateID)
		if upd.UpdateID == 13 {
			cancel()
		}
	})

	start := time.Now()
	err = p.Run(ctx)
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if time.Since(start) < 900*time.Millisecond {
		t.Fatalf("expected poller to respect RetryAfter=1s, elapsed=%v", time.Since(start))
	}
	if len(seen) != 3 || seen[0] != 10 || seen[1] != 12 || seen[2] != 13 {
		t.Fatalf("unexpected update sequence: %v", seen)
	}
	if p.offset != 14 {
		t.Fatalf("expected offset=14, got %d", p.offset)
	}
}
