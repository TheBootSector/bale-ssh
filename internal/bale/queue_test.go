package bale

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueueRetries429WithCooldown(t *testing.T) {
	q := NewQueue(100, 100, 10, 1200*time.Millisecond)
	defer q.Close()

	var calls atomic.Int32
	start := time.Now()
	err := q.Do(context.Background(), 9000000000123, func(_ context.Context) error {
		if calls.Add(1) == 1 {
			return &APIError{
				Method:      "sendMessage",
				HTTPStatus:  429,
				Code:        429,
				Description: "Too Many Requests",
				RetryAfter:  1,
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 calls, got %d", calls.Load())
	}
	if time.Since(start) < 900*time.Millisecond {
		t.Fatalf("expected cooldown wait >= ~1s, got %v", time.Since(start))
	}
}

func TestQueueEditDebounceCoalesces(t *testing.T) {
	q := NewQueue(100, 100, 10, 1200*time.Millisecond)
	defer q.Close()

	var executed atomic.Int32
	var lastVal atomic.Int32
	key := EditKey{ChatID: 100, MessageID: 200}

	// Prime lastSent with an immediate flush.
	if err := q.FlushEdit(context.Background(), key, 100, func(_ context.Context) error {
		executed.Add(1)
		lastVal.Store(1)
		return nil
	}); err != nil {
		t.Fatalf("FlushEdit: %v", err)
	}

	start := time.Now()
	for i := int32(2); i <= 5; i++ {
		val := i
		q.ScheduleEdit(key, 100, func(_ context.Context) error {
			executed.Add(1)
			lastVal.Store(val)
			return nil
		})
	}

	time.Sleep(150 * time.Millisecond)
	if executed.Load() != 1 {
		t.Fatalf("expected rapid edits to stay debounced, got %d executions", executed.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	for executed.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if executed.Load() != 2 {
		t.Fatalf("expected exactly 2 executions total, got %d", executed.Load())
	}
	if lastVal.Load() != 5 {
		t.Fatalf("expected latest coalesced value 5, got %d", lastVal.Load())
	}
	if time.Since(start) < 1100*time.Millisecond {
		t.Fatalf("expected >= ~1.2s debounce spacing, got %v", time.Since(start))
	}
}
