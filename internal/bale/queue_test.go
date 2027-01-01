package bale

import (
	"context"
	"sync"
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

func TestQueueCleanupAndClosedFlush(t *testing.T) {
	q := NewQueue(100, 100, 10, 1200*time.Millisecond)
	old := time.Now().Add(-2 * queueIdleEntryTTL)

	q.mu.Lock()
	q.userBuckets[42] = &tokenBucket{rate: 1, burst: 1, tokens: 1, lastTime: old}
	q.userCooldown[42] = old
	q.lastCleanup = old
	q.cleanupUserStateLocked(time.Now())
	_, bucketExists := q.userBuckets[42]
	_, coolExists := q.userCooldown[42]
	q.mu.Unlock()
	if bucketExists || coolExists {
		t.Fatalf("expected idle user bucket and expired cooldown evicted")
	}

	key := EditKey{ChatID: 1, MessageID: 2}
	var ran atomic.Bool
	q.editMu.Lock()
	q.editSlots[key] = &editSlot{
		timerGen: 2,
		pending: func(_ context.Context) error {
			ran.Store(true)
			return nil
		},
	}
	q.editMu.Unlock()
	// Stale timer callback from generation 1 must not execute generation 2's pending edit.
	q.runScheduledEdit(key, 1, 1)
	if ran.Load() {
		t.Fatalf("stale timer generation fired newer pending edit")
	}

	q.editMu.Lock()
	q.editSlots[key] = &editSlot{lastSent: old}
	q.lastEditCleanup = old
	q.cleanupEditSlotsLocked(time.Now())
	_, slotExists := q.editSlots[key]
	q.editMu.Unlock()
	if slotExists {
		t.Fatalf("expected idle edit slot evicted")
	}

	q.Close()
	if err := q.FlushEdit(context.Background(), key, 1, func(_ context.Context) error { return nil }); err != context.Canceled {
		t.Fatalf("expected context.Canceled from closed queue FlushEdit, got %v", err)
	}
}

func TestQueueDoesNotWasteGlobalTokenOnBlockedUser(t *testing.T) {
	// Global rate allows only 5 burst; user 1 is limited to 1 burst and slow refill.
	q := NewQueue(1, 0.2, 1, 1200*time.Millisecond)
	defer q.Close()

	// Drain user 1's single burst token.
	if err := q.Do(context.Background(), 1, func(_ context.Context) error { return nil }); err != nil {
		t.Fatalf("user 1 initial call failed: %v", err)
	}

	// Spin up blocked calls for user 1; they must NOT drain the remaining 4 global tokens.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = q.Do(ctx, 1, func(_ context.Context) error { return nil })
		}()
	}
	time.Sleep(50 * time.Millisecond)

	// User 2 must still have an immediate global token available.
	start := time.Now()
	if err := q.Do(context.Background(), 2, func(_ context.Context) error { return nil }); err != nil {
		t.Fatalf("user 2 call failed: %v", err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("noisy user 1 starved user 2 of global tokens (wait=%v)", time.Since(start))
	}
	wg.Wait()
}

func TestQueueStaleScheduledEditAbortedAfterFlush(t *testing.T) {
	q := NewQueue(100, 100, 10, 1200*time.Millisecond)
	defer q.Close()

	key := EditKey{ChatID: 7, MessageID: 8}
	entered := make(chan struct{})
	release429 := make(chan struct{})
	var eventsMu sync.Mutex
	var events []string
	record := func(s string) {
		eventsMu.Lock()
		events = append(events, s)
		eventsMu.Unlock()
	}

	var attempts atomic.Int32
	q.ScheduleEdit(key, 7, func(_ context.Context) error {
		if attempts.Add(1) == 1 {
			close(entered)
			<-release429
			record("partial-429")
			return &APIError{Method: "editMessageText", HTTPStatus: 429, Code: 429, RetryAfter: 1}
		}
		record("partial-retry-STALE")
		return nil
	})

	<-entered
	flushDone := make(chan error, 1)
	go func() {
		flushDone <- q.FlushEdit(context.Background(), key, 7, func(_ context.Context) error {
			record("final")
			return nil
		})
	}()
	// Wait slightly so FlushEdit registers its higher sequence number before 429 returns.
	time.Sleep(50 * time.Millisecond)
	close(release429)

	if err := <-flushDone; err != nil {
		t.Fatalf("FlushEdit failed: %v", err)
	}
	// Give any erroneously queued retry a window to fire.
	time.Sleep(150 * time.Millisecond)

	eventsMu.Lock()
	defer eventsMu.Unlock()
	for _, ev := range events {
		if ev == "partial-retry-STALE" {
			t.Fatalf("stale scheduled edit overwrote newer FlushEdit: %v", events)
		}
	}
	if len(events) < 2 || events[len(events)-1] != "final" {
		t.Fatalf("expected final edit last, got %v", events)
	}
}
