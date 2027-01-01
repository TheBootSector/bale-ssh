package bale

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	maxRateLimitRetries = 3
	queueCleanupEvery   = 5 * time.Minute
	queueIdleEntryTTL   = 30 * time.Minute
)

// tokenBucket is a minimal dependency-free token bucket limiter.
// Access is synchronized by Queue.mu.
type tokenBucket struct {
	rate     float64
	burst    float64
	tokens   float64
	lastTime time.Time
}

func newTokenBucket(rate float64, burst int) *tokenBucket {
	if rate <= 0 {
		rate = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &tokenBucket{
		rate:     rate,
		burst:    float64(burst),
		tokens:   float64(burst),
		lastTime: time.Now(),
	}
}

func (b *tokenBucket) refill(now time.Time) {
	elapsed := now.Sub(b.lastTime).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.lastTime = now
	}
}

func (b *tokenBucket) neededWait(now time.Time) time.Duration {
	b.refill(now)
	if b.tokens >= 1.0 {
		return 0
	}
	deficit := 1.0 - b.tokens
	return time.Duration(deficit / b.rate * float64(time.Second))
}

// EditKey uniquely identifies an editable card message.
type EditKey struct {
	ChatID    int64
	MessageID int64
}

type editSlot struct {
	lastSent time.Time
	seq      uint64
	timerGen uint64
	timer    *time.Timer
	pending  func(context.Context) error
}

// Queue enforces global and per-user rate limits, HTTP 429 retry_after cooldowns,
// and >=1200ms per-message editMessageText debouncing.
type Queue struct {
	globalBucket *tokenBucket
	perUserRate  float64
	perUserBurst int
	editDebounce time.Duration

	mu            sync.Mutex
	userBuckets   map[int64]*tokenBucket
	userCooldown  map[int64]time.Time
	globalCoolEnd time.Time
	lastCleanup   time.Time

	editMu          sync.Mutex
	editSlots       map[EditKey]*editSlot
	lastEditCleanup time.Time
	closed          bool
	baseCtx         context.Context
	cancelAll       context.CancelFunc
	wg              sync.WaitGroup
}

// NewQueue constructs a rate-limiting outbound queue.
func NewQueue(globalRate, perUserRate float64, perUserBurst int, editDebounce time.Duration) *Queue {
	if editDebounce < 1200*time.Millisecond {
		editDebounce = 1200 * time.Millisecond
	}
	globalBurst := int(globalRate)
	if globalBurst < 5 {
		globalBurst = 5
	}
	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	return &Queue{
		globalBucket:    newTokenBucket(globalRate, globalBurst),
		perUserRate:     perUserRate,
		perUserBurst:    perUserBurst,
		editDebounce:    editDebounce,
		userBuckets:     make(map[int64]*tokenBucket),
		userCooldown:    make(map[int64]time.Time),
		lastCleanup:     now,
		editSlots:       make(map[EditKey]*editSlot),
		lastEditCleanup: now,
		baseCtx:         ctx,
		cancelAll:       cancel,
	}
}

// Close cancels pending debounced edits and waits for active timers.
func (q *Queue) Close() {
	q.editMu.Lock()
	q.closed = true
	for _, slot := range q.editSlots {
		if slot.timer != nil {
			slot.timer.Stop()
			slot.timer = nil
		}
		slot.pending = nil
	}
	q.editMu.Unlock()
	q.cancelAll()
	q.wg.Wait()
}

// Do executes fn respecting global/per-user rate limits and 429 retry_after backoff.
func (q *Queue) Do(ctx context.Context, userID int64, fn func(context.Context) error) error {
	return q.do(ctx, userID, nil, fn)
}

func (q *Queue) do(ctx context.Context, userID int64, isStale func() bool, fn func(context.Context) error) error {
	for attempt := 0; attempt <= maxRateLimitRetries; attempt++ {
		if err := q.waitTurn(ctx, userID); err != nil {
			return err
		}
		if isStale != nil && isStale() {
			return nil
		}
		err := fn(ctx)
		if err == nil {
			return nil
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) && (apiErr.HTTPStatus == 429 || apiErr.Code == 429) {
			if isStale != nil && isStale() {
				return nil
			}
			wait := time.Duration(apiErr.RetryAfter) * time.Second
			if wait <= 0 {
				wait = time.Duration(attempt+1) * 2 * time.Second
			}
			if wait > 60*time.Second {
				wait = 60 * time.Second
			}
			q.recordCooldown(userID, wait)
			if attempt == maxRateLimitRetries {
				return err
			}
			continue
		}
		return err
	}
	return nil
}

func (q *Queue) waitTurn(ctx context.Context, userID int64) error {
	for {
		now := time.Now()
		var wait time.Duration

		q.mu.Lock()
		q.cleanupUserStateLocked(now)
		if d := q.globalCoolEnd.Sub(now); d > wait {
			wait = d
		}
		if userID != 0 {
			if cd, ok := q.userCooldown[userID]; ok {
				if d := cd.Sub(now); d > wait {
					wait = d
				} else {
					delete(q.userCooldown, userID)
				}
			}
		}
		ub := q.userBuckets[userID]
		if ub == nil && userID != 0 {
			ub = newTokenBucket(q.perUserRate, q.perUserBurst)
			q.userBuckets[userID] = ub
		}

		// Reserve global and per-user tokens atomically so a rate-limited user
		// never consumes and wastes a global token while sleeping.
		if wait == 0 {
			gWait := q.globalBucket.neededWait(now)
			var uWait time.Duration
			if ub != nil {
				uWait = ub.neededWait(now)
			}
			if gWait == 0 && uWait == 0 {
				q.globalBucket.tokens -= 1.0
				if ub != nil {
					ub.tokens -= 1.0
				}
				q.mu.Unlock()
				return nil
			}
			if gWait > wait {
				wait = gWait
			}
			if uWait > wait {
				wait = uWait
			}
		}
		q.mu.Unlock()

		if wait <= 0 {
			wait = time.Millisecond
		}
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
}

func (q *Queue) recordCooldown(userID int64, d time.Duration) {
	until := time.Now().Add(d)
	q.mu.Lock()
	defer q.mu.Unlock()
	if until.After(q.globalCoolEnd) {
		q.globalCoolEnd = until
	}
	if userID != 0 && until.After(q.userCooldown[userID]) {
		q.userCooldown[userID] = until
	}
}

func (q *Queue) cleanupUserStateLocked(now time.Time) {
	if now.Sub(q.lastCleanup) < queueCleanupEvery {
		return
	}
	q.lastCleanup = now
	for uid, cd := range q.userCooldown {
		if !cd.After(now) {
			delete(q.userCooldown, uid)
		}
	}
	for uid, ub := range q.userBuckets {
		idle := now.Sub(ub.lastTime) > queueIdleEntryTTL
		if idle {
			if _, cooling := q.userCooldown[uid]; !cooling {
				delete(q.userBuckets, uid)
			}
		}
	}
}

func (q *Queue) cleanupEditSlotsLocked(now time.Time) {
	if now.Sub(q.lastEditCleanup) < queueCleanupEvery {
		return
	}
	q.lastEditCleanup = now
	for key, slot := range q.editSlots {
		if slot.timer == nil && slot.pending == nil && now.Sub(slot.lastSent) > queueIdleEntryTTL {
			delete(q.editSlots, key)
		}
	}
}

// ScheduleEdit coalesces rapid updates to the same card message, ensuring edits
// are sent no more frequently than editDebounce (>= 1200ms).
func (q *Queue) ScheduleEdit(key EditKey, userID int64, fn func(context.Context) error) {
	q.editMu.Lock()
	defer q.editMu.Unlock()
	if q.closed {
		return
	}
	q.cleanupEditSlotsLocked(time.Now())

	slot := q.editSlots[key]
	if slot == nil {
		slot = &editSlot{}
		q.editSlots[key] = slot
	}
	slot.seq++
	slot.pending = fn

	if slot.timer != nil {
		return
	}

	wait := q.editDebounce - time.Since(slot.lastSent)
	if wait < 0 {
		wait = 0
	}
	gen := slot.timerGen
	slot.timer = time.AfterFunc(wait, func() {
		q.runScheduledEdit(key, userID, gen)
	})
}

func (q *Queue) runScheduledEdit(key EditKey, userID int64, gen uint64) {
	q.editMu.Lock()
	if q.closed {
		q.editMu.Unlock()
		return
	}
	slot := q.editSlots[key]
	if slot == nil || slot.pending == nil || slot.timerGen != gen {
		if slot != nil && slot.timerGen == gen {
			slot.timer = nil
		}
		q.editMu.Unlock()
		return
	}
	fn := slot.pending
	mySeq := slot.seq
	slot.pending = nil
	slot.timer = nil
	slot.timerGen++
	slot.lastSent = time.Now()
	q.wg.Add(1)
	q.editMu.Unlock()

	defer q.wg.Done()
	isStale := func() bool {
		q.editMu.Lock()
		defer q.editMu.Unlock()
		return q.closed || q.editSlots[key] != slot || slot.seq != mySeq
	}
	_ = q.do(q.baseCtx, userID, isStale, fn)
}

// FlushEdit cancels any queued debounced edit for key and executes fn after respecting
// the minimum editDebounce window (unless superseded by a newer edit).
func (q *Queue) FlushEdit(ctx context.Context, key EditKey, userID int64, fn func(context.Context) error) error {
	q.editMu.Lock()
	if q.closed {
		q.editMu.Unlock()
		return context.Canceled
	}
	q.cleanupEditSlotsLocked(time.Now())
	slot := q.editSlots[key]
	if slot == nil {
		slot = &editSlot{}
		q.editSlots[key] = slot
	}
	slot.seq++
	slot.timerGen++
	mySeq := slot.seq
	if slot.timer != nil {
		slot.timer.Stop()
		slot.timer = nil
	}
	slot.pending = nil
	wait := q.editDebounce - time.Since(slot.lastSent)
	if slot.lastSent.IsZero() {
		wait = 0
	}
	q.editMu.Unlock()

	if wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}

	q.editMu.Lock()
	if q.closed || slot.seq != mySeq {
		q.editMu.Unlock()
		return nil
	}
	slot.lastSent = time.Now()
	q.editMu.Unlock()

	return q.Do(ctx, userID, fn)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
