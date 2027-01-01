package bale

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// Poller runs Long Polling against Bale's getUpdates endpoint.
type Poller struct {
	client         *Client
	handler        func(context.Context, Update)
	logger         *slog.Logger
	offset         int64
	allowedUpdates []string
}

// NewPoller constructs a Poller.
func NewPoller(client *Client, logger *slog.Logger, handler func(context.Context, Update)) *Poller {
	if logger == nil {
		logger = slog.Default()
	}
	return &Poller{
		client:         client,
		handler:        handler,
		logger:         logger,
		allowedUpdates: []string{"message", "callback_query"},
	}
}

// SetAllowedUpdates configures the update types requested from getUpdates.
func (p *Poller) SetAllowedUpdates(updates []string) {
	if len(updates) == 0 {
		return
	}
	p.allowedUpdates = append([]string(nil), updates...)
}

// Run polls until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) error {
	backoff := time.Second
	const maxBackoff = 15 * time.Second

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		updates, err := p.client.GetUpdates(ctx, GetUpdatesRequest{
			Offset:         p.offset,
			Limit:          50,
			Timeout:        30,
			AllowedUpdates: p.allowedUpdates,
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			wait := backoff
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.RetryAfter > 0 {
				wait = time.Duration(apiErr.RetryAfter) * time.Second
				if wait > 60*time.Second {
					wait = 60 * time.Second
				}
			} else {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}
			p.logger.Warn("getUpdates error, backing off", "err", err, "wait", wait)
			if err := sleepCtx(ctx, wait); err != nil {
				return err
			}
			continue
		}

		backoff = time.Second
		for _, upd := range updates {
			if upd.UpdateID >= p.offset {
				p.offset = upd.UpdateID + 1
			}
			p.handler(ctx, upd)
		}
	}
}
