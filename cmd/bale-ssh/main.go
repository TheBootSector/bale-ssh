package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/bot"
	"github.com/TheBootSector/bale-ssh/internal/config"
	"github.com/TheBootSector/bale-ssh/internal/sshx"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("gateway exited with error", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("configuration error: %w", err)
	}

	baleClient, err := bale.NewClient(bale.ClientOptions{
		Token:     cfg.BotToken,
		APIBase:   cfg.APIBase,
		ProxyURL:  cfg.ProxyURL,
		ForceIPv4: cfg.ForceIPv4,
	})
	if err != nil {
		return fmt.Errorf("initialize Bale client: %w", err)
	}

	sshMgr, err := sshx.NewManager(sshx.ManagerConfig{
		AllowPrivateLAN: cfg.AllowPrivateLAN,
		MaxPerUser:      cfg.MaxSessionsUser,
		MaxTotal:        cfg.MaxTotalSessions,
		IdleTimeout:     cfg.IdleTimeout,
		ConnectTimeout:  cfg.ConnectTimeout,
		CmdTimeout:      cfg.CmdTimeout,
		MaxOutputBytes:  cfg.MaxOutputBytes,
		KnownHostsFile:  cfg.KnownHostsFile,
	})
	if err != nil {
		return fmt.Errorf("initialize SSH manager: %w", err)
	}
	defer sshMgr.Close()

	queue := bale.NewQueue(cfg.GlobalRatePerSec, cfg.PerUserRatePerSec, cfg.PerUserBurst, cfg.EditDebounce)
	defer queue.Close()

	gatewayBot := bot.New(cfg, baleClient, queue, sshMgr, logger)
	defer gatewayBot.Shutdown()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Optional sanity probe against Bale getMe (non-fatal if transiently offline).
	probeCtx, probeCancel := context.WithTimeout(ctx, 10*time.Second)
	if me, err := baleClient.GetMe(probeCtx); err != nil {
		logger.Warn("getMe probe failed (will continue)", "err", err)
	} else {
		logger.Info("authenticated with Bale Bot API", "bot_id", me.ID, "username", me.Username, "mode", cfg.UpdateMode)
	}
	probeCancel()

	// Bounded concurrent update dispatch so one slow tenant never stalls another.
	sem := make(chan struct{}, 128)
	var wg sync.WaitGroup
	dispatch := func(updCtx context.Context, upd bale.Update) {
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				gatewayBot.HandleUpdate(updCtx, upd)
			}()
		default:
			logger.Warn("dropping update due to saturated worker pool", "update_id", upd.UpdateID)
		}
	}

	var runErr error
	switch cfg.UpdateMode {
	case "polling":
		// Clear any previously registered webhook so getUpdates works cleanly.
		delCtx, delCancel := context.WithTimeout(ctx, 10*time.Second)
		if err := baleClient.DeleteWebhook(delCtx); err != nil {
			logger.Warn("deleteWebhook failed (continuing with polling)", "err", err)
		}
		delCancel()

		poller := bale.NewPoller(baleClient, logger, dispatch)
		logger.Info("starting long polling", "allow_private_lan", cfg.AllowPrivateLAN, "idle_timeout", cfg.IdleTimeout)
		if err := poller.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			runErr = fmt.Errorf("poller exited: %w", err)
		}

	case "webhook":
		webhookURL := cfg.WebhookBaseURL + cfg.WebhookPath
		setCtx, setCancel := context.WithTimeout(ctx, 10*time.Second)
		if err := baleClient.SetWebhook(setCtx, webhookURL); err != nil {
			setCancel()
			return fmt.Errorf("setWebhook: %w", err)
		}
		setCancel()

		handler := bale.NewWebhookHandler(cfg.WebhookPath, func(upd bale.Update) {
			dispatch(ctx, upd)
		})
		srv := &http.Server{
			Addr:              cfg.WebhookListenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			<-ctx.Done()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer shutCancel()
			_ = srv.Shutdown(shutCtx)
		}()

		logger.Info("starting webhook server", "addr", cfg.WebhookListenAddr, "allow_private_lan", cfg.AllowPrivateLAN)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			runErr = fmt.Errorf("webhook server: %w", err)
			stop()
		}
		stop()
		<-srvDone
		// Wait for detached webhook callbacks before waiting on dispatched workers.
		handler.Wait()
	}

	wg.Wait()
	logger.Info("bale-ssh shut down cleanly; RAM credentials wiped")
	return runErr
}
