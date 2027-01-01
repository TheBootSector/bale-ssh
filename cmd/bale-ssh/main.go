package main

import (
	"context"
	"errors"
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

	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration error", "err", err)
		os.Exit(1)
	}

	baleClient, err := bale.NewClient(bale.ClientOptions{
		Token:     cfg.BotToken,
		APIBase:   cfg.APIBase,
		ProxyURL:  cfg.ProxyURL,
		ForceIPv4: cfg.ForceIPv4,
	})
	if err != nil {
		logger.Error("failed to initialize Bale client", "err", err)
		os.Exit(1)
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
		logger.Error("failed to initialize SSH manager", "err", err)
		os.Exit(1)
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
			logger.Error("poller exited with error", "err", err)
		}

	case "webhook":
		webhookURL := cfg.WebhookBaseURL + cfg.WebhookPath
		setCtx, setCancel := context.WithTimeout(ctx, 10*time.Second)
		if err := baleClient.SetWebhook(setCtx, webhookURL); err != nil {
			setCancel()
			logger.Error("setWebhook failed", "err", err)
			os.Exit(1)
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

		go func() {
			<-ctx.Done()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer shutCancel()
			_ = srv.Shutdown(shutCtx)
		}()

		logger.Info("starting webhook server", "addr", cfg.WebhookListenAddr, "allow_private_lan", cfg.AllowPrivateLAN)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("webhook server error", "err", err)
			os.Exit(1)
		}
	}

	wg.Wait()
	logger.Info("bale-ssh shut down cleanly; RAM credentials wiped")
}
