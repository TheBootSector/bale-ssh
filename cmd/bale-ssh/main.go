package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/bot"
	"github.com/TheBootSector/bale-ssh/internal/config"
	"github.com/TheBootSector/bale-ssh/internal/miniapp"
	"github.com/TheBootSector/bale-ssh/internal/relay"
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
	defer cfg.WipeSecrets()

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

	if cfg.RelayEnabled {
		cipher, err := relay.NewCipher(cfg.RelayPSK, cfg.RelayKeyID, cfg.RelayChatID, cfg.RelayMaxSkew, cfg.RelayReplayWindow)
		cfg.WipeSecrets()
		if err != nil {
			return fmt.Errorf("initialize relay cipher: %w", err)
		}
		relayHandler, err := relay.NewHandler(relay.HandlerConfig{
			Cipher:      cipher,
			SSH:         sshMgr,
			Sender:      baleClient,
			Queue:       queue,
			ChatID:      cfg.RelayChatID,
			OwnerUserID: cfg.RelayOwnerUserID,
			AllowExec:   cfg.RelayAllowExec,
			Logger:      logger,
		})
		if err != nil {
			return fmt.Errorf("initialize relay handler: %w", err)
		}
		gatewayBot.SetRelay(relayHandler)
		logger.Info("encrypted Bale relay enabled", "chat_id", cfg.RelayChatID, "key_id", cfg.RelayKeyID, "allow_exec", cfg.RelayAllowExec)
	}

	var miniSrv *miniapp.Server
	if cfg.MiniAppEnabled {
		miniSrv, err = miniapp.NewServer(miniapp.Config{
			BotToken:       cfg.BotToken,
			PublicURL:      cfg.MiniAppURL,
			BasePath:       cfg.MiniAppBasePath,
			InitDataMaxAge: cfg.MiniAppInitDataMaxAge,
			MaxPTYPerUser:  cfg.MiniAppMaxPTYPerUser,
			MaxTotalPTY:    cfg.MiniAppMaxTotalPTY,
			AllowedUserFn:  cfg.IsUserAllowed,
			SSH:            sshMgr,
			Logger:         logger,
		})
		if err != nil {
			return fmt.Errorf("initialize Mini App server: %w", err)
		}
		defer miniSrv.Shutdown()
	}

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

	// Start dedicated Mini App HTTP server when enabled and not sharing the webhook port.
	shareWebhookAddr := cfg.UpdateMode == "webhook" && miniSrv != nil && cfg.MiniAppListenAddr == cfg.WebhookListenAddr
	var miniDone chan struct{}
	if miniSrv != nil && !shareWebhookAddr {
		miniHTTP := &http.Server{
			Addr:              cfg.MiniAppListenAddr,
			Handler:           miniSrv,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		miniDone = make(chan struct{})
		go func() {
			defer close(miniDone)
			<-ctx.Done()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer shutCancel()
			_ = miniHTTP.Shutdown(shutCtx)
		}()
		go func() {
			logger.Info("starting Mini App terminal server", "addr", cfg.MiniAppListenAddr, "base_path", miniSrv.BasePath())
			if err := miniHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("Mini App server error", "err", err)
				stop()
			}
		}()
	}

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
		if cfg.RelayEnabled {
			poller.SetAllowedUpdates([]string{"message", "callback_query", "channel_post"})
		}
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

		whHandler := bale.NewWebhookHandler(cfg.WebhookPath, func(upd bale.Update) {
			dispatch(ctx, upd)
		})
		var rootHandler http.Handler = whHandler
		if shareWebhookAddr {
			bp := miniSrv.BasePath()
			rootHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if bp == "/" || r.URL.Path == bp || strings.HasPrefix(r.URL.Path, bp+"/") {
					miniSrv.ServeHTTP(w, r)
					return
				}
				whHandler.ServeHTTP(w, r)
			})
			logger.Info("sharing webhook listener with Mini App terminal", "addr", cfg.WebhookListenAddr, "base_path", bp)
		}
		srv := &http.Server{
			Addr:              cfg.WebhookListenAddr,
			Handler:           rootHandler,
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
		whHandler.Wait()
	}

	stop()
	if miniDone != nil {
		<-miniDone
	}
	if miniSrv != nil {
		miniSrv.Shutdown()
	}
	wg.Wait()
	logger.Info("bale-ssh shut down cleanly; RAM credentials wiped")
	return runErr
}
