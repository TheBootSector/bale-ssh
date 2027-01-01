package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/relay"
)

func TestTerminalCommandAndChannelRelayRouting(t *testing.T) {
	b, api := newTestBot(t)

	// Disabled by default.
	b.HandleUpdate(context.Background(), bale.Update{
		Message: &bale.Message{
			MessageID: 1,
			Chat:      bale.Chat{ID: 42, Type: "private"},
			From:      &bale.User{ID: 42},
			Text:      "/terminal",
		},
	})
	if len(api.sent) != 1 || !strings.Contains(api.sent[0].Text, "not enabled") {
		t.Fatalf("expected disabled notice, got %+v", api.sent)
	}

	// Enable Mini App and check /help includes /terminal.
	b.cfg.MiniAppEnabled = true
	b.cfg.MiniAppURL = "https://bot.example.com/terminal"
	b.HandleUpdate(context.Background(), bale.Update{
		Message: &bale.Message{
			MessageID: 2,
			Chat:      bale.Chat{ID: 42, Type: "private"},
			From:      &bale.User{ID: 42},
			Text:      "/help",
		},
	})
	if !strings.Contains(api.sent[1].Text, "/terminal") {
		t.Fatalf("expected /help to list /terminal when enabled: %q", api.sent[1].Text)
	}

	// Wire encrypted relay on a dedicated channel and verify channel_post dispatch.
	psk := bytes.Repeat([]byte{0x33}, 32)
	relayChat := int64(-100333444555)
	gwCipher, err := relay.NewCipher(psk, "k1", relayChat, 2*time.Minute, 64)
	if err != nil {
		t.Fatalf("NewCipher gw: %v", err)
	}
	cliCipher, err := relay.NewCipher(psk, "k1", relayChat, 2*time.Minute, 64)
	if err != nil {
		t.Fatalf("NewCipher cli: %v", err)
	}
	rh, err := relay.NewHandler(relay.HandlerConfig{
		Cipher:      gwCipher,
		SSH:         b.sshMgr,
		Sender:      api,
		Queue:       b.queue,
		ChatID:      relayChat,
		OwnerUserID: 42,
		AllowExec:   false,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	b.SetRelay(rh)

	rawReq, _ := json.Marshal(relay.Request{ID: "r1", Method: "ping"})
	encReq, err := cliCipher.Seal(relay.DirClientToGateway, rawReq, time.Now())
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	before := len(api.sent)
	b.HandleUpdate(context.Background(), bale.Update{
		ChannelPost: &bale.Message{
			MessageID: 99,
			Chat:      bale.Chat{ID: relayChat, Type: "channel"},
			Text:      encReq,
		},
	})
	if len(api.sent) != before+1 {
		t.Fatalf("expected encrypted relay response, got %d new messages", len(api.sent)-before)
	}
	reply := api.sent[len(api.sent)-1]
	if reply.ChatID != relayChat || !strings.HasPrefix(reply.Text, relay.FramePrefix) {
		t.Fatalf("unexpected relay reply: %+v", reply)
	}
	dec, err := cliCipher.Open(relay.DirGatewayToClient, reply.Text, time.Now())
	if err != nil {
		t.Fatalf("Open relay reply: %v", err)
	}
	var resp relay.Response
	if err := json.Unmarshal(dec, &resp); err != nil || !resp.OK || resp.ID != "r1" {
		t.Fatalf("unexpected decrypted response: %s (err=%v)", dec, err)
	}

	// Non-relay channel posts remain ignored.
	before = len(api.sent)
	b.HandleUpdate(context.Background(), bale.Update{
		ChannelPost: &bale.Message{
			MessageID: 100,
			Chat:      bale.Chat{ID: -100999, Type: "channel"},
			Text:      encReq,
		},
	})
	if len(api.sent) != before {
		t.Fatalf("expected unrelated channel post ignored")
	}
}

func TestMiniAppSessionURL(t *testing.T) {
	got := miniAppSessionURL("https://bot.example.com/terminal/", "7")
	if got != "https://bot.example.com/terminal/?sid=7" {
		t.Fatalf("unexpected URL: %q", got)
	}
}
