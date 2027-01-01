package bot

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/TheBootSector/bale-ssh/internal/bale"
	"github.com/TheBootSector/bale-ssh/internal/output"
	"github.com/TheBootSector/bale-ssh/internal/redact"
	"github.com/TheBootSector/bale-ssh/internal/sshx"
)

func welcomeView() (string, *bale.InlineKeyboardMarkup) {
	text := strings.Join([]string{
		"*bale-ssh — Multi-Tenant SSH Gateway*",
		"",
		"Connect to any Linux server over SSH/SFTP straight from Bale — zero agent required.",
		"",
		"*Security notice:* Bot API traffic is not end-to-end encrypted. Prefer a revocable Ed25519 public key via /keygen instead of typing passwords into chat.",
		"",
		"Use /connect user@host:port to get started or /help for commands.",
	}, "\n")
	markup := &bale.InlineKeyboardMarkup{
		InlineKeyboard: [][]bale.InlineKeyboardButton{
			{
				{Text: "Generate Ed25519 Key", CallbackData: "kgen", Style: "primary"},
				{Text: "Help", CallbackData: "help"},
			},
		},
	}
	return text, markup
}

func helpText(miniAppEnabled bool) string {
	lines := []string{
		"*bale-ssh Commands*",
		"",
		"/connect [user@host[:port]] — Start an SSH/SFTP session",
		"/keygen — Generate or view your RAM-only Ed25519 public key",
		"/keyclear — Wipe your RAM-only Ed25519 key immediately",
		"/files — Open the inline SFTP file browser",
	}
	if miniAppEnabled {
		lines = append(lines, "/terminal — Open the interactive Mini App terminal (vim, htop)")
	}
	lines = append(lines,
		"/sessions — List or switch active sessions",
		"/forgethost host[:port] — Remove a pinned TOFU host key",
		"/cancel — Cancel a prompt or running command",
		"/disconnect [id] — Close session and wipe RAM credentials",
		"",
		"While connected, send any plain text message to run a command in the session's current directory.",
	)
	return strings.Join(lines, "\n")
}

func miniAppSessionURL(baseURL, sessionID string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	q := u.Query()
	if sessionID != "" {
		q.Set("sid", sessionID)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func terminalView(sess *sshx.Session, miniAppURL string) (string, *bale.InlineKeyboardMarkup) {
	text := strings.Join([]string{
		"*Interactive Terminal*",
		"",
		"Session: #" + sess.ID + " " + inlineCode(truncateLabel(sess.Target(), 120)),
		"Directory: " + inlineCode(truncateLabel(sess.CWD(), 120)),
		"",
		"Tap below to launch the xterm.js Mini App over wss:// authenticated with your Bale session.",
	}, "\n")
	markup := &bale.InlineKeyboardMarkup{
		InlineKeyboard: [][]bale.InlineKeyboardButton{
			{
				{
					Text:   "Open Interactive Terminal",
					WebApp: &bale.WebAppInfo{URL: miniAppSessionURL(miniAppURL, sess.ID)},
					Style:  "primary",
				},
			},
			{
				{Text: "Files", CallbackData: sessCB(sess.ID, "back")},
				{Text: "Disconnect", CallbackData: sessCB(sess.ID, "disc"), Style: "danger"},
			},
		},
	}
	return text, markup
}

func keygenView(k *sshx.EphemeralKey, created bool) (string, *bale.InlineKeyboardMarkup) {
	status := "Active RAM-only Ed25519 key"
	if created {
		status = "New RAM-only Ed25519 key generated"
	}
	text := strings.Join([]string{
		"*" + status + "*",
		"",
		"Fingerprint: `" + k.Fingerprint + "`",
		"",
		"Add this single line to `~/.ssh/authorized_keys` on your server:",
		codeBlock(k.AuthorizedLine),
		"",
		"This private key lives only in RAM and is never written to disk.",
	}, "\n")
	markup := &bale.InlineKeyboardMarkup{
		InlineKeyboard: [][]bale.InlineKeyboardButton{
			{
				{Text: "Copy authorized_keys line", CopyText: &bale.CopyTextButton{Text: k.AuthorizedLine}, Style: "primary"},
			},
			{
				{Text: "Wipe Key", CallbackData: "kclr", Style: "danger"},
			},
		},
	}
	return text, markup
}

func authMethodView(target string, hasKey bool) (string, *bale.InlineKeyboardMarkup) {
	keyLabel := "Ed25519 Key (Recommended)"
	if !hasKey {
		keyLabel = "Generate Ed25519 Key"
	}
	text := strings.Join([]string{
		"*Connect to " + inlineCode(target) + "*",
		"",
		"Choose an authentication method:",
		"• Ed25519 Key avoids sending secrets in chat.",
		"• Password / uploaded keys are RAM-only and zeroed immediately after auth.",
	}, "\n")
	markup := &bale.InlineKeyboardMarkup{
		InlineKeyboard: [][]bale.InlineKeyboardButton{
			{
				{Text: keyLabel, CallbackData: "auth:k", Style: "primary"},
			},
			{
				{Text: "Password", CallbackData: "auth:p"},
				{Text: "Upload Key", CallbackData: "auth:u"},
			},
			{
				{Text: "Cancel", CallbackData: "cncl", Style: "danger"},
			},
		},
	}
	return text, markup
}

func buildTOFUView(tid, hostPort, keyType, fingerprint string) (string, *bale.InlineKeyboardMarkup) {
	text := strings.Join([]string{
		"*Verify Host Fingerprint (First Connect)*",
		"",
		"Host: `" + hostPort + "`",
		"Key type: `" + keyType + "`",
		"SHA256: `" + fingerprint + "`",
		"",
		"Only trust this key if it matches your server's SSH host key.",
	}, "\n")
	markup := &bale.InlineKeyboardMarkup{
		InlineKeyboard: [][]bale.InlineKeyboardButton{
			{
				{Text: "Trust & Connect", CallbackData: "tofu:y:" + tid, Style: "success"},
				{Text: "Cancel", CallbackData: "tofu:n:" + tid, Style: "danger"},
			},
		},
	}
	return text, markup
}

func sessCB(sessionID, action string) string {
	return "s:" + sessionID + ":" + action
}

func browserView(sess *sshx.Session, page *sshx.DirPage, miniAppURL string) (string, *bale.InlineKeyboardMarkup) {
	header := fmt.Sprintf("*Connected* — %s (%d items · %s)\n%s · %s",
		inlineCode(truncateLabel(page.Dir, 120)), page.TotalItems, page.Sort.Label(), inlineCode(truncateLabel(sess.Target(), 120)), sess.AuthMethod)
	if page.TotalItems == 0 {
		header += "\n\n(empty directory)"
	}

	var rows [][]bale.InlineKeyboardButton
	var curRow []bale.InlineKeyboardButton
	for _, entry := range page.Entries {
		label := truncateLabel(entry.Name, 20)
		cb := sessCB(sess.ID, fmt.Sprintf("fi:%d", entry.Token))
		if entry.IsDir {
			label = "📁 " + label + "/"
			cb = sessCB(sess.ID, fmt.Sprintf("cd:%d", entry.Token))
		} else {
			if redact.IsEnvFilename(entry.Name) {
				label = "🔒 " + label
			} else {
				label = "📄 " + label
			}
		}
		curRow = append(curRow, bale.InlineKeyboardButton{Text: label, CallbackData: cb})
		if len(curRow) == 2 {
			rows = append(rows, curRow)
			curRow = nil
		}
	}
	if len(curRow) > 0 {
		rows = append(rows, curRow)
	}

	// Navigation row.
	nextSort := page.Sort.Next()
	rows = append(rows, []bale.InlineKeyboardButton{
		{Text: "Up", CallbackData: sessCB(sess.ID, "up")},
		{Text: "Sort: " + page.Sort.Label(), CallbackData: sessCB(sess.ID, "srt:"+string(nextSort))},
		{Text: "Refresh", CallbackData: sessCB(sess.ID, "ref")},
	})

	// Pagination row when needed.
	if page.TotalPages > 1 {
		var pgRow []bale.InlineKeyboardButton
		if page.Page > 0 {
			pgRow = append(pgRow, bale.InlineKeyboardButton{
				Text:         "Prev",
				CallbackData: sessCB(sess.ID, fmt.Sprintf("pg:%d", page.Page-1)),
			})
		}
		pgRow = append(pgRow, bale.InlineKeyboardButton{
			Text:         fmt.Sprintf("%d/%d", page.Page+1, page.TotalPages),
			CallbackData: "noop",
		})
		if page.Page+1 < page.TotalPages {
			pgRow = append(pgRow, bale.InlineKeyboardButton{
				Text:         "Next",
				CallbackData: sessCB(sess.ID, fmt.Sprintf("pg:%d", page.Page+1)),
			})
		}
		rows = append(rows, pgRow)
	}

	// Session action row.
	if miniAppURL != "" {
		rows = append(rows, []bale.InlineKeyboardButton{
			{
				Text:   "Interactive Terminal",
				WebApp: &bale.WebAppInfo{URL: miniAppSessionURL(miniAppURL, sess.ID)},
				Style:  "primary",
			},
		})
	}
	rows = append(rows, []bale.InlineKeyboardButton{
		{Text: "Upload Here", CallbackData: sessCB(sess.ID, "upl"), Style: "primary"},
		{Text: "Sessions", CallbackData: "slist"},
		{Text: "Disconnect", CallbackData: sessCB(sess.ID, "disc"), Style: "danger"},
	})

	return output.Clamp(header, 4000), &bale.InlineKeyboardMarkup{InlineKeyboard: rows}
}

func fileInfoView(sessionID, fullPath string, token int, size int64) (string, *bale.InlineKeyboardMarkup) {
	lines := []string{
		"*File Details*",
		"",
		"Path: " + inlineCode(truncateLabel(fullPath, 256)),
		fmt.Sprintf("Size: %s", formatBytes(size)),
	}
	if redact.IsPrivateKeyFilename(fullPath) {
		lines = append(lines, "", "Download blocked: private keys and credential files cannot be sent over non-E2EE chat.")
	} else if redact.IsEnvFilename(fullPath) {
		lines = append(lines, "", "Note: .env values will be redacted before transmission.")
	}

	var actionRow []bale.InlineKeyboardButton
	if !redact.IsPrivateKeyFilename(fullPath) {
		actionRow = append(actionRow, bale.InlineKeyboardButton{
			Text:         "Preview",
			CallbackData: sessCB(sessionID, fmt.Sprintf("vw:%d", token)),
		})
		actionRow = append(actionRow, bale.InlineKeyboardButton{
			Text:         "Download",
			CallbackData: sessCB(sessionID, fmt.Sprintf("dl:%d", token)),
			Style:        "primary",
		})
	}
	var rows [][]bale.InlineKeyboardButton
	if len(actionRow) > 0 {
		rows = append(rows, actionRow)
	}
	rows = append(rows, []bale.InlineKeyboardButton{
		{Text: "Back to Files", CallbackData: sessCB(sessionID, "back")},
	})
	return strings.Join(lines, "\n"), &bale.InlineKeyboardMarkup{InlineKeyboard: rows}
}

func runningView(sess *sshx.Session, cmd string, snapshot string) (string, *bale.InlineKeyboardMarkup) {
	body := truncateOutputTail(snapshot, 3000)
	if body == "" {
		body = "(waiting for output...)"
	}
	text := fmt.Sprintf("*Running* on %s (%s)\n%s\n\n%s",
		inlineCode(truncateLabel(sess.Target(), 120)), inlineCode(truncateLabel(sess.CWD(), 120)), inlineCode("$ "+truncateLabel(cmd, 120)), codeBlock(body))
	markup := &bale.InlineKeyboardMarkup{
		InlineKeyboard: [][]bale.InlineKeyboardButton{
			{
				{Text: "Cancel Command", CallbackData: sessCB(sess.ID, "ccmd"), Style: "danger"},
			},
		},
	}
	return output.Clamp(text, 4000), markup
}

func commandOutputView(sess *sshx.Session, cached *outputCache, pageIdx int) (string, *bale.InlineKeyboardMarkup) {
	if pageIdx < 0 {
		pageIdx = 0
	}
	if pageIdx >= len(cached.Paginated.Pages) {
		pageIdx = len(cached.Paginated.Pages) - 1
	}
	status := fmt.Sprintf("exit %d · %s", cached.ExitCode, cached.Duration.Round(1000000))
	if cached.Canceled {
		status = "canceled · " + status
	}
	if cached.Truncated {
		status += " · output capped"
	}
	body := cached.Paginated.Pages[pageIdx]
	if body == "" {
		body = "(no output)"
	}

	header := fmt.Sprintf("%s (%s)\n%s", inlineCode(truncateLabel(sess.Target(), 120)), status, inlineCode("$ "+truncateLabel(cached.Command, 120)))
	if len(cached.Paginated.Pages) > 1 {
		header += fmt.Sprintf("\nPage %d/%d", pageIdx+1, len(cached.Paginated.Pages))
	}
	text := header + "\n\n" + codeBlock(body)

	var rows [][]bale.InlineKeyboardButton
	if len(cached.Paginated.Pages) > 1 {
		var pgRow []bale.InlineKeyboardButton
		if pageIdx > 0 {
			pgRow = append(pgRow, bale.InlineKeyboardButton{
				Text:         "Prev",
				CallbackData: sessCB(sess.ID, fmt.Sprintf("opg:%d", pageIdx-1)),
			})
		}
		pgRow = append(pgRow, bale.InlineKeyboardButton{
			Text:         fmt.Sprintf("%d/%d", pageIdx+1, len(cached.Paginated.Pages)),
			CallbackData: "noop",
		})
		if pageIdx+1 < len(cached.Paginated.Pages) {
			pgRow = append(pgRow, bale.InlineKeyboardButton{
				Text:         "Next",
				CallbackData: sessCB(sess.ID, fmt.Sprintf("opg:%d", pageIdx+1)),
			})
		}
		rows = append(rows, pgRow)
	}
	actionRow := []bale.InlineKeyboardButton{
		{Text: "Files", CallbackData: sessCB(sess.ID, "back"), Style: "primary"},
	}
	if cached.Paginated.FullText != "" {
		actionRow = append(actionRow, bale.InlineKeyboardButton{
			Text:         "Download .log",
			CallbackData: sessCB(sess.ID, "olog"),
		})
	}
	actionRow = append(actionRow, bale.InlineKeyboardButton{
		Text:         "Disconnect",
		CallbackData: sessCB(sess.ID, "disc"),
		Style:        "danger",
	})
	rows = append(rows, actionRow)

	return output.Clamp(text, 4000), &bale.InlineKeyboardMarkup{InlineKeyboard: rows}
}

func sessionsView(sessions []*sshx.Session, activeID string) (string, *bale.InlineKeyboardMarkup) {
	if len(sessions) == 0 {
		return "No active SSH sessions. Use /connect user@host:port to open one.", nil
	}
	var lines []string
	lines = append(lines, "*Active Sessions*", "")
	var rows [][]bale.InlineKeyboardButton
	for _, s := range sessions {
		marker := " "
		if s.ID == activeID {
			marker = "▶"
		}
		lines = append(lines, fmt.Sprintf("%s #%s %s (%s)", marker, s.ID, inlineCode(truncateLabel(s.Target(), 120)), inlineCode(truncateLabel(s.CWD(), 120))))
		rows = append(rows, []bale.InlineKeyboardButton{
			{Text: "Use #" + s.ID, CallbackData: "ses:" + s.ID, Style: "primary"},
			{Text: "Close #" + s.ID, CallbackData: "cls:" + s.ID, Style: "danger"},
		})
	}
	return output.Clamp(strings.Join(lines, "\n"), 4000), &bale.InlineKeyboardMarkup{InlineKeyboard: rows}
}

func inlineCode(s string) string {
	safe := strings.NewReplacer("`", "'", "\r", " ", "\n", " ").Replace(s)
	return "`" + safe + "`"
}

func codeBlock(s string) string {
	// Prevent embedded triple backticks from closing the Bale monospace fence early.
	safe := strings.ReplaceAll(s, "```", "``\u200b`")
	return "```\n" + safe + "\n```"
}

func truncateLabel(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	if maxRunes <= 3 {
		return string(r[:maxRunes])
	}
	return string(r[:maxRunes-1]) + "…"
}

func truncateOutputHead(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxRunes]) + "\n…"
}

func truncateOutputTail(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	return "…\n" + string(r[len(r)-maxRunes:])
}

func formatBytes(n int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
	)
	switch {
	case n >= mb:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
