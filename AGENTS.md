# AGENTS.md — Engineering & AI Contributor Guidelines for `bale-ssh`

This repository is maintained under **TheBootSector** (`github.com/TheBootSector/bale-ssh`).
**Core Product Model:** A **Multi-Tenant Public SSH Gateway Bot** for Bale Messenger (hosted centrally so any Bale user can SSH/SFTP into any of their own servers without installing an agent, while remaining 100% self-hostable).

## 1. Tech Stack & Dependency Rules
- **Language:** Go (`>= 1.24`), built as a single static binary (`CGO_ENABLED=0`).
- **SSH/SFTP:** Pin `golang.org/x/crypto >= v0.52.0` (fixes May 2026 SSH CVEs) + `github.com/pkg/sftp`.
- **Bale Client:** Thin, typed `net/http` client targeting `https://tapi.bale.ai/bot<token>/`. Support Long Polling (default), optional Webhook (high-entropy random path, no bot token in URL), `PROXY_URL` (`socks5://` / `http://`), and IPv4 + HTTP/1.1 transport tuning.

## 2. Multi-Tenant Security Non-Negotiables
1. **SSRF Protection in Custom `net.Dialer`:** Resolve DNS first, then reject loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), and multicast/unspecified IPs before dialing SSH (configurable override only in explicit self-hosted LAN mode).
2. **Zero-Disk Credential Invariant:** Never persist user SSH passwords or uploaded private keys to disk, SQLite, or logs. Keep active session credentials strictly in RAM and zero/evict on `/disconnect` or idle timeout (`10–15m`). Prefer per-user generated `Ed25519` public keys (`authorized_keys` via `copy_text`) over passwords.
3. **Per-User Isolation & Quotas:** Enforce strict per-`user_id` (`int64`) limits: max concurrent SSH sessions (`1–2`), max output buffer size, per-user outbound message queue & debounce (`>= 1200ms`), and private-chat-only execution (`chat.type == "private"`).
4. **Host Key Verification:** Never use `ssh.InsecureIgnoreHostKey()`. Implement per-`(user_id, host:port)` TOFU pinning showing SHA256 fingerprint with inline confirmation on first connect, and hard-fail on mismatch.
5. **Pre-Send Secret Redaction:** Pass all stdout/stderr through a linear-time Go RE2 scanner masking AWS keys, GitHub tokens, PEM blocks, JWTs, and `.env` secrets before calling `tapi.bale.ai`.

## 3. Bale Bot API Hard Invariants
- Always use `int64` for `chat_id` and `user_id` (Bale IDs can exceed 32-bit int).
- Never rely on `parse_mode` (`HTML`/`MarkdownV2` are ignored; Bale renders its own single-`*bold*` Markdown).
- Keep `callback_data <= 64` bytes: map file browser paths to short session-scoped opaque tokens (`cd:<id>`, `dl:<id>`, `pg:<n>`, `srt:<mode>`).
- Parse `editMessageText` responses permissively (Bale may return a stub object).
- Treat `deleteMessage` on user-sent messages as best-effort (non-fatal if Bale returns `400/403`).
- Respect HTTP `429` `parameters.retry_after` via a global + per-user cooldown queue.
