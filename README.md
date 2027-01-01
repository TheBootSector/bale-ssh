<p align="center">
  <img src="assets/banner.jpg" alt="bale-ssh — Multi-tenant SSH gateway for Bale Messenger" width="100%" />
</p>

<p align="center">
  <strong>SSH and SFTP into any Linux server straight from Bale Messenger. No agent on your server.</strong>
</p>

<p align="center">
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-0D1117?style=flat&logo=go&logoColor=10B981&labelColor=161B22" alt="Go 1.26+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0D1117?style=flat&labelColor=161B22&color=10B981" alt="MIT License"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Model-Zero--Agent-0D1117?style=flat&labelColor=161B22&color=30363D" alt="Zero-Agent"></a>
  <a href="README.fa.md"><img src="https://img.shields.io/badge/Docs-%D9%81%D8%A7%D8%B1%D8%B3%DB%8C-0D1117?style=flat&labelColor=161B22&color=10B981" alt="نسخه فارسی"></a>
</p>

<p align="center">
  <a href="#architecture">Architecture</a> &middot;
  <a href="#quick-start">Quick start</a> &middot;
  <a href="#how-it-works">How it works</a> &middot;
  <a href="#security-model">Security</a> &middot;
  <a href="#roadmap">Roadmap</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

`bale-ssh` is an open-source, multi-tenant SSH gateway built for [Bale Messenger](https://bale.ai) by [TheBootSector](https://github.com/TheBootSector). Point it at any Linux host (`host:port`), run commands, and browse or transfer files via SFTP right inside chat — without installing an agent on the target machine.

Run it as a shared public gateway or self-host the single static Go binary on your own VPS.

## Architecture

<p align="center">
  <img src="assets/architecture.jpg" alt="bale-ssh Gateway Architecture" width="100%" />
</p>

Bale's Bot API (`tapi.bale.ai`) imposes strict constraints that break naive Telegram bot ports: `parse_mode` is ignored, `callback_data` is capped at 64 bytes, messages cap at 4,096 characters, and `setWebhook` has no secret-token header. `bale-ssh` is engineered around those limits from the ground up:

- **Thin native Bale client:** Custom `net/http` wrapper with per-user rate-limit queues, `429 retry_after` backoff, IPv4/HTTP 1.1 transport tuning, and native `PROXY_URL` (`socks5://` / `http://`) support for restricted networks.
- **Inline SFTP file browser:** Directory navigation, upload/download, sorting, and pagination using compact session-scoped opaque tokens (`cd:3`, `dl:7`, `pg:2`) that never exceed the 64-byte callback cap.
- **4,096-char output pipeline:** Strips ANSI escape sequences, debounces `editMessageText` updates (`>= 1.2s`), paginates long outputs, and attaches full `.log` files automatically via `sendDocument`.
- **Clean chat state:** Updates the active session card in place and performs best-effort `deleteMessage` cleanup on transient command messages.

## Quick start

```bash
cp .env.example .env
# Set BALE_BOT_TOKEN in .env (from @botfather on Bale)
make test
make build
./bale-ssh
```

Or build the static container image:

```bash
docker build -t bale-ssh .
docker run --rm --env-file .env bale-ssh
```

## How it works

```text
/connect root@185.x.x.x:22

  Host fingerprint (first connect):
  SHA256:9xK2p...8mQz   [ Trust & Connect ]  [ Cancel ]

  Connected — /var/www/app (12 items · sorted by name)
  [ app/ ]  [ config/ ]  [ docker-compose.yml ]  [ .env (redacted) ]
  [ Up ]  [ Sort: Name ]  [ Upload Here ]  [ Next 1/2 ]  [ Disconnect ]
```

Instead of typing your server password into a non-E2EE chat, `bale-ssh` can generate a per-user `Ed25519` public key and hand you a one-tap `copy_text` snippet for `~/.ssh/authorized_keys`. Revoking access later takes one line.

## Security model

> **Trust boundary:** On a hosted gateway, traffic passes through both Bale's servers (no E2EE on Bot API) and the gateway host. Never paste sensitive credentials into chat. Use `Ed25519` key auth or self-host the binary for high-sensitivity infrastructure.

| Layer | Enforcement |
| :--- | :--- |
| **SSRF protection** | Custom `net.Dialer` resolves DNS first and blocks loopback, RFC1918 private subnets, and `169.254.169.254` metadata IPs. |
| **Credential lifecycle** | Ephemeral RAM-only sessions; credentials are never written to disk or logs and are zeroed on `/disconnect` or idle timeout. |
| **Host verification** | Per-user TOFU `known_hosts` pinning with SHA256 confirmation; `ssh.InsecureIgnoreHostKey()` is strictly forbidden. |
| **Output redaction** | Linear-time Go RE2 scanner masks AWS keys, GitHub tokens, PEM private keys, JWTs, and `.env` secrets before calling `tapi.bale.ai`. |
| **Tenant isolation** | Per-`user_id` (`int64`) session quotas, private-chat-only guard, and isolated send queues so one noisy command never stalls other users. |

Full threat model and disclosure policy live in [SECURITY.md](SECURITY.md). Architecture invariants for contributors and coding agents live in [AGENTS.md](AGENTS.md).

## Roadmap

- **Phase 1 — Spec & Live API Verification** *(done)*
  - [x] Multi-tenant architecture, threat model, and repository baseline
  - [x] Live probes against `tapi.bale.ai` (`deleteMessage` on bot & user messages, `*bold*` / monospace / fenced code rendering, `copy_text` + `style` buttons, `editMessageText` stub response, `4096`-char limit, `sendDocument` / `getFile` round-trip)
  - [ ] Live channel relay probe (for Phase 3 encrypted transport)
- **Phase 2 — Core Gateway MVP (Go)** *(done)*
  - [x] Typed Bale client (`PROXY_URL`, `429` cooldown queue, Long Polling + Webhook)
  - [x] Multi-tenant SSH/SFTP engine (anti-SSRF dialer, `Ed25519` key onboarding, per-user TOFU `known_hosts`, RE2 redactor)
  - [x] Inline file browser with pagination, sorting, and 4,096-char output manager
- **Phase 3 — Interactive Terminal & Encrypted Relay** *(implemented; live channel probe pending)*
  - [x] Optional Bale Mini App (`xterm.js` vendored locally + zero-dep `wss://`, authenticated via `Bale.WebApp.initData` HMAC-SHA256) for full TUI apps (`vim`, `htop`)
  - [x] Application-layer encrypted Bale relay (`AES-256-GCM` + `HKDF-SHA256` directional subkeys, chunking, anti-replay, JSON / LLM function-calling RPC) — see [docs/relay-protocol.md](docs/relay-protocol.md)

## Phase 3 Features (Optional)

Both Phase 3 features are disabled by default so Phase 2 deployments stay unchanged. Configure them in `.env` (see `.env.example`):

- **Interactive Terminal Mini App (`/terminal`):** Set `MINIAPP_ENABLED=true` and `MINIAPP_URL=https://bot.example.com/terminal/` behind your TLS reverse proxy. `xterm.js` and `@xterm/addon-fit` are vendored inside the binary (`go:embed`) so restricted/offline networks never hit external CDNs. Authentication happens strictly in the first WebSocket JSON frame (never in URL query strings) with constant-time HMAC-SHA256 verification of `Bale.WebApp.initData`, `auth_date` freshness checks, and strict `Origin` matching.
- **Encrypted Relay (`BSSH1`):** Set `RELAY_ENABLED=true`, a 32-byte `RELAY_PSK_BASE64`, `RELAY_CHAT_ID`, and `RELAY_OWNER_USER_ID`. `ssh.exec` stays disabled unless `RELAY_ALLOW_EXEC=true`. All relay calls pass through the same `sshx.Manager` SSRF, TOFU, private-key blocking, and RE2 redaction safeguards.

## Contributing & License

Contributions are welcome — read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a PR.

Released under the [MIT License](LICENSE). Built by [TheBootSector](https://github.com/TheBootSector).
