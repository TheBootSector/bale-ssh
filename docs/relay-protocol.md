# Encrypted Bale Relay Protocol (`BSSH1`)

The Phase 3 relay (`internal/relay`) layers authenticated encryption (`AES-256-GCM`) and directional key derivation (`HKDF-SHA256`) on top of Bale Bot API messages (`channel_post` or private chat messages) so structured JSON / LLM function-calling payloads do not traverse `tapi.bale.ai` in plaintext.

> **Status note:** The protocol, crypto, chunker, and RPC dispatcher are implemented and unit-tested locally. Live channel bot-to-bot behavior on Bale (`channel_post` visibility across two bots) remains to be verified in a real channel deployment (see the Phase 1 roadmap item in `README.md`).

## 1. Key Derivation (Directional Subkeys)

From a 32-byte pre-shared key (`RELAY_PSK_BASE64`) and a key identifier (`RELAY_KEY_ID`, default `"k1"`), derive two independent 256-bit keys using `HKDF-SHA256`:

- **Salt:** `"bale-ssh-relay-v1"` (UTF-8 bytes)
- **Client → Gateway (`c2g`):** `info = "c2g:" + key_id`, length = `32` bytes
- **Gateway → Client (`g2c`):** `info = "g2c:" + key_id`, length = `32` bytes

Using separate directional subkeys prevents reflection attacks.

## 2. Wire Format & Bale 4,096-Char Budget

### Single Frame (`<= 3,600` bytes)

```text
BSSH1:{"v":1,"kid":"k1","dir":"c2g","chat":-100123456,"ts":1700000000,"n":"<16-char b64url nonce>","ct":"<b64url ciphertext+tag>"}
```

- `n`: 12-byte random CSPRNG nonce encoded with unpadded base64url.
- `ct`: `AES-256-GCM` ciphertext + 16-byte tag encoded with unpadded base64url.
- **AAD (exact UTF-8 bytes):**
  ```text
  bssh-relay|v=1|kid=<kid>|dir=<dir>|chat=<chat>|ts=<ts>
  ```

### Chunked Frame (`> 3,600` bytes)

The serialized `BSSH1:{...}` envelope is split **after** encryption so every chunk is covered by the single outer GCM tag:

```text
BSSH1P:<tid>:<idx>/<total>:<slice>
```

- `<tid>`: 8–32 hex characters identifying the transfer.
- `<idx>/<total>`: 1-indexed chunk number (`2 <= total <= 32`).
- Maximum reassembled envelope size: `128 KiB`. Incomplete transfers expire after `60s`.

## 3. Anti-Replay & Binding Rules

- Envelope `v`, `kid`, `dir`, and `chat` must match configured values exactly.
- `|now_unix - ts| <= RELAY_MAX_SKEW` (default `2m`).
- Nonces are recorded in a bounded FIFO replay cache (`RELAY_REPLAY_WINDOW`, default `1024`) **only after** GCM tag verification succeeds, preventing unauthenticated spam from evicting legitimate entries.

## 4. JSON / LLM Function-Calling RPC

Decrypted plaintext is a JSON `Request`:

```json
{"id":"req-1","method":"sftp.list","params":{"session_id":"1","path":"/var/www"}}
```

Supported methods (strictly scoped to `RELAY_OWNER_USER_ID` inside `sshx.Manager`):

| Method | Gate | Description |
| :--- | :--- | :--- |
| `ping` | Always | Health check returning `pong`, `ts`, `allow_exec`, `version` |
| `tools.list` | Always | Returns JSON Schema tool definitions for LLM function calling |
| `sessions.list` | Always | Lists active SSH sessions for `RELAY_OWNER_USER_ID` |
| `sftp.list` | Always | Paginated directory listing |
| `sftp.stat` | Always | Remote file metadata |
| `sftp.read` | Always | Reads up to `64 KiB`; blocks private keys/keystores and redacts `.env` & secrets |
| `ssh.exec` | `RELAY_ALLOW_EXEC=true` | Executes command with timeout, output cap, ANSI strip, and RE2 redaction |
