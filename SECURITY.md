# Security Policy

## Trust Boundary Disclosure (Multi-Tenant Public Gateway)

When using a publicly hosted instance of `bale-ssh`, SSH sessions terminate on the Gateway server and chat I/O traverses the official Bale Bot API (`https://tapi.bale.ai`), which is **not end-to-end encrypted**.

### Security Controls Built Into `bale-ssh`
1. **Zero-Password Auth (`Ed25519` Public Key):** Users can authorize a revocable public key in `~/.ssh/authorized_keys` instead of ever typing a server password into Bale chat.
2. **Ephemeral RAM-Only Sessions:** Credentials are never written to disk or logs and are wiped immediately on `/disconnect` or idle expiration.
3. **Strict SSRF Prevention:** Outbound SSH connections block loopback, RFC1918 private ranges, and cloud metadata IPs after DNS resolution.
4. **Per-User `known_hosts` TOFU:** First-time connections require explicit SHA256 fingerprint confirmation; host key changes abort the connection.
5. **Pre-Send Output Redaction:** Command output is scanned with linear-time RE2 regexes to mask common secrets before transmission to Bale.
6. **Self-Host Option:** Users managing high-sensitivity infrastructure are encouraged to self-host the open-source binary on their own server.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories under **TheBootSector** rather than opening a public issue.
