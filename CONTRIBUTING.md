# Contributing to `bale-ssh`

Thanks for your interest in contributing to a [TheBootSector](https://github.com/TheBootSector) project.

## Expectations

- Read [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md) before writing code.
- Keep Go dependencies minimal; pin `golang.org/x/crypto >= v0.52.0`.
- All changes must pass `go test -race ./...`, `golangci-lint`, `gosec`, and `govulncheck`.
- Never log user credentials, SSH keys, or unredacted stdout.
- Keep commit messages concise and conventional (`feat:`, `fix:`, `docs:`, `security:`).

## Reporting Security Issues

Do not open public issues for security bugs. Use GitHub Security Advisories under **TheBootSector** as outlined in [SECURITY.md](SECURITY.md).
