# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `iosmux` (for example, shell/command injection in driver wrappers, secret/password leakage in logs or MCP responses, or unsafe file/symlink handling), please report it privately via **GitHub Security Advisories** on this repository rather than opening a public issue.

## Security Boundaries

- **Local Web Mission Control (`iosmux ui`)** binds to `127.0.0.1` by default and has no built-in authentication. Do not expose it directly on untrusted networks without a reverse proxy and authentication layer.
- **Secret Handling**: Pass `--secret` / `secret: true` for passwords and tokens, and prefer `--p12-password-env` over literal password arguments so credentials stay out of process lists, logs, and JUnit XML reports.
- **Configuration Files**: Keep machine-specific `iosmux.local.toml` untracked (ignored in `.gitignore`).
