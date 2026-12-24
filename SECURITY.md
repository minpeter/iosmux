# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `iosmux` (for example, shell/command injection in driver wrappers, secret/password leakage in logs or MCP responses, or unsafe file/symlink handling), please report it privately via **GitHub Security Advisories** on this repository rather than opening a public issue.

## Security Boundaries

- **Local Web Mission Control (`iosmux ui`)** binds to `127.0.0.1` by default, enforces loopback `Host` and same-origin `Origin` CSRF checks, and refuses non-loopback binds unless `--bearer-token-env` (or explicit `--allow-insecure-remote`) is provided.
- **Streamable HTTP MCP Server (`iosmux mcp --http`)** binds to loopback by default, enforces `Host`/`Origin` checks, and requires `--bearer-token-env` for remote exposure unless `--allow-insecure-remote` is explicitly passed.
- **Hybrid Fleet Control Plane (`infra/cf-do-fleet/`)** authenticates API clients with `FLEET_API_TOKEN`, bare-metal node agents with `FLEET_AGENT_TOKEN`, and gates burst/R2 admin routes behind `ALLOW_BURST_ADMIN`. Keep local `.dev.vars` untracked (ignored in `.gitignore`).
- **Secret Handling**: Pass `--secret` / `secret: true` for passwords and tokens, and prefer `--p12-password-env` over literal password arguments so credentials stay out of process lists, logs, and JUnit XML reports.
- **Configuration Files**: Keep machine-specific `iosmux.local.toml` untracked (ignored in `.gitignore`).
