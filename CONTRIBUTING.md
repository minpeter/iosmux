# Contributing to iosmux

Thank you for your interest in contributing to `iosmux`!

## License Isolation Rule (Non-Negotiable)

All crates in this repository are **MIT-licensed**. Any integration with external iOS runtimes or device tools (GPL, AGPL, PolyForm, or proprietary tools such as `x86sim`, `macbox`, `QEMU`, `Xcode`, etc.) **must remain strictly out-of-process** over CLI (`tokio::process::Command`), SSH, Unix domain sockets, QMP, HTTP, or stdio IPC. Never statically or dynamically link, vendor, or embed copyleft or noncommercial code into this workspace.

## Development Workflow

```bash
# Format, lint, and run all workspace unit tests
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build release binary
cargo build --release

# Run hybrid Cloudflare DO fleet tests (Node 22+ built-in TS & node:sqlite)
(cd infra/cf-do-fleet && npm test)

# Develop or rebuild the embedded React Mission Control UI (crates/iosmux-cli/assets/index.html)
(cd web && npm ci && npm run typecheck && npm test && npm run build)
```

## Pull Request Guidelines

- Keep PRs focused on a single feature, driver improvement, or bug fix.
- Add unit tests for parsers, command builders, routing rules, and state machines (never require live Apple hardware or proprietary runtimes in `cargo test`).
- Never commit personal UDIDs, Tailscale/LAN IPs, `.p12` certificates, provisioning profiles, `.dev.vars`, or `iosmux.local.toml`. Use synthetic test fixtures (`100.64.0.x`, `00008140-0000000000000001`).
- Ensure secret inputs (`type_text(..., secret=true)`, `.p12` passwords, secret flow variables) are always redacted from logs, JSON output, and error messages.
