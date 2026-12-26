# AGENTS.md — `iosmux` Repository Conventions

## Source of Truth & Explicit Non-Goals

- **Rust single-SSOT workspace**: `crates/**` (Rust workspace), `web/**` (React + Tailwind Mission Control UI embedded into `crates/iosmux-cli/assets/index.html`), and `infra/**` are the sole active source of truth for `iosmux`.
- **Blood port frozen (explicit non-goal)**: The experimental Blood `0.0.22` workspace port (PR `#8`, 100% feature parity verified at `v0.16.0` / commit `2d3fa4f`) is permanently archived in git history and the `v0.16.0` tag and intentionally removed from `main`. Do **not** re-introduce a parallel Blood port or spend effort maintaining dual-language parity unless explicitly requested after Blood has a stable toolchain, async I/O runtime, audited std TLS/HTTP, and official cross-OS CI/packaging.

## Operational & Engineering Invariants

- **License isolation**: All Rust crates are MIT-licensed. External iOS runtimes and device tools (`x86sim`, `macbox`, `QEMU`, `Xcode`, etc.) must remain strictly out-of-process over CLI/SSH/Unix socket/QMP/HTTP/stdio IPC (see `CONTRIBUTING.md`).
- **Verification before PR/release**:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - Keep `Cargo.toml` workspace version and `server.json` in exact parity.
  - When modifying `web/**`, run `(cd web && npm run typecheck && npm test && npm run build)` so `crates/iosmux-cli/assets/index.html` stays in sync.
