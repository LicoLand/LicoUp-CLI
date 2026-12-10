# LicoUp CLI

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue?style=flat-square)](LICENSE)
[![Version: 0.3.3](https://img.shields.io/badge/version-0.3.3-e9bc4c?style=flat-square)](https://github.com/LicoLand/LicoUp-CLI/releases/latest)
[![Rust: 1.95.0](https://img.shields.io/badge/rust-1.95.0-3a2d84?style=flat-square)](rust-toolchain.toml)

LicoUp CLI is the standalone command-line client and native Rust engine behind the `licoup` program and its process entry points. It owns the Rust workspace for LicoUp: the client kernel, local state and conversation stores, agent adapters, model catalog and quota inspection, gateways, workflow and collaboration runtimes, and publishable crates.

The Flutter desktop client lives in [LicoUp](https://github.com/LicoLand/LicoUp) ("LicoUp Desktop"), which runs the `licoup` binary out of process over standard JSON-RPC 2.0 NDJSON (`licoup serve --stdio`) and symmetric JSON subcommands (`licoup <subcommand> --json`). See [the Desktop process contract](docs/CLI-JSONRPC-CONTRACT.md) for framing, methods, streaming notifications, cancellation, and `--exclusive-data-home` operations.

## Installation

Download the latest release archive and its `.sha256` digest from [GitHub Releases](https://github.com/LicoLand/LicoUp-CLI/releases/latest), verify the checksum, and place `licoup` on your `PATH`:

```sh
shasum -a 256 -c licoup-0.3.3-aarch64-apple-darwin.tar.gz.sha256
tar -xzf licoup-0.3.3-aarch64-apple-darwin.tar.gz licoup
```

If you already installed LicoUp Desktop on macOS, you can also expose the bundled `licoup` CLI directly from **Settings** inside the desktop app.

## Quick Usage

```sh
licoup --version
licoup commands --json
licoup targets scan --json
licoup resource scan --json
licoup serve --stdio
```

For local development or isolated testing, set `LICOUP_HOME` to a dedicated private directory (`0700` on Unix) so commands do not read or modify `~/.lico-up`.

## Layout

| Path | Contents |
| --- | --- |
| `crates/` | Workspace member crates, including `licoup` (the `licoup` binary and `rlib`/`cdylib`/`staticlib` host library), `lico-catalog-convergence`, conversation/workflow stores, gateways, and agent adapter crates. |
| `schemas/` | Canonical bridge and extension contract schemas owned by this repository (`client_bridge`, `extensions`, `subagent_mcp`). |
| `components/` | Optional standalone feature workspaces (`analytics`, `endpoint-collaboration`), each with its own lockfile. |
| `sdk/` | Standalone SDK sources outside the root Cargo workspace (`agent-adapter` Python SDK and samples). |
| `docs/` | [Architecture, protocol, and module documentation](docs/README.md) plus [the JSON-RPC 2.0 stdio contract](docs/CLI-JSONRPC-CONTRACT.md). |
| `tests/` | Integration, contract, smoke, and end-to-end suites for the CLI and helper binaries. |
| `tools/` | Rust workspace checks, codegen, adapter standards checks, and release archive packaging (`tools/scripts/package-cli-release.mjs`). |

## Binaries

| Binary | Declared by | Role |
| --- | --- | --- |
| `licoup` | `crates/licoup` | Complete native client program: CLI commands (`licoup <subcommand> --json`), JSON-RPC 2.0 stdio host (`licoup serve --stdio`), Lico Agent runtime (`licoup agent run`), Private Gateway service (`licoup gateway run`), Subagent MCP stdio server (`licoup mcp stdio`), resource and usage scanners (`licoup resource scan`), Cross-device LicoArc pairing (`licoup devices …`), and client update runner (`licoup update …`). |
| `lico-subagent-mcp` | `crates/licoup-public-gateway` | Standalone Subagent MCP service program. |
| `lico-telegram-channel` | `crates/licoup-public-gateway/entry` | Telegram communication channel entry point. |
| `lico-agent-<name>` | `crates/licoup-agent-*` | Per-adapter helper binaries (`antigravity`, `claude-code`, `codex`, `copilot`, `cursor`, `deepseek`, `devin`, `factory`, `hermes`, `kilo`, `kimi`, `lico-agent`, `openclaw`, `opencode`, `pi`). |

## Build and Verify

Toolchain: Rust `1.95.0` (see [`rust-toolchain.toml`](rust-toolchain.toml), edition 2024). Release builds use `panic = "abort"`, LTO, and `codegen-units = 1`.

```sh
cargo build --locked --release -p licoup --bin licoup
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Release Archives

`node tools/scripts/package-cli-release.mjs` builds a deterministic USTAR `.tar.gz` archive (`licoup-<version>-<target>.tar.gz`) with host filesystem paths remapped out of the binary and emits a companion `<archive>.sha256` file. Each archive contains two entries:

- `licoup` (`licoup.exe` on Windows)
- `contract.json` (`cliVersion` and `target`)

Published macOS releases target `aarch64-apple-darwin` and are pinned by version and SHA-256 digest in [LicoUp Desktop](https://github.com/LicoLand/LicoUp).

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
