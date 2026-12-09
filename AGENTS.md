# LicoUp-CLI development

- Iterate with standard Cargo commands (`cargo check`, `cargo test -p <crate>`).
- Initialize local SQLite databases and JSON state documents idempotently within each owning store (`CREATE TABLE IF NOT EXISTS` and safe defaults), preserving existing records and unrecognized fields. Isolate unrelated feature stores so optional store failures never block startup.
- Use an explicit, private `LICOUP_HOME` (`0700` on Unix) for local development and a fresh temporary directory for process tests. Never read or mutate `~/.lico-up` from tests or development runs.
- Expose native capabilities symmetrically through `licoup <subcommand> --json` and JSON-RPC 2.0 over `licoup serve --stdio`. See [the Desktop process contract](docs/CLI-JSONRPC-CONTRACT.md) for framing, method parameters, stream notifications, cancellation, and `--exclusive-data-home` operations.
- Write behavioral unit and process tests over synthetic fixtures. Do not add source-text regex tests or custom Node regression wrappers.

Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` before delivery.
