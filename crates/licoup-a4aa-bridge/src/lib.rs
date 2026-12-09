//! The single LicoUp access point to the shared adapter core (`a4aa`).
//!
//! `a4aa` owns the agent cards, launch specs, mechanism dialects and the
//! lanes that every declared capability surface executes on. LicoUp crates
//! reach it exclusively through this bridge:
//!
//! - the upstream modules the host composes are re-exported here
//!   (`discovery`, `hostenv`, `protocol_selector`, `runtime`, `transport`),
//!   so no other licoup crate names `a4aa` in its imports;
//! - `card_for`/`spec_for`/`dialect_for` answer an Agent target's upstream
//!   declarations by id — the lookup build-time projections use;
//! - `probe_model_catalog` executes a card's declared catalog route —
//!   session establishment for `RpcMethod`, a bounded argv run for
//!   `CliArgs`, an explicit absent result for `None`.

mod cli;

pub use a4aa::{AgentCard, AgentSpec, Dialect, InstructionChannel, LaneSpec, ModelCatalog};
pub use a4aa::{AgentEvent, Direction, Observer, SharedObserver, StreamMode};
pub use a4aa::{card, dialect, discovery, hostenv, protocol_selector, runtime, transport};
pub use cli::{CliTurn, CliTurnOutcome, run_cli_turn};

use a4aa::adapter::{Adapter, LaneSession};
use a4aa::env::NoSecrets;
use a4aa::model::SessionRequest;
use a4aa::supervision::{IoPlan, StdioKind, SupervisedChild};
use serde_json::Value;
use std::future::Future;
use std::path::Path;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

/// A live surface read stays bounded wherever it happens.
const PROBE_OUTPUT_BYTES: u64 = 2 * 1024 * 1024;

/// The card, launch-spec and dialect accessors one upstream dialect
/// package publishes.
type UpstreamAdapter = (
    fn() -> &'static AgentCard,
    fn() -> AgentSpec,
    fn() -> &'static Dialect,
);

/// LicoUp Agent target id → its upstream dialect package. Targets without
/// an upstream card (desktop-only inventory, first-party surfaces) resolve
/// to `None` — absent, never fabricated.
fn upstream(agent_id: &str) -> Option<UpstreamAdapter> {
    Some(match agent_id {
        "antigravity" => (
            a4aa_antigravity::card,
            a4aa_antigravity::spec,
            a4aa_antigravity::dialect,
        ),
        "claude-code" => (a4aa_claude::card, a4aa_claude::spec, a4aa_claude::dialect),
        "codex" => (a4aa_codex::card, a4aa_codex::spec, a4aa_codex::dialect),
        "command-code" => (
            a4aa_command_code::card,
            a4aa_command_code::spec,
            a4aa_command_code::dialect,
        ),
        "copilot" => (
            a4aa_copilot::card,
            a4aa_copilot::spec,
            a4aa_copilot::dialect,
        ),
        "cursor" => (a4aa_cursor::card, a4aa_cursor::spec, a4aa_cursor::dialect),
        "deepseek-harness" => (a4aa_dsh::card, a4aa_dsh::spec, a4aa_dsh::dialect),
        "devin" => (a4aa_devin::card, a4aa_devin::spec, a4aa_devin::dialect),
        "factory" => (
            a4aa_factory::card,
            a4aa_factory::spec,
            a4aa_factory::dialect,
        ),
        "grok" => (a4aa_grok::card, a4aa_grok::spec, a4aa_grok::dialect),
        "hermes" => (a4aa_hermes::card, a4aa_hermes::spec, a4aa_hermes::dialect),
        "kilo-code" => (
            a4aa_kilo_code::card,
            a4aa_kilo_code::spec,
            a4aa_kilo_code::dialect,
        ),
        "kimi-code" => (
            a4aa_kimi_code::card,
            a4aa_kimi_code::spec,
            a4aa_kimi_code::dialect,
        ),
        "openclaw" => (
            a4aa_open_claw::card,
            a4aa_open_claw::spec,
            a4aa_open_claw::dialect,
        ),
        "opencode" => (
            a4aa_opencode::card,
            a4aa_opencode::spec,
            a4aa_opencode::dialect,
        ),
        "pi" => (a4aa_pi::card, a4aa_pi::spec, a4aa_pi::dialect),
        _ => return None,
    })
}

/// The target's published agent card, when an upstream dialect declares one.
pub fn card_for(agent_id: &str) -> Option<&'static AgentCard> {
    upstream(agent_id).map(|adapter| adapter.0())
}

/// The card's declared launch spec (`AgentCard::spec()` — the sanitized
/// default; the fidelity grant is explicit, never implied).
pub fn spec_for(agent_id: &str) -> Option<AgentSpec> {
    upstream(agent_id).map(|adapter| adapter.1())
}

/// The card's mechanism dialect.
pub fn dialect_for(agent_id: &str) -> Option<&'static Dialect> {
    upstream(agent_id).map(|adapter| adapter.2())
}

/// The card's launch spec granted host-environment fidelity — the explicit
/// opt-in `AgentCard::spec_inheriting_host_env()` names, which this bridge
/// applies for the trusted local host's own probes.
pub fn spec_inheriting_host_env(agent_id: &str) -> Option<AgentSpec> {
    card_for(agent_id).map(AgentCard::spec_inheriting_host_env)
}

/// What a declared model-catalog route produced.
#[derive(Debug)]
pub enum ModelProbe {
    /// The card declares no catalog surface — the host's own model
    /// knowledge applies.
    Absent,
    /// A session-establishment or lane passthrough route answered its JSON
    /// surfaces (`models`, `configOptions`, `modes`, `_meta`).
    Session(Value),
    /// An argv route answered raw output, parsed or unparsed.
    Output(String),
}

/// Enumerate an agent's model catalog through the route its card declares.
///
/// Blocking entry for LicoUp's synchronous scan paths: inside an ambient
/// multi-thread runtime the probe runs under `block_in_place`; outside any
/// runtime it gets a scoped current-thread one. A current-thread caller
/// context fails closed — a lane probe never silently blocks an executor.
pub fn probe_model_catalog(
    agent_id: &str,
    binary: &Path,
    timeout: Duration,
) -> Result<ModelProbe, &'static str> {
    let route = declared_model_route(agent_id);
    block_on(timeout, async move {
        match route {
            ModelCatalog::None => Ok(ModelProbe::Absent),
            ModelCatalog::CliArgs(argv) => cli_args_probe(agent_id, binary, argv)
                .await
                .map(ModelProbe::Output),
            ModelCatalog::RpcMethod(method) => session_probe(agent_id, binary, method)
                .await
                .map(ModelProbe::Session),
        }
    })
}

/// The card's declared model route. The pinned 0.5.0 cards predate the
/// `session/new` catalog declarations Devin and Factory carry in the next
/// a4aa release; the bridge declares them until the pin reaches it, then
/// this arm retires to the card alone.
fn declared_model_route(agent_id: &str) -> ModelCatalog {
    if matches!(agent_id, "devin" | "factory") {
        return ModelCatalog::RpcMethod("session/new");
    }
    card_for(agent_id)
        .map(|card| card.features.models)
        .unwrap_or(ModelCatalog::None)
}

/// One throwaway session on the agent's declared lane: establish, read the
/// declared surface, close. `session/new` on an ACP lane answers from the
/// establishment state itself; any other method goes through the lane's
/// passthrough.
async fn session_probe(
    agent_id: &str,
    binary: &Path,
    method: &'static str,
) -> Result<Value, &'static str> {
    let mut spec = spec_inheriting_host_env(agent_id).ok_or("unsupported-agent")?;
    spec.command.program = binary.to_string_lossy().into_owned();
    let workdir = std::env::temp_dir().join("licoup-agent-probe");
    let _ = std::fs::create_dir_all(&workdir);
    let (events, _drain) = mpsc::unbounded_channel();
    let adapter = Adapter::new(spec);
    let session = adapter
        .open_session(
            SessionRequest {
                cwd: Some(workdir),
                // The probe reuses the user's existing login state — the
                // login-shell snapshot carries the credentials, proxy and
                // PATH a GUI-launched host does not inherit.
                env: a4aa::hostenv::snapshot().clone(),
                ..SessionRequest::default()
            },
            events,
        )
        .await
        .map_err(|error| failure_status(&error))?;
    let result = match session.lane() {
        LaneSession::Acp(acp) => Ok(acp.session_state()),
        LaneSession::Rpc(rpc) => rpc
            .call_passthrough(method, serde_json::json!({}))
            .await
            .map_err(|error| failure_status(&error)),
        _ => Err("lane-unsupported"),
    };
    let _ = session.close().await;
    result
}

/// A declared argv route: the spec's binary plus the card's arguments,
/// bounded stdout, stderr drained so a chatty child cannot stall the pipe.
async fn cli_args_probe(
    agent_id: &str,
    binary: &Path,
    argv: &[&'static str],
) -> Result<String, &'static str> {
    let spec = spec_inheriting_host_env(agent_id).ok_or("unsupported-agent")?;
    let mut command_spec = spec.command.clone();
    command_spec.program = binary.to_string_lossy().into_owned();
    command_spec.args = argv.iter().map(|arg| (*arg).to_owned()).collect();
    let env = a4aa::env::resolve(
        &command_spec.env,
        // The login-shell snapshot reuses the user's existing login state —
        // same fidelity grant the session probe declares.
        a4aa::hostenv::snapshot(),
        &NoSecrets,
    )
    .await
    .map_err(|_| "env-resolve-failed")?;
    let mut command = SupervisedChild::command(&command_spec, &env, None);
    let mut child = SupervisedChild::spawn(
        &mut command,
        IoPlan {
            stdin: StdioKind::Null,
            stdout: StdioKind::Piped,
            stderr: StdioKind::Piped,
        },
    )
    .map_err(|_| "spawn-failed")?;
    if let Some(mut stderr) = child.stderr() {
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
        });
    }
    let stdout = child.stdout().ok_or("spawn-failed")?;
    let mut output = Vec::new();
    stdout
        .take(PROBE_OUTPUT_BYTES)
        .read_to_end(&mut output)
        .await
        .map_err(|_| "read-failed")?;
    let _ = child.wait().await;
    Ok(String::from_utf8_lossy(&output).into_owned())
}

/// Drive one probe future to completion from a synchronous caller.
fn block_on<T>(
    timeout: Duration,
    future: impl Future<Output = Result<T, &'static str>>,
) -> Result<T, &'static str> {
    let probe = async move {
        match tokio::time::timeout(timeout, future).await {
            Ok(result) => result,
            Err(_) => Err("timeout"),
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) =>
        {
            tokio::task::block_in_place(|| handle.block_on(probe))
        }
        Ok(_) => Err("probe-requires-blocking-context"),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "runtime-unavailable")?
            .block_on(probe),
    }
}

/// Fold a lane failure into the probe's status vocabulary — the same
/// honesty the retired hand-rolled exchange reported.
fn failure_status(error: &impl std::fmt::Display) -> &'static str {
    let text = format!("{error}").to_ascii_lowercase();
    if text.contains("authenticat") || text.contains("credential") {
        "auth-required"
    } else if text.contains("spawn") || text.contains("start") {
        "spawn-failed"
    } else {
        "session-rejected"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_target_resolves_a_card_spec_and_dialect() {
        for agent_id in [
            "antigravity",
            "claude-code",
            "codex",
            "command-code",
            "copilot",
            "cursor",
            "deepseek-harness",
            "devin",
            "factory",
            "grok",
            "hermes",
            "kilo-code",
            "kimi-code",
            "openclaw",
            "opencode",
            "pi",
        ] {
            assert!(card_for(agent_id).is_some(), "{agent_id} has no card");
            assert!(spec_for(agent_id).is_some(), "{agent_id} has no spec");
            assert!(dialect_for(agent_id).is_some(), "{agent_id} has no dialect");
        }
    }

    #[test]
    fn targets_without_upstream_cards_stay_absent() {
        for agent_id in ["code", "lico-agent", "workbuddy", "unknown"] {
            assert!(card_for(agent_id).is_none());
        }
    }

    #[test]
    fn devin_and_factory_declare_the_session_catalog_route() {
        for agent_id in ["devin", "factory"] {
            assert_eq!(
                declared_model_route(agent_id),
                ModelCatalog::RpcMethod("session/new")
            );
        }
    }

    #[test]
    fn unmapped_agents_have_no_declared_catalog() {
        assert_eq!(declared_model_route("code"), ModelCatalog::None);
    }

    #[test]
    fn devin_spec_materializes_the_acp_launch() {
        let spec = spec_for("devin").unwrap();
        assert_eq!(spec.command.program, "devin");
        assert_eq!(spec.command.args, vec!["acp".to_string()]);
    }
}

#[cfg(test)]
mod live_probe {
    use super::*;
    use std::time::Duration;

    /// Live smoke: the installed `devin` binary's card-declared route.
    /// Run: LICOUP_DEVIN_BINARY=devin cargo test -p licoup-a4aa-bridge live_devin -- --ignored
    #[test]
    #[ignore]
    fn live_devin_session_catalog() {
        let binary = std::env::var_os("LICOUP_DEVIN_BINARY")
            .expect("set LICOUP_DEVIN_BINARY to the Devin executable");
        let probe = probe_model_catalog("devin", Path::new(&binary), Duration::from_secs(30));
        let Ok(ModelProbe::Session(state)) = probe else {
            panic!("devin probe did not establish a session");
        };
        // The catalog rides either `models.availableModels` or the generic
        // `configOptions` model selector — devin answers the latter.
        let cataloged = state
            .pointer("/models/availableModels")
            .and_then(Value::as_array)
            .is_some_and(|models| !models.is_empty())
            || state
                .get("configOptions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|option| option.get("category").and_then(Value::as_str) == Some("model"))
                .filter_map(|option| option.get("options").and_then(Value::as_array))
                .any(|options| !options.is_empty());
        assert!(cataloged, "devin session reported no model catalog");
    }
}
