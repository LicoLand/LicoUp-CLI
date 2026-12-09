//! The standard CLI lane for the host's generic command registrations.
//!
//! One synchronous call runs a single turn through `a4aa`'s `CliLane`: the
//! lane owns the spawn, argv template substitution, the argv-or-stdin
//! prompt channel, the PTY/stdio transport, the output budget and the
//! typed failure classification. The host supplies only the resolved
//! executable, the argv template and the per-turn facts; registration
//! ownership and Agent policy stay on the host side.

use a4aa::env::NoSecrets;
use a4aa::model::{CliLaneSpec, CommandSpec, PromptChannel, SessionConfig, SessionRequest};
use a4aa::proto::cli::CliLane;
use a4aa::{AdapterError, AgentEvent, EnvPolicy, SharedObserver, StreamMode};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// Everything the host declares for one generic CLI turn.
pub struct CliTurn {
    /// Resolved executable the lane spawns.
    pub program: String,
    /// Argv template the lane substitutes. `{prompt}`, `{model}`,
    /// `{effort}`, `{mode}` and `{permission}` bind per turn; an argument
    /// that is exactly a placeholder resolving empty — and the flag
    /// preceding it — is dropped.
    pub args: Vec<String>,
    /// The turn's prompt text.
    pub prompt: String,
    /// Requested model, when the caller selected one.
    pub model: Option<String>,
    /// Requested reasoning effort.
    pub effort: Option<String>,
    /// Requested session mode.
    pub mode: Option<String>,
    /// Requested permission preset.
    pub permission: Option<String>,
    /// Working directory the turn launches in.
    pub cwd: Option<PathBuf>,
    /// stdio pipes or a PTY; a PTY degrades to stdio off-Unix.
    pub stream: StreamMode,
    /// Turn deadline; zero leaves the turn to run until the Agent ends it.
    /// A fired deadline is the lane's explicit cancellation — never a
    /// silent cutoff — and reports back as `timed_out` on the outcome.
    pub timeout: Duration,
    /// Retained-output budget; `None` leaves the lane's own default.
    pub max_output_bytes: Option<usize>,
    /// Raw wire observation for the host's diagnostics.
    pub observer: SharedObserver,
}

/// What the standard lane's turn produced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CliTurnOutcome {
    /// The lane's own verdict (`end_turn`, `error` or `cancelled`).
    pub stop_reason: String,
    /// Retained output text, bounded by the configured budget.
    pub text: String,
    /// Whether the output budget cut retained text.
    pub truncated: bool,
    /// Exit status where the process produced one.
    pub exit_code: Option<i32>,
    /// The host deadline fired and cancelled the turn.
    pub timed_out: bool,
}

/// Run one generic CLI turn on the standard lane from a synchronous caller.
///
/// `emit` receives every lane event the moment it arrives so the host
/// streams output chunks downstream without polling. The caller's deadline
/// becomes the lane's own explicit cancellation, so a timed-out turn
/// terminates its process tree rather than being abandoned.
pub fn run_cli_turn(
    turn: CliTurn,
    emit: impl FnMut(&AgentEvent) + Send + 'static,
) -> Result<CliTurnOutcome, AdapterError> {
    drive(async move {
        let (events, mut inbox) = mpsc::unbounded_channel();
        let forward = tokio::spawn({
            let mut emit = emit;
            async move {
                while let Some(event) = inbox.recv().await {
                    emit(&event);
                }
            }
        });
        let (cancelled, _subscription) = watch::channel(());
        let cancelled = Arc::new(cancelled);
        let lane = CliLane {
            command: CommandSpec {
                program: turn.program,
                args: Vec::new(),
                cwd: None,
                env: EnvPolicy::InheritAll {
                    set: BTreeMap::new(),
                },
            },
            lane: CliLaneSpec {
                args: turn.args,
                prompt_channel: PromptChannel::ArgOrStdin,
                stream: turn.stream,
                ..CliLaneSpec::default()
            },
            secrets: Arc::new(NoSecrets),
            observer: turn.observer,
            max_output_bytes: turn.max_output_bytes,
            cancelled: Arc::clone(&cancelled),
            observed: Arc::new(OnceLock::new()),
            cleanup_failure: Mutex::new(None),
        };
        // The host deadline is the lane's own cancellation signal: firing it
        // terminates the process tree and the outcome reports `cancelled`.
        let deadline = (!turn.timeout.is_zero()).then(|| {
            let sender = Arc::clone(&cancelled);
            tokio::spawn(async move {
                tokio::time::sleep(turn.timeout).await;
                let _ = sender.send(());
            })
        });
        let request = SessionRequest {
            cwd: turn.cwd,
            // A conversation-execution spawn starts from the user's
            // login-shell snapshot, so the CLI sees the same login state,
            // PATH and proxies as a terminal launch.
            env: a4aa::hostenv::snapshot().clone(),
            config: SessionConfig {
                model: turn.model.clone(),
                effort: turn.effort.clone(),
                mode: turn.mode,
                permission: turn.permission,
                ..SessionConfig::default()
            },
            ..SessionRequest::default()
        };
        let outcome = lane
            .run_turn(
                &request,
                &turn.prompt,
                turn.model.as_deref(),
                turn.effort.as_deref(),
                events,
            )
            .await;
        if let Some(deadline) = deadline {
            deadline.abort();
        }
        let _ = forward.await;
        let outcome = outcome?;
        Ok(CliTurnOutcome {
            timed_out: outcome.stop_reason == "cancelled",
            stop_reason: outcome.stop_reason,
            text: outcome.text,
            truncated: outcome.truncated,
            exit_code: outcome.exit_code,
        })
    })
}

/// Drive one lane future to completion from a synchronous caller. The
/// future carries its own deadline through the lane's cancellation signal,
/// so no outer timeout is applied here — an abandoned future would leave a
/// running process tree behind.
fn drive<T>(future: impl Future<Output = Result<T, AdapterError>>) -> Result<T, AdapterError> {
    match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) =>
        {
            tokio::task::block_in_place(|| handle.block_on(future))
        }
        Ok(_) => Err(AdapterError::permanent(
            "agent_runtime_unavailable",
            "cli/lane",
        )),
        Err(_) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| AdapterError::permanent("agent_runtime_unavailable", "cli/lane"))?
            .block_on(future),
    }
}
