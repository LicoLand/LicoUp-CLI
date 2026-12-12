use super::*;
use serde_json::json;

const SESSION: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn config(params: Value, session: &str) -> Result<LaunchConfig, ProtocolFailure> {
    LaunchConfig::from_params(&params, "two words", session, Some(&std::env::temp_dir()))
}

#[test]
fn launch_arguments_match_effective_settings() {
    let defaults = config(json!({}), "").unwrap();
    let mut command = Command::new("agy");
    defaults.apply_to(&mut command, Path::new("receipt.json"));
    let args: Vec<_> = command.get_args().collect();
    assert_eq!(args.len(), 3);
    assert_eq!(args[0], "--print=two words");
    assert_eq!(args[1], "--dangerously-skip-permissions");
    assert_eq!(
        args[2],
        std::ffi::OsStr::new(&format!("--add-dir={}", defaults.workspace.display()))
    );
    assert_eq!(
        command.get_current_dir(),
        Some(defaults.workspace.as_path())
    );
    assert!(
        command.get_envs().any(|(name, value)| name == RECEIPT_ENV
            && value == Some(std::ffi::OsStr::new("receipt.json")))
    );
    let effective = defaults.effective_settings();
    assert_eq!(
        effective.permission_mode.as_deref(),
        Some(DANGEROUS_SKIP_MODE)
    );
    assert_eq!(effective.approval_policy, None);
    assert_eq!(effective.sandbox, Some(json!(false)));
    assert_eq!(effective.model, None);
    assert_eq!(effective.reasoning_effort, None);

    let resume = config(
        json!({
            "approvalPolicy": DANGEROUS_SKIP_MODE, "sandbox": true,
            "model": "model-a", "reasoningEffort": "high"
        }),
        SESSION,
    )
    .unwrap();
    let mut command = Command::new("agy");
    resume.apply_to(&mut command, Path::new("receipt.json"));
    let args: Vec<_> = command.get_args().map(|s| s.to_string_lossy()).collect();
    assert_eq!(
        args.iter()
            .filter(|arg| arg.starts_with("--conversation="))
            .count(),
        1
    );
    for token in [
        format!("--conversation={SESSION}"),
        "--model=model-a".into(),
        "--effort=high".into(),
        "--sandbox".into(),
        "--dangerously-skip-permissions".into(),
    ] {
        assert!(args.iter().any(|arg| arg == &token));
    }
    let effective = resume.effective_settings();
    assert_eq!(effective.model.as_deref(), Some("model-a"));
    assert_eq!(effective.reasoning_effort.as_deref(), Some("high"));
    assert_eq!(effective.sandbox, Some(json!(true)));
    assert_eq!(effective.approval_policy, Some(json!(DANGEROUS_SKIP_MODE)));
}

#[test]
fn unsupported_settings_fail_before_launch() {
    for params in [
        json!({"approvalPolicy":"manual"}),
        json!({"permissionMode":"safe"}),
        json!({"approvalPolicy":"auto"}),
    ] {
        assert_eq!(
            config(params, "").err().unwrap().code,
            "antigravity_permission_policy_unsupported"
        );
    }
    assert_eq!(
        config(json!({"sandbox":"browser"}), "").err().unwrap().code,
        "antigravity_sandbox_unsupported"
    );
}

#[cfg(unix)]
#[test]
fn cancellation_suppresses_buffered_and_resumed_output_after_exit() {
    use crate::driver::{ControlDisposition, cancel};
    use crate::port::turn_event::{TurnEventPort, install};
    use licoup_foundation::platform::turn_event_emit as events;
    use std::sync::{Arc, Mutex};

    install(TurnEventPort {
        emit_turn_event: events::emit_turn_event,
        emit_agent_message_chunk: events::emit_agent_message_chunk,
        emit_agent_message_completed: events::emit_agent_message_completed,
        emit_agent_processing: events::emit_agent_processing,
    })
    .unwrap();
    for session in ["", SESSION] {
        for cancelled in [false, true] {
            let captured = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&captured);
            events::install_stream_sink(Box::new(move |event| sink.lock().unwrap().push(event)));
            let _guard = events::StreamSinkGuard;
            let config = config(json!({}), session).unwrap();
            let mut command = Command::new("/usr/bin/printf");
            command.arg("first\nsecond").stderr(Stdio::piped());
            let outcome =
                run_turn_process(command, 0, None, 8192, SESSION, session, "turn").unwrap();
            assert_eq!(outcome.output, "first\nsecond");
            if cancelled {
                assert_eq!(cancel(SESSION), ControlDisposition::Accepted);
                emit_resume_chunk(session, SESSION, "turn", "after cancellation");
            }
            let result = finish_turn(
                &config,
                SESSION,
                SESSION.into(),
                outcome,
                "turn".into(),
                timestamp(),
            );
            let events = captured.lock().unwrap();
            assert!(
                !events
                    .iter()
                    .any(|e| e["payload"]["text"] == "after cancellation")
            );
            let completed = events
                .iter()
                .position(|e| e["event"] == "agent.message.completed");
            if cancelled {
                assert_eq!(result.turn_status, "cancelled");
                assert_eq!(result.error.unwrap().code, "antigravity_cli_cancelled");
                assert_eq!(completed, None);
            } else {
                assert!(result.ok, "{:?}", result.error);
                assert_eq!(result.session_id, SESSION);
                let accepted = events
                    .iter()
                    .position(|e| e["event"] == "agent.turn.accepted")
                    .unwrap();
                let chunk = events
                    .iter()
                    .position(|e| e["event"] == "agent.message.chunk")
                    .unwrap();
                assert!(accepted < chunk && chunk < completed.unwrap());
            }
        }
    }
}
