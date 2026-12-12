use super::*;
use licoup_agent_adapter_sdk::{LifecycleStage, Transition};
use licoup_foundation::platform::native_agent_interaction;
use std::time::{Duration, Instant};

#[test]
fn invalid_request_fails_before_process_launch() {
    let result = execute(
        "",
        &json!({}),
        "",
        "",
        Some(&absolute_test_cwd()),
        0,
        None,
        1024,
    );
    assert!(!result.ok);
    assert_eq!(result.error.unwrap().code, "pi_empty_prompt");
    assert!(matches!(
        result.transitions.last(),
        Some(Transition::Failed { .. })
    ));
}

fn active_turn(session_id: &str) -> PiProtocol {
    let config =
        ProtocolConfig::from_params(&json!({}), "hello", "", Some(&absolute_test_cwd())).unwrap();
    let mut protocol = PiProtocol::new(config);
    assert_eq!(protocol.initial_request()["type"], "get_state");
    let effects = protocol.handle_message(json!({
        "type": "response", "command": "get_state", "success": true, "data": {"sessionId":session_id}
    }));
    assert!(
        matches!(effects.as_slice(), [ProtocolEffect::Send(prompt)] if prompt["message"] == "hello")
    );
    protocol.handle_message(json!({"type":"response", "command":"prompt", "success":true}));
    assert_eq!(
        protocol.active_turn_binding(),
        Some((session_id, protocol.config.turn_id.as_str()))
    );
    protocol
}

fn confirmation() -> serde_json::Value {
    json!({"type":"extension_ui_request","id":"ui-confirm","method":"confirm","title":"Synthetic confirmation"})
}

#[test]
fn interaction_route_resumes_the_same_turn() {
    let mut protocol = active_turn("pi-native-interaction-1");
    let turn_id = protocol.config.turn_id.clone();
    let ProtocolEffect::Interact(interaction) =
        protocol.handle_message(confirmation()).pop().unwrap()
    else {
        panic!("confirmation must park");
    };
    assert_eq!(interaction.try_response(&protocol).unwrap(), None);
    let route = native_agent_interaction::wait_for_pending_route(
        "pi",
        "pi-native-interaction-1",
        "Synthetic confirmation",
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(route.token, interaction.callback_token());
    assert_eq!(route.turn_id, turn_id);
    native_agent_interaction::resolve_scoped(
        &route.token,
        Some(&route.session_id),
        Some(&route.turn_id),
        json!({"confirmed":true}),
    )
    .unwrap();
    assert_eq!(
        interaction.try_response(&protocol).unwrap(),
        Some(json!({
            "type":"extension_ui_response", "id":"ui-confirm", "confirmed":true
        }))
    );
    drop(interaction);
    protocol.handle_message(json!({
        "type":"message_update", "assistantMessageEvent":{"type":"text_end","content":"pi-interaction-ok"}
    }));
    protocol.handle_message(json!({"type":"agent_settled"}));
    protocol.handle_message(json!({
        "type":"response","command":"get_last_assistant_text","success":true,"data":{"text":null}
    }));
    let finished = protocol.handle_message(json!({
        "type":"response","command":"get_state","success":true
    }));
    let [ProtocolEffect::Complete(outcome)] = finished.as_slice() else {
        panic!("expected a completed turn");
    };
    assert_eq!(outcome.output, "pi-interaction-ok");
    assert_eq!(outcome.session_id, route.session_id);
    assert_eq!(outcome.turn_id, turn_id);
    assert!(matches!(
        crate::parser::completed_transitions(&outcome.output).last(),
        Some(Transition::Lifecycle(LifecycleStage::Completed))
    ));
}

#[test]
fn abandoned_dialog_releases_the_scoped_route() {
    let mut protocol = active_turn("pi-native-interaction-exit-1");
    let ProtocolEffect::Interact(interaction) =
        protocol.handle_message(confirmation()).pop().unwrap()
    else {
        panic!("confirmation must park");
    };
    let token = interaction.callback_token().to_owned();
    drop(interaction);
    assert_eq!(
        native_agent_interaction::resolve_scoped(
            &token,
            protocol.session_id.as_deref(),
            Some(&protocol.config.turn_id),
            json!({"confirmed":true}),
        ),
        Err("native_interaction_route_missing")
    );
}

#[cfg(unix)]
#[test]
fn expired_and_disconnected_transports_release_the_active_turn_and_child() {
    use super::super::execution::run_protocol_loop;
    use super::super::{ControlDisposition, steer};
    use licoup_foundation::platform::process_supervisor::{
        BoundedStdinWriter, IO_THREAD_EXIT_GRACE, SupervisedChild,
    };
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    let directory = temporary_directory("pi-transport");
    // The writer requires a live ChildStdin. No protocol input comes from the child.
    let mut child = SupervisedChild::spawn(
        Command::new("/bin/cat")
            .env_clear()
            .current_dir(&directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    )
    .unwrap();
    let mut stdin = BoundedStdinWriter::new(child.stdin().unwrap());
    let (sender, receiver) = mpsc::channel();
    let (control, requests) = mpsc::sync_channel(1);
    let mut protocol = active_turn("pi-disconnect");
    let (_, error, _, _) = run_protocol_loop(
        &mut stdin,
        &receiver,
        &control,
        &requests,
        &mut protocol,
        Some(Instant::now()),
    );
    assert_eq!(error.unwrap().code, "pi_rpc_timeout");
    sender
        .send(TransportEvent::Line {
            line: confirmation().to_string(),
            received_at: Instant::now(),
        })
        .unwrap();
    sender.send(TransportEvent::StdoutClosed).unwrap();
    let (_, error, _, _) = run_protocol_loop(
        &mut stdin,
        &receiver,
        &control,
        &requests,
        &mut protocol,
        None,
    );
    assert_eq!(error.unwrap().code, "pi_rpc_exited");
    assert_eq!(
        steer("pi-disconnect", &protocol.config.turn_id, "guidance"),
        ControlDisposition::SessionUnavailable
    );
    assert!(
        native_agent_interaction::wait_for_pending_route(
            "pi",
            "pi-disconnect",
            "Synthetic confirmation",
            Duration::ZERO,
        )
        .is_err()
    );
    stdin.finish(IO_THREAD_EXIT_GRACE).unwrap();
    child.terminate_tree().unwrap();
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn interaction_wait_does_not_consume_the_turn_deadline() {
    let started_at = Instant::now();
    let original_deadline = started_at + Duration::from_millis(500);
    let parked_at = started_at + Duration::from_millis(100);
    let resumed_at = started_at + Duration::from_secs(2);

    let resumed_deadline =
        extend_deadline_for_pause(Some(original_deadline), parked_at, resumed_at).unwrap();
    assert_eq!(
        resumed_deadline,
        original_deadline + resumed_at.duration_since(parked_at)
    );
    assert!(resumed_at < resumed_deadline);
    assert_eq!(extend_deadline_for_pause(None, parked_at, resumed_at), None);
}
