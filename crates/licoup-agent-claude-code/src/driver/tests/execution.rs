use super::*;
use crate::protocol::parser::{completed_transitions, steer_message};
use licoup_foundation::platform::turn_event_emit;

fn capture_events() -> mpsc::Receiver<Value> {
    let (sender, receiver) = mpsc::channel();
    turn_event_emit::install_stream_sink(Box::new(move |event| sender.send(event).unwrap()));
    receiver
}

#[test]
fn whole_assistant_messages_keep_distinct_units_without_replayed_text() {
    let config = config(json!({}), "hello", "session");
    let identity = LaunchIdentity::new("claude", &config, None);
    let mut parser = ClaudeCodeParser::new(&config, &identity, Some("session".into()));
    let events = capture_events();
    for (id, text) in [
        ("a", "第一段"),
        ("a", "第一段"),
        ("b", "第一段第二段"),
        ("c", "第一段第二段第三段"),
    ] {
        assert!(parser.handle(json!({
            "type":"assistant", "uuid":id, "message":{"content":[{"type":"text","text":text}]}
        })).unwrap().is_none());
    }
    let report = parser
        .handle(json!({
            "type":"result", "subtype":"success", "result":"第一段第二段第三段"
        }))
        .unwrap()
        .unwrap();
    turn_event_emit::clear_stream_sink();
    assert_eq!(report.output, "第一段第二段第三段");
    let units = events
        .try_iter()
        .filter(|event| {
            matches!(
                event["event"].as_str(),
                Some("agent.message.chunk" | "agent.message.completed")
            )
        })
        .map(|event| {
            json!([
                event["event"],
                event["payload"]["messageUnit"],
                event["payload"]["text"]
            ])
        })
        .collect::<Vec<_>>();
    assert_eq!(
        units,
        [
            json!(["agent.message.chunk", "1", "第一段"]),
            json!(["agent.message.chunk", "2", "第二段"]),
            json!(["agent.message.chunk", "3", "第三段"]),
            json!(["agent.message.completed", "3", "第三段"]),
        ]
    );
}

#[test]
fn tool_round_progress_and_terminal_only_reply_keep_separate_units() {
    let config = config(json!({}), "hello", "");
    let identity = LaunchIdentity::new("claude", &config, None);
    let mut parser = ClaudeCodeParser::new(&config, &identity, None);
    let events = capture_events();
    parser
        .handle(json!({
            "type":"assistant", "session_id":"session", "uuid":"msg-1",
            "message":{"content":[
                {"type":"text","text":"First segment"},
                {"type":"tool_use","name":"Bash","input":{"command":"private"}}
            ]}
        }))
        .unwrap();
    let report = parser
        .handle(json!({
            "type":"result", "subtype":"success", "result":"Final segment"
        }))
        .unwrap()
        .unwrap();
    turn_event_emit::clear_stream_sink();
    let mut events = events.try_iter();
    let chunk = events
        .find(|event| event["event"] == "agent.message.chunk")
        .unwrap();
    assert_eq!(chunk["payload"]["messageUnit"], "1");
    assert_eq!(chunk["payload"]["text"], "First segment");
    let completed = events
        .find(|event| event["event"] == "agent.message.completed")
        .unwrap();
    assert_eq!(completed["payload"]["messageUnit"], "2");
    assert_eq!(completed["payload"]["text"], "Final segment");
    assert_eq!(
        report.events,
        [json!({"kind":"processing", "evidenceKind":"tool", "toolName":"Bash"})]
    );
    assert!(matches!(
        completed_transitions(&report.output).last(),
        Some(licoup_agent_adapter_sdk::Transition::Lifecycle(
            licoup_agent_adapter_sdk::LifecycleStage::Completed
        ))
    ));
}

#[test]
fn permission_denials_render_honestly_without_failing_the_turn() {
    let config = config(json!({}), "hello", "session");
    let identity = LaunchIdentity::new("claude", &config, None);
    let mut parser = ClaudeCodeParser::new(&config, &identity, Some("session".into()));
    let events = capture_events();
    let report = parser.handle(json!({
        "type":"result", "subtype":"success", "result":"Tool not used",
        "permission_denials":[{"tool_name":"Bash", "tool_use_id":"toolu_denied", "input":"private"}]
    })).unwrap().unwrap();
    turn_event_emit::clear_stream_sink();
    assert_eq!(report.output, "Tool not used");
    let denied = events
        .try_iter()
        .find(|event| event["event"] == "permission.denied")
        .unwrap();
    assert_eq!(denied["payload"]["toolName"], "Bash");
    assert_eq!(denied["payload"]["toolUseId"], "toolu_denied");
    assert!(!denied.to_string().contains("private"));
}

#[test]
fn error_during_execution_with_reply_stays_successful() {
    let config = config(json!({}), "hello", "session");
    let identity = LaunchIdentity::new("claude", &config, None);
    let mut parser = ClaudeCodeParser::new(&config, &identity, Some("session".into()));
    let report = parser
        .handle(json!({
            "type":"result", "subtype":"error_during_execution", "is_error":false,
            "result":"Reply despite a tool error"
        }))
        .unwrap()
        .unwrap();
    assert_eq!(report.output, "Reply despite a tool error");
}

#[test]
fn authentication_failure_is_redacted_and_requires_transport_reset() {
    let config = config(json!({}), "hello", "session");
    let identity = LaunchIdentity::new("claude", &config, None);
    let mut parser = ClaudeCodeParser::new(&config, &identity, Some("session".into()));
    let failure = parser
        .handle(json!({
            "type":"result", "subtype":"authentication_required", "is_error":true,
            "errors":["synthetic private authentication detail"]
        }))
        .unwrap_err();
    assert_eq!(failure.code, "claude_code_authentication_required");
    assert_eq!(failure.session_id.as_deref(), Some("session"));
    assert!(requires_transport_reset(&failure));
    let result = RunResult::failed(failure, "started".into(), false, false);
    assert!(!result.ok);
    assert!(result.output.is_empty());
    assert!(!format!("{result:?}").contains("synthetic private authentication detail"));
}

#[test]
fn configuration_change_builds_a_fresh_resume_command() {
    let initial = config(json!({"reasoningEffort":"high"}), "hello", "");
    let current = LaunchIdentity::new("claude", &initial, None);
    let next = config(
        json!({"reasoningEffort":"max"}),
        "private prompt",
        "session",
    );
    assert!(!current.compatible_with("claude", &next, None));
    let resumed = LaunchIdentity::new("claude", &next, None);
    assert!(resumed.compatible_with("claude", &next, None));
    let command = crate::driver::launch::command(&resumed);
    let args = command
        .get_args()
        .map(|arg| arg.to_str().unwrap())
        .collect::<Vec<_>>();
    assert!(args.windows(2).any(|pair| pair == ["--resume", "session"]));
    assert!(args.windows(2).any(|pair| pair == ["--effort", "max"]));
    assert!(!args.contains(&"private prompt"));
}

#[test]
fn guidance_uses_stream_input_without_session_or_control_metadata() {
    assert!(steer_message(" \n").is_none());
    assert_eq!(
        steer_message("guidance").unwrap(),
        json!({
            "type":"user", "message":{"role":"user","content":[{"type":"text","text":"guidance"}]}
        })
    );
}
