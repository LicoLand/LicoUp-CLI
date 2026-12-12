use super::*;
use licoup_agent_drivers::acp_session_transport::errors::failure_requires_transport_reset;

#[test]
fn completed_turn_separates_private_thoughts_and_reports_effective_controls() {
    let mut protocol = SessionProtocol::new(
        config(
            json!({"model":"requested-model"}),
            "private-hermes-prompt",
            "",
        ),
        HERMES_SESSION_DRIVER.driver_id,
    );
    let request = protocol.initial_request().unwrap();
    assert_eq!(request["method"], "initialize");
    assert!(!request.to_string().contains("private-hermes-prompt"));
    assert!(!request.to_string().contains("workspace"));
    initialize(&mut protocol);
    let model = sent_messages(protocol.handle_message(json!({
        "jsonrpc":"2.0","id":SESSION_REQUEST_ID,"result":{
            "sessionId":"native-hermes-session",
            "models":{"currentModelId":"native-model","availableModels":[]},
            "modes":{"currentModeId":"default","availableModes":[]}
        }
    })));
    assert_eq!(model[0]["params"]["modelId"], "requested-model");
    let prompt = sent_messages(protocol.handle_message(json!({
        "jsonrpc":"2.0","id":MODEL_REQUEST_ID,"result":{}
    })));
    assert_eq!(
        prompt[0]["params"]["prompt"][0]["text"],
        "private-hermes-prompt"
    );
    for (kind, text) in [
        ("agent_thought_chunk", "hidden thought"),
        ("agent_message_chunk", "native answer"),
    ] {
        let frame = json!({
            "jsonrpc":"2.0","method":"session/update","params":{
                "sessionId":"native-hermes-session","update":{
                    "sessionUpdate":kind,"content":{"type":"text","text":text}
                }
            }
        });
        assert!(
            protocol
                .handle_frame(&serde_json::to_vec(&frame).unwrap())
                .effects
                .is_empty()
        );
    }
    let effects = protocol.handle_message(json!({
        "jsonrpc":"2.0","id":PROMPT_REQUEST_ID,"result":{"stopReason":"end_turn"}
    }));
    let [ProtocolEffect::Complete(result)] = effects.as_slice() else {
        panic!("expected a completed turn")
    };
    assert_eq!(result.output, "native answer");
    assert_eq!(result.session_id, "native-hermes-session");
    assert_eq!(result.turn_status, "end_turn");
    assert_eq!(result.events.len(), 2);
    assert_eq!(result.effective.model.as_deref(), Some("requested-model"));
    assert_eq!(result.effective.approval_policy, Some(json!("default")));
}

#[test]
fn default_event_projection_preserves_all_tool_updates_until_completion() {
    let mut protocol = SessionProtocol::new_ready(
        config(json!({}), "unbounded-turn", ""),
        HERMES_SESSION_DRIVER.driver_id,
    );
    protocol.handle_message(json!({
        "jsonrpc":"2.0","id":SESSION_REQUEST_ID,"result":{"sessionId":"native-session"}
    }));
    let tool = json!({
        "jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":"native-session","update":{
                "sessionUpdate":"tool_call","toolCallId":"opaque-tool-id","title":"shell","kind":"execute"
            }
        }
    });
    for _ in 0..4_200 {
        assert!(protocol.handle_message(tool.clone()).is_empty());
    }
    protocol.handle_message(json!({
        "jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":"native-session","update":{
                "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"native answer"}
            }
        }
    }));
    let effects = protocol.handle_message(json!({
        "jsonrpc":"2.0","id":PROMPT_REQUEST_ID,"result":{"stopReason":"end_turn"}
    }));
    let [ProtocolEffect::Complete(result)] = effects.as_slice() else {
        panic!("expected completion after the tool updates")
    };
    assert_eq!(result.output, "native answer");
    assert_eq!(
        result
            .events
            .iter()
            .filter(|event| event["sessionUpdate"] == "tool_call")
            .count(),
        4_200
    );
}

#[test]
fn timeout_and_output_limit_reset_the_transport_but_cancel_does_not() {
    for code in ["hermes_acp_timeout", "hermes_acp_output_limit"] {
        assert!(failure_requires_transport_reset(&ProtocolFailure::new(
            code,
            "bounded failure",
            "protocol/read"
        )));
    }
    assert!(!failure_requires_transport_reset(&ProtocolFailure::new(
        "hermes_acp_turn_not_completed",
        "interrupted",
        "session/prompt"
    )));
}
