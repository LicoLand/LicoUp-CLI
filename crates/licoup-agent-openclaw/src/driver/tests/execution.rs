use super::*;
use crate::parser::codec::{MODE_REQUEST_ID, PROMPT_REQUEST_ID};

fn open_session(params: Value) -> (OpenClawProtocol, Value) {
    let mut protocol = OpenClawProtocol::new(config(params, "private-openclaw-prompt", ""));
    let requests = sent_messages(initialize(&mut protocol));
    assert_eq!(requests[0]["method"], "session/new");
    assert!(!requests[0].to_string().contains("private-openclaw-prompt"));
    assert!(
        protocol
            .handle_message(json!({
                "jsonrpc":"2.0","method":"session/update","params":{
                    "sessionId":"protocol-session","update":{
                        "sessionUpdate":"session_info_update",
                        "_meta":{"sessionKey":"agent:main:acp:native-session"}
                    }
                }
            }))
            .is_empty()
    );
    let mut messages = sent_messages(protocol.handle_message(json!({
        "jsonrpc":"2.0","id":SESSION_REQUEST_ID,
        "result":{"sessionId":"protocol-session"}
    })));
    assert_eq!(messages.len(), 1);
    (protocol, messages.pop().unwrap())
}

#[test]
fn mode_precedes_private_prompt_and_chunks_exclude_metadata() {
    let (mut protocol, mode) = open_session(json!({"reasoningEffort":"medium"}));
    assert_eq!(mode["method"], "session/set_mode");
    assert_eq!(mode["params"]["sessionId"], "protocol-session");
    assert_eq!(mode["params"]["modeId"], "medium");
    assert!(!mode.to_string().contains("private-openclaw-prompt"));
    let requests = sent_messages(protocol.handle_message(json!({
        "jsonrpc":"2.0","id":MODE_REQUEST_ID,"result":{}
    })));
    assert_eq!(requests[0]["method"], "session/prompt");
    assert_eq!(requests[0]["params"]["sessionId"], "protocol-session");
    assert_eq!(
        requests[0]["params"]["prompt"][0]["text"],
        "private-openclaw-prompt"
    );

    for text in ["native ", "answer"] {
        let frame = json!({
            "jsonrpc":"2.0","method":"session/update","params":{
                "sessionId":"protocol-session","update":{
                    "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":text},
                    "_meta":{"secret":"must-not-project"}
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
    assert_eq!(protocol.events.len(), 2);
    assert!(
        !serde_json::to_string(&protocol.events)
            .unwrap()
            .contains("must-not-project")
    );
    let effects = protocol.handle_message(json!({
        "jsonrpc":"2.0","id":PROMPT_REQUEST_ID,"result":{"stopReason":"end_turn"}
    }));
    let [ProtocolEffect::Complete(result)] = effects.as_slice() else {
        panic!("expected a completed turn: {effects:?}")
    };
    assert_eq!(result.output, "native answer");
    assert_eq!(result.session_id, "agent:main:acp:native-session");
    assert_eq!(result.turn_status, "end_turn");
    assert_eq!(result.effective.reasoning_effort.as_deref(), Some("medium"));
    assert!(matches!(
        result.transitions.last(),
        Some(licoup_agent_adapter_sdk::Transition::Lifecycle(
            licoup_agent_adapter_sdk::LifecycleStage::Completed
        ))
    ));
}

#[test]
fn cancelled_turn_keeps_gateway_key_for_exact_resume() {
    let (mut protocol, prompt) = open_session(json!({}));
    assert_eq!(prompt["method"], "session/prompt");
    assert_eq!(prompt["params"]["sessionId"], "protocol-session");
    let effects = protocol.handle_message(json!({
        "jsonrpc":"2.0","id":PROMPT_REQUEST_ID,"result":{"stopReason":"cancelled"}
    }));
    let [ProtocolEffect::Fail(failure)] = effects.as_slice() else {
        panic!("cancelled turn must not complete")
    };
    assert_eq!(failure.code, "openclaw_acp_turn_not_completed");
    assert_eq!(failure.turn_status.as_deref(), Some("cancelled"));
    let key = failure.session_id.as_deref().unwrap();
    assert_eq!(key, "agent:main:acp:native-session");
    let load = session_request(&config(json!({}), "continue", key)).unwrap();
    assert_eq!(load["method"], "session/load");
    assert_eq!(load["params"]["sessionId"], key);
    assert_eq!(load["params"]["_meta"]["requireExisting"], true);
    assert_eq!(
        crate::driver::cancel(key),
        licoup_agent_drivers::acp_driver_runtime::ControlDisposition::NoActiveTurn
    );
}
