use super::*;

#[test]
fn ready_transport_resumes_the_returned_identity_without_another_initialize() {
    let mut first = SessionProtocol::new(
        config(json!({}), "first", ""),
        HERMES_SESSION_DRIVER.driver_id,
    );
    let session = sent_messages(initialize(&mut first));
    assert_eq!(session[0]["method"], "session/new");
    first.handle_message(json!({
        "jsonrpc":"2.0","id":SESSION_REQUEST_ID,"result":{"sessionId":"native-hermes-exact"}
    }));
    first.handle_message(json!({
        "jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":"native-hermes-exact","update":{
                "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"first"}
            }
        }
    }));
    let completed = first.handle_message(json!({
        "jsonrpc":"2.0","id":PROMPT_REQUEST_ID,"result":{"stopReason":"end_turn"}
    }));
    let [ProtocolEffect::Complete(outcome)] = completed.as_slice() else {
        panic!("expected a completed first turn")
    };
    assert_eq!(outcome.session_id, "native-hermes-exact");

    let mut follow_up = SessionProtocol::new_ready(
        config(json!({}), "follow-up", &outcome.session_id),
        HERMES_SESSION_DRIVER.driver_id,
    );
    let load = follow_up.session_request().unwrap();
    assert_eq!(load["method"], "session/load");
    assert_eq!(load["params"]["sessionId"], outcome.session_id);
    let prompt = sent_messages(follow_up.handle_message(json!({
        "jsonrpc":"2.0","id":SESSION_REQUEST_ID,"result":null
    })));
    assert_eq!(prompt[0]["method"], "session/prompt");
    assert_eq!(prompt[0]["params"]["sessionId"], outcome.session_id);
    for text in ["chunk-a", "-chunk-b"] {
        follow_up.handle_message(json!({
            "jsonrpc":"2.0","method":"session/update","params":{
                "sessionId":"native-hermes-exact","update":{
                    "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":text}
                }
            }
        }));
    }
    let completed = follow_up.handle_message(json!({
        "jsonrpc":"2.0","id":PROMPT_REQUEST_ID,"result":{"stopReason":"end_turn"}
    }));
    let [ProtocolEffect::Complete(resumed)] = completed.as_slice() else {
        panic!("expected a completed follow-up")
    };
    assert_eq!(resumed.session_id, outcome.session_id);
    assert_ne!(resumed.turn_id, outcome.turn_id);
    assert_eq!(resumed.output, "chunk-a-chunk-b");
}

#[test]
fn control_does_not_accept_unknown_sessions() {
    assert_eq!(
        crate::driver::cancel("unknown"),
        ControlDisposition::SessionUnavailable
    );
    assert_eq!(
        crate::driver::cleanup_session("unknown"),
        ControlDisposition::SessionUnavailable
    );
}
