use super::*;
use crate::registration::{ADAPTER_ID, DIALECT, FRAMING};
use licoup_agent_adapter_sdk::replay::RecordedFrame;
use serde_json::json;

#[test]
fn pre_binding_command_updates_do_not_interrupt_a_new_turn() {
    let mut replay = crate::replay::replay_arm(ADAPTER_ID).unwrap();
    let commands = json!({
        "jsonrpc":"2.0", "method":"session/update",
        "params":{"sessionId":"native-session","update":{
            "sessionUpdate":"available_commands_update",
            "availableCommands":[{"name":"compact","description":"Summarize conversation history"}]
        }}
    });
    let frames = [
        json!({"jsonrpc":"2.0","id":1,"result":{
            "protocolVersion":1,"agentCapabilities":{"loadSession":true}
        }}),
        commands.clone(),
        commands,
        json!({"jsonrpc":"2.0","id":2,"result":{
            "sessionId":"native-session","configOptions":[],
            "models":{"availableModels":[],"currentModelId":"gpt-5-mini"},
            "modes":{"availableModes":[],"currentModeId":"agent"}
        }}),
        json!({"jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":"native-session","update":{
                "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"answer"}
            }
        }}),
        json!({"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}),
    ];
    let effects: Vec<_> = frames
        .iter()
        .enumerate()
        .map(|(index, frame)| {
            replay
                .feed(&RecordedFrame {
                    index,
                    direction: "agent-to-client".to_owned(),
                    channel: FRAMING.to_owned(),
                    payload: frame.to_string(),
                })
                .unwrap()
        })
        .collect();
    assert_eq!(effects[0][0]["message"]["method"], "session/new");
    assert!(effects[1].is_empty() && effects[2].is_empty());
    assert_eq!(effects[3][0]["message"]["method"], "session/prompt");
    assert_eq!(
        effects[3][0]["message"]["params"]["sessionId"],
        "native-session"
    );
    let result = &effects[5][0];
    assert_eq!(result["effect"], "complete");
    assert_eq!(result["output"], "answer");
    assert_eq!(result["sessionId"], "native-session");
    assert_eq!(result["turnStatus"], "end_turn");
}

#[test]
fn canonical_acp_entrypoint_decodes_load_but_not_resume() {
    assert_eq!(
        driver().launch_args,
        &["--acp", "--stdio", "--no-auto-update"]
    );
    let frame = br#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}"#;
    let response = (DIALECT.initialize_response)(frame, 1).unwrap().unwrap();
    let probe = CapabilityProbe::from_initialize(&response);
    assert_eq!(probe.protocol_version, Some(1));
    assert!(probe.load_session);
    assert!(!probe.resume_session);
}

#[test]
fn driver_rejects_invalid_requests_before_launch_and_namespaces_errors() {
    let relative = Path::new("relative");
    let failure = capability_probe("unused", relative, 10, Some(64), 64).unwrap_err();
    assert_eq!(failure.code, "copilot_acp_working_directory_invalid");
    let result = execute(
        "unused",
        &json!({}),
        "private",
        "",
        Some(relative),
        10,
        Some(64),
        64,
    );
    assert!(!result.ok);
    assert_eq!(result.runtime_protocol, RUNTIME_PROTOCOL);
    assert_eq!(result.driver_id, DRIVER_ID);
    assert_eq!(result.error.unwrap().code, failure.code);
    assert_eq!(cancel(""), ControlDisposition::SessionUnavailable);
    assert_eq!(cancel("inactive-session"), ControlDisposition::NoActiveTurn);
}
