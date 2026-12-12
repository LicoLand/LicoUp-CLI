use licoup_agent_openclaw::gateway_acp::params::ProtocolConfig;
use licoup_agent_openclaw::parser::codec::{INITIALIZE_REQUEST_ID, SESSION_REQUEST_ID};
use licoup_agent_openclaw::parser::protocol::{OpenClawProtocol, ProtocolPhase};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

#[test]
fn fresh_openclaw_session_streams_chunks_with_bound_gateway_identity() {
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sink_target = Arc::clone(&captured);
    let _ = licoup_agent_openclaw::port::turn_event::install(super::turn_event_port());
    crate::platform::turn_event_emit::install_stream_sink(Box::new(move |event| {
        sink_target.lock().unwrap().push(event);
    }));
    let _sink = crate::platform::turn_event_emit::StreamSinkGuard;

    let cwd = std::env::current_dir().unwrap();
    let config =
        ProtocolConfig::from_params_without_local_mcp(&json!({}), "private prompt", "", Some(&cwd))
            .unwrap();
    assert!(config.native_session_key.is_none());
    let mut protocol = OpenClawProtocol::new(config);
    protocol.handle_message(json!({
        "jsonrpc":"2.0","id":INITIALIZE_REQUEST_ID,
        "result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}
    }));
    protocol.handle_message(json!({
        "jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":"protocol-session","update":{
                "sessionUpdate":"session_info_update","_meta":{"sessionKey":"agent:main:acp:native-session"}
            }
        }
    }));
    protocol.handle_message(json!({
        "jsonrpc":"2.0","id":SESSION_REQUEST_ID,"result":{"sessionId":"protocol-session"}
    }));
    assert_eq!(protocol.phase, ProtocolPhase::AwaitPrompt);
    assert!(captured.lock().unwrap().is_empty());
    protocol.handle_message(json!({
        "jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":"protocol-session","update":{
                "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"answer"}
            }
        }
    }));
    let events = captured.lock().unwrap();
    assert!(events.iter().any(
        |event| event["event"] == "agent.message.chunk" && event["payload"]["text"] == "answer"
    ));
    assert!(!protocol.config.turn_id.is_empty());
    for event in events.iter() {
        assert_eq!(event["sessionId"], "agent:main:acp:native-session");
        assert_eq!(event["turnId"], protocol.config.turn_id);
        assert!(event["event"].as_str().is_some_and(|kind| !kind.is_empty()));
    }
}
