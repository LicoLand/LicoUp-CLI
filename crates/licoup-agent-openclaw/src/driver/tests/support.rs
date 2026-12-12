use super::*;

pub(super) fn absolute_test_cwd() -> PathBuf {
    std::env::current_dir().expect("test working directory")
}

pub(super) fn config(params: Value, prompt: &str, session_id: &str) -> ProtocolConfig {
    // Protocol fixtures do not exercise installation-backed MCP registration.
    ProtocolConfig::from_params_without_local_mcp(
        &params,
        prompt,
        session_id,
        Some(absolute_test_cwd().as_path()),
    )
    .unwrap()
}

pub(super) fn sent_messages(effects: Vec<ProtocolEffect>) -> Vec<Value> {
    effects
        .into_iter()
        .filter_map(|effect| match effect {
            ProtocolEffect::Send(message) => Some(message),
            ProtocolEffect::Complete(_) | ProtocolEffect::Fail(_) => None,
        })
        .collect()
}

pub(super) fn initialize(protocol: &mut OpenClawProtocol) -> Vec<ProtocolEffect> {
    protocol.handle_message(json!({
        "jsonrpc": "2.0",
        "id": INITIALIZE_REQUEST_ID,
        "result": {
            "protocolVersion": acp::PROTOCOL_VERSION,
            "agentCapabilities": {"loadSession": true, "sessionCapabilities": {"resume": {}}},
            "agentInfo": {"name": "openclaw-acp", "version": "test"}
        }
    }))
}

pub(super) fn validated_update(update: Value) -> acp::AcpSessionUpdate {
    acp::validate_session_update(
        &json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": "protocol-session", "update": update}
        }),
        Some("protocol-session"),
    )
    .unwrap()
}
