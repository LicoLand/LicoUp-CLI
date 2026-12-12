use super::*;

#[test]
fn facade_exports_the_stable_runtime_contract() {
    assert_eq!(RUNTIME_PROTOCOL, "openclaw-acp-stdio-jsonrpc");
    let result = crate::driver::execute_with_connection(
        "unused",
        None,
        || panic!("invalid requests must not access MCP registration"),
        &json!({}),
        "",
        "",
        None,
        10,
        Some(64),
        64,
    );
    assert!(!result.ok);
    assert_eq!(result.error.unwrap().code, "openclaw_empty_prompt");
    let _probe: fn(&str, u64, usize) -> crate::driver::CapabilityProbe = probe;
}
