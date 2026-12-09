use super::*;

#[test]
fn facade_exports_the_stable_runtime_contract() {
    assert_eq!(RUNTIME_PROTOCOL, "openclaw-acp-stdio-jsonrpc");
    type ExecuteTurn =
        fn(&str, &Value, &str, &str, Option<&Path>, u64, Option<usize>, usize) -> RunResult;
    let _execute: ExecuteTurn = execute;
    let _probe: fn(&str, u64, usize) -> crate::driver::CapabilityProbe = probe;
}
