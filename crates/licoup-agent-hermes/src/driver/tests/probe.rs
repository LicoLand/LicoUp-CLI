use crate::driver::probe::{ACP_CHECK_ARGS, ACP_VERSION_ARGS, capabilities_from_output};

#[test]
fn probe_uses_fixed_acp_commands_and_parses_only_public_stdout() {
    assert_eq!(ACP_CHECK_ARGS, ["acp", "--check"]);
    assert_eq!(ACP_VERSION_ARGS, ["acp", "--version"]);
    let result = capabilities_from_output(
        b"Hermes ACP check OK",
        Some(b"\n Hermes public-version \nignored"),
    );
    assert!(result.available);
    assert!(result.supported);
    assert_eq!(result.version.as_deref(), Some("Hermes public-version"));
    assert!(result.supports_streaming);
    assert!(result.supports_model_override);
    assert!(!result.supports_reasoning_override);
    let unsupported = capabilities_from_output(b"ACP check failed", None);
    assert!(!unsupported.supported);
    assert_eq!(unsupported.version, None);
    assert_eq!(
        unsupported.error_code,
        Some("hermes_acp_capability_missing")
    );
}
