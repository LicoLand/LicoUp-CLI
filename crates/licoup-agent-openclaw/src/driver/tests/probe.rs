use super::*;
use crate::driver::probe::capabilities_from_output;

#[test]
fn capability_probe_reads_only_bounded_help_and_first_version_line() {
    let (help, truncated) =
        crate::driver::io::read_bounded(Cursor::new(b"ACP bridge backed by the Gateway"), 32);
    assert!(!truncated);
    let result = capabilities_from_output(&help, Some(b"\n OpenClaw test-version \nignored"));
    assert!(result.available);
    assert!(result.supported);
    assert_eq!(result.version.as_deref(), Some("OpenClaw test-version"));
    assert_eq!(result.error_code, None);
    let unsupported = capabilities_from_output(b"unrelated help", Some(b" \n"));
    assert!(!unsupported.supported);
    assert_eq!(unsupported.version, None);
    assert_eq!(
        unsupported.error_code,
        Some("openclaw_acp_capability_missing")
    );
    let (prefix, truncated) = crate::driver::io::read_bounded(Cursor::new(b"unrelated ACP"), 9);
    assert!(truncated);
    assert_eq!(prefix, b"unrelated");
}
