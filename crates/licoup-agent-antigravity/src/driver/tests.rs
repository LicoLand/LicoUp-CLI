use super::*;
use serde_json::json;
use std::path::Path;

#[test]
fn capability_requires_both_print_and_conversation() {
    for help in ["--print", "--conversation", ""] {
        let probe = CapabilityProbe::official(true, true, help);
        assert!(!probe.supported && !probe.new_session && !probe.resume_session);
    }
    let probe = CapabilityProbe::official(true, true, "--print --conversation --model --effort");
    assert!(probe.supported && probe.new_session && probe.resume_session);
    assert!(probe.model && probe.reasoning_effort);
    assert!(!probe.interactive_approval_events);
}

#[test]
fn missing_executable_is_unavailable_and_never_supported() {
    let capability = probe("lico-antigravity-driver-definitely-not-installed", 50, 1024);
    assert!(!capability.available);
    assert!(!capability.supported);
    assert_eq!(
        capability.error_code,
        Some("antigravity_executable_unavailable")
    );
}

#[test]
fn private_instructions_fail_before_process_launch() {
    let result = execute(
        "definitely-not-a-real-antigravity",
        &json!({"privateInstructions":"private sentinel"}),
        "exact user prompt",
        "session-secret-sentinel",
        Some(std::env::temp_dir().as_path()),
        1_000,
        None,
        1_024,
    );
    assert_eq!(
        result.error.as_ref().map(|error| error.code),
        Some("antigravity_private_instructions_unsupported")
    );
}

#[test]
fn empty_prompt_fails_closed_without_echoing_secrets() {
    let prompt = "";
    let cwd = "/workspace/path-secret-sentinel";
    let session_id = "session-secret-sentinel";
    let result = execute(
        "missing-antigravity",
        &json!({}),
        prompt,
        session_id,
        Some(Path::new(cwd)),
        1_000,
        Some(1_024),
        1_024,
    );
    assert!(!result.ok);
    let message = result.error.unwrap().message;
    assert!(!message.contains(cwd));
    assert!(!message.contains(session_id));
}

#[cfg(unix)]
#[test]
fn authorize_missing_executable_is_a_typed_failure() {
    let result = authorize(Some("/definitely/missing/lico-antigravity-agy"));
    assert_eq!(result, Err("antigravity_authorize_unavailable"));
}
