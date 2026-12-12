use super::*;

#[test]
fn capability_probe_requires_a_successful_command() {
    for (version, help) in [(true, true), (true, false), (false, true), (false, false)] {
        let capability = CapabilityProbe::official(version, help);
        assert_eq!(capability.available, version || help);
        assert_eq!(capability.version_command_ok, version);
        assert_eq!(capability.help_command_ok, help);
        assert!(capability.stdin_prompt);
        assert!(capability.structured_stream);
        assert!(!capability.interactive_approval_events);
    }
    let directory = temporary_directory();
    let missing = directory.join("missing");
    assert_eq!(
        probe(missing.to_str().unwrap(), 5000, 1024),
        CapabilityProbe::default()
    );
    fs::remove_dir(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn probe_rejects_truncated_command_output() {
    assert_eq!(
        probe("/bin/echo", 5000, 16 * 1024),
        CapabilityProbe::official(true, true)
    );
    assert_eq!(
        probe("/bin/echo", 5000, 1),
        CapabilityProbe::official(false, false)
    );
}
