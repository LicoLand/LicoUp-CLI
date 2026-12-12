use super::*;

#[test]
fn missing_executable_returns_static_start_failure() {
    let directory = temporary_directory();
    let executable = directory.join("definitely-missing");
    let config = config(json!({}), "hello", "");
    let identity = LaunchIdentity::new(executable.to_str().unwrap(), &config, Some(&directory));
    let (_sender, receiver) = mpsc::sync_channel(1);
    let command = crate::driver::launch::command(&identity);
    let failure = PersistentTransport::spawn(command, receiver, 1024).unwrap_err();
    assert_eq!(failure.code, "claude_code_start_failed");
    assert!(!failure.message.contains("definitely-missing"));
    fs::remove_dir(directory).unwrap();
}
