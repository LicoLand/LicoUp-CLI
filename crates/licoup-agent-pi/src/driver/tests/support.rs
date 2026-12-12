use super::*;

pub(super) fn absolute_test_cwd() -> PathBuf {
    std::env::current_dir().expect("test working directory")
}

pub(super) fn resume_config(
    prompt: &str,
    session_id: &str,
    session_path: PathBuf,
) -> ProtocolConfig {
    ProtocolConfig {
        prompt: prompt.to_string(),
        requested_session_id: session_id.to_string(),
        resume_session_path: Some(session_path),
        cwd: absolute_test_cwd().to_string_lossy().to_string(),
        model: None,
        model_provider: None,
        model_id: None,
        thinking_level: None,
        turn_id: "test-turn".to_string(),
    }
}

pub(super) fn temporary_directory(prefix: &str) -> PathBuf {
    let nonce = uuid::Uuid::new_v4().simple();
    let path = std::env::temp_dir().join(format!("{prefix}-{nonce}"));
    fs::create_dir_all(&path).unwrap();
    path
}
