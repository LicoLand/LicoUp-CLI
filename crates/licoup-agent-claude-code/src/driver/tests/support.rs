use super::*;

pub(super) fn absolute_test_cwd() -> PathBuf {
    std::env::current_dir().expect("test working directory")
}

pub(super) fn config(params: Value, prompt: &str, session_id: &str) -> DriverConfig {
    DriverConfig::from_params(
        &params,
        prompt,
        session_id,
        Some(absolute_test_cwd().as_path()),
    )
    .unwrap()
}

pub(super) fn temporary_directory() -> PathBuf {
    let path = std::env::temp_dir().join(format!("lico-transport-{}", uuid::Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(&path).unwrap();
    path
}
