use std::{
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

struct IsolatedHome(PathBuf);

impl Drop for IsolatedHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn version_flag_reports_the_package_version_without_opening_data_home() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after the Unix epoch")
        .as_nanos();
    let home = IsolatedHome(
        std::env::temp_dir().join(format!("licoup-version-{}-{nonce}", std::process::id())),
    );
    assert!(!home.0.exists(), "test data home must start absent");

    let output = Command::new(env!("CARGO_BIN_EXE_licoup"))
        .arg("--version")
        .env("LICOUP_HOME", &home.0)
        .output()
        .expect("packaged CLI binary must launch");

    assert!(
        output.status.success(),
        "version command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("licoup {}", env!("CARGO_PKG_VERSION"))
    );
    assert!(
        !home.0.exists(),
        "version command must not initialize its data home"
    );
}
