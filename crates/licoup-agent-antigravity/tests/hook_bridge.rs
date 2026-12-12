#![cfg(unix)]

use licoup_agent_antigravity::driver::{
    hook_bridge_status, install_hook_bridge, uninstall_hook_bridge_report,
};
use serde_json::{Value, json};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn hook_lifecycle_uses_the_packaged_receipt_program() {
    // Isolate the config override in a child instead of changing the test runner's environment.
    if std::env::var_os("LICO_TEST_HOOK_CHILD").is_none() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("licoup-hook-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .env("LICO_TEST_HOOK_CHILD", "1")
            .env("LICO_ANTIGRAVITY_GEMINI_CONFIG_DIR", dir.join("config"))
            .status();
        fs::remove_dir_all(dir).unwrap();
        assert!(status.unwrap().success());
        return;
    }
    let dir =
        std::path::PathBuf::from(std::env::var_os("LICO_ANTIGRAVITY_GEMINI_CONFIG_DIR").unwrap());
    assert!(dir.starts_with(std::env::temp_dir()));
    fs::create_dir(&dir).unwrap();
    let hooks = dir.join("hooks.json");
    let other = json!({"enabled": true, "Stop": []});
    fs::write(&hooks, json!({"user-hook": other}).to_string()).unwrap();
    let legacy = dir.join("lico-up-antigravity");
    fs::create_dir(&legacy).unwrap();
    let retired = legacy.join("session-receipt-hook.sh");
    fs::write(&retired, "").unwrap();
    fs::write(legacy.join("notes"), "keep").unwrap();

    assert_eq!(hook_bridge_status()["installed"], false);
    let status = install_hook_bridge().unwrap();
    assert_eq!(status["installed"], true);
    assert_eq!(status["hookRegistered"], true);
    let root: Value = serde_json::from_slice(&fs::read(&hooks).unwrap()).unwrap();
    let namespace = &root["lico-up-antigravity-session"];
    assert!(namespace.get("SessionStart").is_none());
    let command = &namespace["Stop"][0]["command"];
    let binary = env!("CARGO_BIN_EXE_lico-agent-antigravity");
    assert_eq!(
        command,
        &format!("'{}' receipt", binary.replace('\'', r"'\''"))
    );
    assert_eq!(command, &status["hookCommand"]);
    assert!(!retired.exists());
    assert_eq!(fs::read_to_string(legacy.join("notes")).unwrap(), "keep");

    assert_eq!(
        uninstall_hook_bridge_report().unwrap()["hookRegistered"],
        false
    );
    let remaining: Value = serde_json::from_slice(&fs::read(hooks).unwrap()).unwrap();
    assert_eq!(remaining, json!({"user-hook": other}));
}
