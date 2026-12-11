use super::super::kilo::collect_kilo_model_catalog_from_cli_output;
use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn kilo_cli_output_preserves_every_provider_qualified_selector() {
    let mut entries = BTreeMap::<String, ModelCatalogEntry>::new();
    let added = collect_kilo_model_catalog_from_cli_output(
        "kilo/kilo-auto/free\nanthropic/claude-opus-4-6\nopenai/gpt-5.5\nignored log line\n",
        "kilo-cli:models",
        &mut entries,
    );

    assert_eq!(added, 3);
    let names = entries
        .values()
        .map(|entry| entry.name.as_str())
        .collect::<Vec<_>>();
    assert!(names.contains(&"kilo/kilo-auto/free"));
    assert!(names.contains(&"anthropic/claude-opus-4-6"));
    assert!(names.contains(&"openai/gpt-5.5"));
    assert_eq!(
        entries
            .values()
            .find(|entry| entry.name == "openai/gpt-5.5")
            .and_then(|entry| entry.provider_id.as_deref()),
        Some("openai")
    );
}

#[cfg(unix)]
#[test]
fn kilo_selected_catalog_uses_full_cli_output_and_user_shell_environment() {
    let home = temp_test_dir("kilo-cli-model-catalog");
    let executable = home.join("kilo");
    fs::write(
        &executable,
        r#"#!/bin/sh
if [ "$LICO_TEST_SHELL_SNAPSHOT_MARKER" != "shell-snapshot-env" ]; then
exit 1
fi
printf 'kilo/kilo-auto/free\nanthropic/claude-opus-4-6\nopenai/gpt-5.5\n'
"#,
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    // The lookup child observes the user shell snapshot; pin it so the
    // marker channel is explicit instead of ambient process inheritance.
    let _pin = crate::platform::user_shell_environment::pin_process_env_snapshot_for_testing(&[(
        "LICO_TEST_SHELL_SNAPSHOT_MARKER",
        "shell-snapshot-env",
    )]);
    let catalog = super::super::model_catalog_for_target(
        &fixture(),
        "kilo-code",
        None,
        &json!({
            "homeDir": display_path(home),
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "kiloCliPath": display_path(executable),
        }),
    );
    let names = catalog["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 3);
    assert!(names.contains(&"kilo/kilo-auto/free"));
    assert!(names.contains(&"anthropic/claude-opus-4-6"));
    assert!(names.contains(&"openai/gpt-5.5"));
    assert_eq!(catalog["sources"], json!(["kilo-cli"]));
}

#[test]
fn kilo_model_catalog_reads_vscode_state_and_local_db() {
    let home = temp_test_dir("kilo-model-catalog");
    let vscode_root = match std::env::consts::OS {
        "windows" => default_app_data_dir(&home).join("Code"),
        "macos" => home
            .join("Library")
            .join("Application Support")
            .join("Code"),
        _ => home.join(".config").join("Code"),
    };
    let vscode_state = vscode_root
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    fs::create_dir_all(vscode_state.parent().unwrap()).unwrap();
    let connection = Connection::open(&vscode_state).unwrap();
    connection
        .execute(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
            (
                "kilocode.kilo-code",
                json!({
                    "recentModels": [
                        {
                            "providerID": "kilo",
                            "modelID": "anthropic/claude-opus-4.6",
                            "variant": "max"
                        }
                    ],
                    "favoriteModels": [
                        {
                            "providerID": "kilo",
                            "modelID": "~anthropic/claude-opus-latest"
                        }
                    ],
                    "variantSelections": {
                        "agent/code/kilo/anthropic/claude-opus-4.6": "low"
                    }
                })
                .to_string(),
            ),
        )
        .unwrap();
    drop(connection);

    let kilo_db = home
        .join(".local")
        .join("share")
        .join("kilo")
        .join("kilo.db");
    fs::create_dir_all(kilo_db.parent().unwrap()).unwrap();
    let connection = Connection::open(&kilo_db).unwrap();
    connection
        .execute(
            "CREATE TABLE session_message (type TEXT, time_created INTEGER, data TEXT)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO session_message (type, time_created, data) VALUES (?1, ?2, ?3)",
            (
                "model-switched",
                1_i64,
                json!({
                    "model": {
                        "providerID": "kilo",
                        "id": "deepseek/deepseek-v4",
                        "variant": "default"
                    }
                })
                .to_string(),
            ),
        )
        .unwrap();
    drop(connection);

    let catalog = model_catalog_for_target(
        &fixture(),
        "kilo-code",
        None,
        &json!({
            "homeDir": display_path(home),
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "disableKiloCliModelLookup": true,
        }),
    );
    let models = catalog["models"].as_array().unwrap();
    assert!(models.iter().any(|model| {
        model["name"] == "kilo/anthropic/claude-opus-4.6"
            && model["providerId"] == "kilo"
            && model["reasoningEfforts"]
                .as_array()
                .unwrap()
                .contains(&json!("max"))
            && model["reasoningEfforts"]
                .as_array()
                .unwrap()
                .contains(&json!("low"))
    }));
    assert!(models.iter().any(
        |model| model["name"] == "kilo/~anthropic/claude-opus-latest"
            && model["providerId"] == "kilo"
    ));
    assert!(
        models
            .iter()
            .any(|model| model["name"] == "kilo/deepseek/deepseek-v4"
                && model["providerId"] == "kilo")
    );
}

#[test]
fn kilo_model_catalog_excludes_session_identities() {
    let home = temp_test_dir("kilo-session-identities");
    let vscode_root = match std::env::consts::OS {
        "windows" => default_app_data_dir(&home).join("Code"),
        "macos" => home
            .join("Library")
            .join("Application Support")
            .join("Code"),
        _ => home.join(".config").join("Code"),
    };
    let vscode_state = vscode_root
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    fs::create_dir_all(vscode_state.parent().unwrap()).unwrap();
    let connection = Connection::open(&vscode_state).unwrap();
    connection
        .execute(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
            (
                "kilocode.kilo-code",
                json!({
                    "recentModels": [
                        {
                            "providerID": "kilo",
                            "modelID": "anthropic/claude-sonnet-4.6"
                        },
                        {
                            "id": "session/ses_01fakekilosessionid"
                        }
                    ],
                    "variantSelections": {
                        "session/ses_01anotherfakeid": "max",
                        "agent/code/kilo/anthropic/claude-sonnet-4.6": "low"
                    }
                })
                .to_string(),
            ),
        )
        .unwrap();
    drop(connection);

    let kilo_db = home
        .join(".local")
        .join("share")
        .join("kilo")
        .join("kilo.db");
    fs::create_dir_all(kilo_db.parent().unwrap()).unwrap();
    let connection = Connection::open(&kilo_db).unwrap();
    connection
        .execute(
            "CREATE TABLE session (model TEXT, time_updated INTEGER)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO session (model, time_updated) VALUES (?1, ?2)",
            ("session/ses_01storedsession", 1_i64),
        )
        .unwrap();
    drop(connection);

    let catalog = model_catalog_for_target(
        &fixture(),
        "kilo-code",
        None,
        &json!({
            "homeDir": display_path(home),
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "disableKiloCliModelLookup": true,
        }),
    );
    let names = catalog["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(names.contains(&"kilo/anthropic/claude-sonnet-4.6"));
    assert!(
        !names
            .iter()
            .any(|name| name.contains("session/") || name.contains("ses_")),
        "session identities leaked into Kilo models: {names:?}"
    );
}

#[test]
fn kilo_unused_agent_catalog_skips_other_app_vscode_state() {
    let home = temp_test_dir("kilo-unused-vscode");
    let vscode_root = match std::env::consts::OS {
        "windows" => default_app_data_dir(&home).join("Code"),
        "macos" => home
            .join("Library")
            .join("Application Support")
            .join("Code"),
        _ => home.join(".config").join("Code"),
    };
    let vscode_state = vscode_root
        .join("User")
        .join("globalStorage")
        .join("state.vscdb");
    fs::create_dir_all(vscode_state.parent().unwrap()).unwrap();
    let connection = Connection::open(&vscode_state).unwrap();
    connection
        .execute(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
            (
                "kilocode.kilo-code",
                json!({
                    "recentModels": [
                        {
                            "providerID": "kilo",
                            "modelID": "anthropic/claude-opus-4.6"
                        }
                    ]
                })
                .to_string(),
            ),
        )
        .unwrap();
    drop(connection);

    let unused = model_catalog_for_target(
        &fixture(),
        "kilo-code",
        None,
        &json!({
            "homeDir": display_path(home.clone()),
            "includeHistoryModelCatalog": false,
        }),
    );
    let selected = model_catalog_for_target(
        &fixture(),
        "kilo-code",
        None,
        &json!({
            "homeDir": display_path(home),
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "disableKiloCliModelLookup": true,
        }),
    );
    let unused_names = unused["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|model| model["name"].as_str())
        .collect::<Vec<_>>();
    let selected_names = selected["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|model| model["name"].as_str())
        .collect::<Vec<_>>();
    let unused_has_vscode = unused_names.contains(&"kilo/anthropic/claude-opus-4.6");
    assert!(selected_names.contains(&"kilo/anthropic/claude-opus-4.6"));
    if cfg!(target_os = "macos") {
        assert!(
            !unused_has_vscode,
            "unused-agent Kilo catalog must not stat VS Code Application Support"
        );
    }
    assert!(
        selected["sources"]
            .as_array()
            .unwrap()
            .contains(&json!("kilo-vscode-state"))
    );
}
