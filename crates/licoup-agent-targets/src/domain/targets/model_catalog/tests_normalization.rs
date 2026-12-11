use super::*;

#[test]
fn default_model_projection_reads_explicit_nested_native_state_only() {
    let document = json!({
        "env": {
            "ANTHROPIC_MODEL": "deepseek-v4-pro[1m]"
        },
        "profiles": {
            "review": {
                "selectedModel": "profile-only-model"
            }
        }
    });

    assert_eq!(
        default_model_name_from_config_document(&document).as_deref(),
        Some("deepseek-v4-pro[1m]")
    );
    assert_eq!(
        default_model_name_from_config_document(&json!({
            "profiles": {
                "review": {
                    "selectedModel": "profile-only-model"
                }
            }
        })),
        None
    );
}

#[test]
fn default_model_projection_reads_flagged_catalog_entry() {
    let document = json!({
        "themes": [
            {"name": "dark", "default": true}
        ],
        "models": [
            {"name": "model-a"},
            {"name": "model-b", "isDefault": true}
        ]
    });

    assert_eq!(
        default_model_name_from_config_document(&document).as_deref(),
        Some("model-b")
    );
}

#[test]
fn model_normalization_rejects_untrusted_names_and_canonicalizes_known_families() {
    assert_eq!(canonical_model_display_name("gpt-5.5-mini"), "GPT-5.5 Mini");
    assert_eq!(
        canonical_model_display_name("deepseek-v4-pro"),
        "DeepSeek V4 Pro"
    );
    assert!(sanitize_model_name("https://example.invalid/model").is_none());
    assert!(sanitize_model_name("$MODEL_FROM_ENV").is_none());
    assert!(sanitize_model_name("model-with-api_key").is_none());
}
