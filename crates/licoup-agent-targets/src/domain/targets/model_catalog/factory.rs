use super::merge::merge_adapter_rows;
use super::*;
use a4aa_factory::models::{collect_cached_provider_models, collect_settings_models};

pub(super) const FACTORY_SETTINGS_SOURCE: &str = "factory-settings";
pub(super) const FACTORY_CACHE_SOURCE: &str = "factory-model-cache";

/// Collects the models Factory actually knows about on this host: the ones
/// the user configured in `~/.factory/settings.json` (session default,
/// per-provider choices, subagent and mission roles) plus the connected
/// provider model cache under `~/.factory/cache`. Nothing is invented — an
/// install with no configured or cached models yields an empty catalog.
///
/// Returns the explicitly configured session default model, when present.
pub(super) fn collect_factory_model_catalog(
    params: &Value,
    entries: &mut BTreeMap<String, ModelCatalogEntry>,
    sources: &mut BTreeSet<String>,
    diagnostics: &mut Vec<Value>,
) -> Option<String> {
    let home = home_dir_for_model_catalog(params)?;
    let mut default_model = None::<String>;
    let settings = home.join(".factory").join("settings.json");
    if crate::domain::targets::scan_paths::probe_exists_under_home(&settings, &home) {
        match fs::read_to_string(&settings)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        {
            Some(document) => {
                let catalog = collect_settings_models(&document);
                default_model = catalog.default_model;
                let added = merge_adapter_rows(entries, catalog.models, FACTORY_SETTINGS_SOURCE);
                sources.insert(FACTORY_SETTINGS_SOURCE.to_string());
                if added == 0 && default_model.is_none() {
                    diagnostics.push(json!({"source": FACTORY_SETTINGS_SOURCE, "status": "empty"}));
                }
            }
            None => diagnostics
                .push(json!({"source": FACTORY_SETTINGS_SOURCE, "status": "unparseable"})),
        }
    }
    let cache_root = home
        .join(".factory")
        .join("cache")
        .join("connected-model-provider-models");
    let mut cache_files = Vec::<PathBuf>::new();
    collect_json_model_catalog_files(&cache_root, &mut cache_files);
    for path in cache_files {
        if !crate::domain::targets::scan_paths::probe_exists_under_home(&path, &home) {
            continue;
        }
        let Some(document) = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        else {
            continue;
        };
        if merge_adapter_rows(
            entries,
            collect_cached_provider_models(&document),
            FACTORY_CACHE_SOURCE,
        ) > 0
        {
            sources.insert(FACTORY_CACHE_SOURCE.to_string());
        }
    }
    default_model
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_settings() -> Value {
        json!({
            "sessionDefaultSettings": {"model": "gemini-test-carbon", "reasoningEffort": "high"},
            "modelProviderChoices": {"gpt-test-astra": "custom:chatgpt/gpt-test-astra"},
            "compactionModel": "current-model",
            "missionOrchestratorModel": "gemini-test-carbon",
            "missionModelSettings": {
                "workerModel": "custom:chatgpt/gpt-test-sol",
                "validationWorkerModel": "gemini-test-hydrogen",
            },
            "subagentModelSettings": {
                "heavyModel": "custom:chatgpt/gpt-test-heavy",
                "mediumModel": "custom:chatgpt/gpt-test-sol",
                "lightModel": "custom:chatgpt/gpt-test-luna",
            },
        })
    }

    #[test]
    fn parses_settings_models_and_default() {
        let mut entries = BTreeMap::new();
        let catalog = collect_settings_models(&synthetic_settings());
        let default = catalog.default_model;
        merge_adapter_rows(&mut entries, catalog.models, FACTORY_SETTINGS_SOURCE);
        assert_eq!(default.as_deref(), Some("gemini-test-carbon"));
        let names = entries
            .values()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>();
        for expected in [
            "gemini-test-carbon",
            "gpt-test-astra",
            "gpt-test-sol",
            "gemini-test-hydrogen",
            "gpt-test-heavy",
            "gpt-test-luna",
        ] {
            assert!(names.contains(&expected), "missing {expected}");
        }
        assert!(!names.contains(&"current-model"));
        let sol = entries
            .values()
            .find(|entry| entry.name == "gpt-test-sol")
            .unwrap();
        assert_eq!(sol.provider_id.as_deref(), Some("chatgpt"));
    }

    #[test]
    fn parses_connected_provider_cache_rows() {
        let mut entries = BTreeMap::new();
        merge_adapter_rows(
            &mut entries,
            collect_cached_provider_models(&json!({
                "checkedAt": 1,
                "availableModels": {
                    "gemini-cache-one": {"id": "gemini-cache-one"},
                    "gemini-cache-two": {},
                },
            })),
            FACTORY_CACHE_SOURCE,
        );
        let names = entries
            .values()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"gemini-cache-one"));
        assert!(names.contains(&"gemini-cache-two"));
    }

    #[test]
    fn empty_factory_home_yields_no_invented_models() {
        let dir =
            std::env::temp_dir().join(format!("licoup-factory-home-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let mut entries = BTreeMap::new();
        let mut sources = BTreeSet::new();
        let mut diagnostics = Vec::new();
        let default = collect_factory_model_catalog(
            &json!({"homeDir": dir.display().to_string()}),
            &mut entries,
            &mut sources,
            &mut diagnostics,
        );
        assert_eq!(default, None);
        assert!(entries.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn collects_from_synthetic_factory_home() {
        let dir =
            std::env::temp_dir().join(format!("licoup-factory-home-{}", uuid::Uuid::new_v4()));
        let factory = dir.join(".factory");
        fs::create_dir_all(
            factory
                .join("cache")
                .join("connected-model-provider-models"),
        )
        .unwrap();
        fs::write(
            factory.join("settings.json"),
            synthetic_settings().to_string(),
        )
        .unwrap();
        fs::write(
            factory
                .join("cache")
                .join("connected-model-provider-models")
                .join("abc.json"),
            json!({"checkedAt": 1, "availableModels": {"gemini-cache-one": {}}}).to_string(),
        )
        .unwrap();
        let mut entries = BTreeMap::new();
        let mut sources = BTreeSet::new();
        let mut diagnostics = Vec::new();
        let default = collect_factory_model_catalog(
            &json!({"homeDir": dir.display().to_string()}),
            &mut entries,
            &mut sources,
            &mut diagnostics,
        );
        assert_eq!(default.as_deref(), Some("gemini-test-carbon"));
        assert!(sources.contains(FACTORY_SETTINGS_SOURCE));
        assert!(sources.contains(FACTORY_CACHE_SOURCE));
        assert!(
            entries
                .values()
                .any(|entry| entry.name == "gemini-cache-one")
        );
        // The picker row is provider-scoped but the configured default is
        // the exact native selector, not its unqualified model component.
        fs::write(
            factory.join("settings.json"),
            json!({"sessionDefaultSettings": {"model": "  custom:chatgpt/gpt-test-sol  "}})
                .to_string(),
        )
        .unwrap();
        entries.clear();
        let default = collect_factory_model_catalog(
            &json!({"homeDir": dir}),
            &mut entries,
            &mut sources,
            &mut diagnostics,
        );
        assert_eq!(default.as_deref(), Some("custom:chatgpt/gpt-test-sol"));
        assert!(entries.values().any(|entry| entry.name == "gpt-test-sol"
            && entry.provider_id.as_deref() == Some("chatgpt")
            && entry.sources.contains(FACTORY_SETTINGS_SOURCE)));
        fs::remove_dir_all(dir).unwrap();
    }
}
