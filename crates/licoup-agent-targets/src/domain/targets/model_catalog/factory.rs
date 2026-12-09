use super::*;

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
                let before = entries.len();
                collect_factory_settings_models(&document, entries, &mut default_model);
                sources.insert(FACTORY_SETTINGS_SOURCE.to_string());
                if entries.len() == before && default_model.is_none() {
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
        let before = entries.len();
        collect_factory_cached_models(&document, entries);
        if entries.len() > before {
            sources.insert(FACTORY_CACHE_SOURCE.to_string());
        }
    }
    default_model
}

/// One configured Factory model reference. `custom:<provider>/<model>` rows
/// name the provider explicitly; bare ids are provider-neutral.
fn add_factory_model(entries: &mut BTreeMap<String, ModelCatalogEntry>, raw: &str, source: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "current-model" {
        return;
    }
    let reference = trimmed.strip_prefix("custom:").unwrap_or(trimmed);
    let (provider_id, name) = match reference.split_once('/') {
        Some((provider, model)) if !provider.trim().is_empty() && !model.trim().is_empty() => {
            (Some(provider.trim()), model.trim())
        }
        _ => (None, reference),
    };
    add_model_catalog_entry_with_provider(
        entries,
        name,
        None,
        provider_id,
        None,
        source,
        BTreeSet::new(),
    );
}

fn collect_factory_settings_models(
    document: &Value,
    entries: &mut BTreeMap<String, ModelCatalogEntry>,
    default_model: &mut Option<String>,
) {
    let configured_default = document
        .get("sessionDefaultSettings")
        .and_then(|settings| settings.get("model"))
        .and_then(Value::as_str)
        .and_then(sanitize_model_name);
    if let Some(default) = configured_default {
        add_factory_model(entries, &default.clone(), FACTORY_SETTINGS_SOURCE);
        if default_model.is_none() {
            *default_model = Some(default);
        }
    }
    if let Some(choices) = document
        .get("modelProviderChoices")
        .and_then(Value::as_object)
    {
        for (key, value) in choices {
            add_factory_model(entries, key, FACTORY_SETTINGS_SOURCE);
            if let Some(reference) = value.as_str() {
                add_factory_model(entries, reference, FACTORY_SETTINGS_SOURCE);
            }
        }
    }
    for key in ["missionOrchestratorModel"] {
        if let Some(model) = document.get(key).and_then(Value::as_str) {
            add_factory_model(entries, model, FACTORY_SETTINGS_SOURCE);
        }
    }
    for (section, keys) in [
        (
            "missionModelSettings",
            ["workerModel", "validationWorkerModel"].as_slice(),
        ),
        (
            "subagentModelSettings",
            ["heavyModel", "mediumModel", "lightModel"].as_slice(),
        ),
    ] {
        let Some(settings) = document.get(section) else {
            continue;
        };
        for key in keys {
            if let Some(model) = settings.get(key).and_then(Value::as_str) {
                add_factory_model(entries, model, FACTORY_SETTINGS_SOURCE);
            }
        }
    }
}

/// The connected-provider cache rows. The cache schema evolves with Factory;
/// both the object map (`{"<id>": {...}}`) and the array-of-object forms are
/// read defensively so a shape change degrades to fewer rows rather than a
/// parse failure.
fn collect_factory_cached_models(
    document: &Value,
    entries: &mut BTreeMap<String, ModelCatalogEntry>,
) {
    let Some(available) = document.get("availableModels") else {
        return;
    };
    match available {
        Value::Object(map) => {
            for (id, row) in map {
                add_factory_model(entries, id, FACTORY_CACHE_SOURCE);
                for key in ["id", "model", "name"] {
                    if let Some(model) = row.get(key).and_then(Value::as_str) {
                        add_factory_model(entries, model, FACTORY_CACHE_SOURCE);
                    }
                }
            }
        }
        Value::Array(rows) => {
            for row in rows {
                for key in ["id", "model", "name"] {
                    if let Some(model) = row.get(key).and_then(Value::as_str) {
                        add_factory_model(entries, model, FACTORY_CACHE_SOURCE);
                    }
                }
            }
        }
        _ => {}
    }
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
        let mut default = None;
        collect_factory_settings_models(&synthetic_settings(), &mut entries, &mut default);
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
        collect_factory_cached_models(
            &json!({
                "checkedAt": 1,
                "availableModels": {
                    "gemini-cache-one": {"id": "gemini-cache-one"},
                    "gemini-cache-two": {},
                },
            }),
            &mut entries,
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
        fs::remove_dir_all(dir).unwrap();
    }
}
