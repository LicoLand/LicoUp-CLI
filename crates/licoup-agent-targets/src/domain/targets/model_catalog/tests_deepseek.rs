use super::super::deepseek::SOURCE;
use super::*;

#[test]
fn disabled_lookup_does_not_publish_an_installed_catalogue() {
    let catalog = model_catalog_for_target(
        &fixture(),
        "deepseek-harness",
        None,
        &json!({ "enableAgentCliModelLookup": false }),
    );
    assert!(catalog["models"].as_array().unwrap().is_empty());
    assert!(
        catalog["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| { item["source"] == SOURCE && item["status"] == "disabled" })
    );
}

// The catalogue is the adapter package's own data, so reading it starts no
// process, resolves nothing on disk and needs no installed Harness — which
// is exactly what this test asserts by passing no paths at all.
#[test]
fn installed_catalog_preserves_native_ids_provider_and_supported_efforts() {
    let catalog = model_catalog_for_target(
        &fixture(),
        "deepseek-harness",
        None,
        &json!({ "enableAgentCliModelLookup": true }),
    );
    let models = catalog["models"].as_array().unwrap();
    assert_eq!(models.len(), 2, "the provider advertises two advisory rows");
    let flash = models
        .iter()
        .find(|model| model["name"] == "deepseek-flash")
        .unwrap();
    assert_eq!(flash["displayName"], "DeepSeek V41 Flash");
    assert_eq!(flash["providerId"], "deepseek-official");
    assert_eq!(flash["provider"], "DeepSeek");
    assert_eq!(
        flash["reasoningEfforts"],
        json!(["off"]),
        "the provider advertises this row as not reasoning"
    );
    let pro = models
        .iter()
        .find(|model| model["name"] == "deepseek-v4-pro")
        .unwrap();
    assert_eq!(pro["displayName"], "DeepSeek V4 Pro");
    assert_eq!(
        pro["reasoningEfforts"],
        json!(["off", "low", "high", "max"]),
        "the reasoning row advertises the provider's own efforts"
    );
    assert!(
        catalog["sources"]
            .as_array()
            .unwrap()
            .contains(&json!(SOURCE))
    );
    assert_eq!(catalog["defaultModel"], "");
}

// A harness path is still a scan fact: naming one that cannot execute does
// not make the catalogue disappear, because the catalogue is data.
#[test]
fn a_named_but_unextractable_harness_still_answers_its_own_catalogue() {
    let catalog = model_catalog_for_target(
        &fixture(),
        "deepseek-harness",
        None,
        &json!({
            "enableAgentCliModelLookup": true,
            "deepseekHarnessCliPath": "not-a-real-harness",
            "deepseekHarnessNodePath": "not-a-real-node",
        }),
    );
    assert_eq!(catalog["models"].as_array().unwrap().len(), 2);
    assert!(
        catalog["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["status"] != "execution-denied"),
        "no process is started, so nothing can be denied execution"
    );
}
