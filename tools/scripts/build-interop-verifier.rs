#[path = "interop-fixture.rs"]
mod fixture;

use anyhow::Result;
use serde_json::json;

fn main() -> Result<()> {
    let repo = fixture::repo()?;
    let build = repo.join("build");
    std::fs::create_dir_all(&build)?;
    let scratch = tempfile::tempdir_in(&build)?;
    let output = tempfile::Builder::new()
        .prefix("interop-test-only-")
        .tempdir_in(build)?;
    fixture::build(&repo, scratch.path(), output.path(), false)?;
    let output = output.keep();
    println!(
        "{}",
        json!({"testOnly":true,"verifier":output.join(fixture::verifier_name()),"signers":output.join(fixture::KEY_FILE)})
    );
    Ok(())
}
