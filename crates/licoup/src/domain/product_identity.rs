use anyhow::{Context, Result, bail};
use semver::Version;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseTrack {
    Nightly,
    Stable,
}

impl ReleaseTrack {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nightly => "nightly",
            Self::Stable => "stable",
        }
    }

    pub fn running() -> Result<Self> {
        match option_env!("LICO_CLIENT_RELEASE_TRACK").unwrap_or("nightly") {
            "nightly" => Ok(Self::Nightly),
            "stable" => Ok(Self::Stable),
            _ => bail!("embedded client release track is invalid"),
        }
    }
}

pub fn running_product_version() -> Result<&'static str> {
    let value = option_env!("LICO_CLIENT_PRODUCT_VERSION").unwrap_or("0.0.1-alpha");
    Version::parse(value).context("embedded client product version is invalid")?;
    Ok(value)
}
