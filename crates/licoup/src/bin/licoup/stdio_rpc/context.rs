use super::*;

pub(crate) fn execute_rpc_cli(
    args: Vec<String>,
    portable_data_dir: Option<PathBuf>,
) -> Result<licoup::ffi::commands::CliExecution> {
    let _portable_data_dir = PortableDataDirOverrideGuard::set(portable_data_dir);
    let args = licoup::ffi::commands::native_rpc::normalize(args)?;
    licoup::ffi::commands::execute_cli(args)
}

pub(crate) struct PortableDataDirOverrideGuard {
    previous: Option<PathBuf>,
    active: bool,
}

impl PortableDataDirOverrideGuard {
    /// A `None` path leaves any outer override untouched: the wire no longer
    /// carries a data-root selection, so the dispatch scopes that install this
    /// guard with `None` must not clear an ambient (test or launcher) root.
    pub(crate) fn set(path: Option<PathBuf>) -> Self {
        if let Some(path) = path {
            let previous =
                licoup_foundation::platform::paths::set_portable_data_dir_override(Some(path));
            Self {
                previous,
                active: true,
            }
        } else {
            Self {
                previous: None,
                active: false,
            }
        }
    }
}

impl Drop for PortableDataDirOverrideGuard {
    fn drop(&mut self) {
        if self.active {
            licoup_foundation::platform::paths::set_portable_data_dir_override(
                self.previous.take(),
            );
        }
    }
}
