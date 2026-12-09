use super::super::*;
use licoup::ffi::generated::client_state::{
    ClientStateFailure, ClientStateFailureCode, ClientStateGetRequest, ClientStateSetRequest,
};

pub(super) fn get<W: Write>(
    writer: &Arc<StdioRpcWriter<W>>,
    lane: StdioRpcFrameLane,
    request_id: &str,
    workflow_id: &str,
    json_id: &Option<Value>,
    state_request: ClientStateGetRequest,
    portable_data_dir: Option<PathBuf>,
) -> Result<()> {
    let execution = catch_unwind(AssertUnwindSafe(|| {
        let _guard = PortableDataDirOverrideGuard::set(portable_data_dir);
        licoup::platform::client_state::state_get(state_request)
    }));
    write_result(writer, lane, request_id, workflow_id, json_id, execution)
}

pub(super) fn set<W: Write>(
    writer: &Arc<StdioRpcWriter<W>>,
    lane: StdioRpcFrameLane,
    request_id: &str,
    workflow_id: &str,
    json_id: &Option<Value>,
    state_request: ClientStateSetRequest,
    portable_data_dir: Option<PathBuf>,
) -> Result<()> {
    let execution = catch_unwind(AssertUnwindSafe(|| {
        let _guard = PortableDataDirOverrideGuard::set(portable_data_dir);
        licoup::platform::client_state::state_set(state_request)
    }));
    write_result(writer, lane, request_id, workflow_id, json_id, execution)
}

fn write_result<W: Write, T: serde::Serialize>(
    writer: &Arc<StdioRpcWriter<W>>,
    lane: StdioRpcFrameLane,
    request_id: &str,
    workflow_id: &str,
    json_id: &Option<Value>,
    execution: std::thread::Result<std::result::Result<T, anyhow::Error>>,
) -> Result<()> {
    let _ = (request_id, workflow_id);
    let target = writer.lane_target(lane);
    match execution {
        Ok(Ok(result)) => {
            if let Some(id) = json_id {
                write_rpc_success(target, id, serde_json::to_value(result)?)?;
            }
            Ok(())
        }
        Ok(Err(_)) | Err(_) => {
            if let Some(id) = json_id {
                write_rpc_client_error(
                    target,
                    id,
                    &stdio_rpc_state_failure(ClientStateFailure::new(
                        ClientStateFailureCode::StateOperationFailed,
                    )),
                )?;
            }
            Ok(())
        }
    }
}
