use super::*;
use licoup::ffi::generated::client_state::{ClientStateGetRequest, ClientStateSetRequest};

pub(crate) enum StdioRpcLine {
    Eof,
    Request(Vec<u8>),
    TooLarge,
}

#[derive(Debug)]
pub(crate) enum StdioRpcMethod {
    Execute {
        args: Vec<String>,
        portable_data_dir: Option<PathBuf>,
    },
    RpcPing,
    RpcCancel {
        params: Value,
    },
    Conversation {
        operation: String,
        params: Value,
        portable_data_dir: Option<PathBuf>,
    },
    ClientConversation {
        params: Value,
        portable_data_dir: Option<PathBuf>,
    },
    StrategyExecute {
        params: Value,
        portable_data_dir: Option<PathBuf>,
    },
    Selection {
        request: SelectionRequest,
        portable_data_dir: Option<PathBuf>,
    },
    Catalog {
        operation: String,
        params: Value,
        portable_data_dir: Option<PathBuf>,
    },
    StateGet {
        request: ClientStateGetRequest,
        portable_data_dir: Option<PathBuf>,
    },
    StateSet {
        request: ClientStateSetRequest,
        portable_data_dir: Option<PathBuf>,
    },
    Shutdown {
        params: Value,
    },
    DataHomeRelocate {
        params: Value,
    },
    DataHomeStatus,
    DataHomeRecover {
        params: Value,
    },
    DataHomeCleanup {
        params: Value,
    },
    UpdateCommand {
        args: Vec<String>,
    },
    TargetsScan {
        params: Value,
    },
    TargetsAdd {
        params: Value,
    },
    GatewayCredentialsCreate {
        params: Value,
    },
    GatewayCredentialsUpdate {
        params: Value,
    },
}

/// A parsed JSON-RPC 2.0 request. `id` is the string form of the JSON-RPC id
/// (numbers are stringified). Empty string means notification (no response).
/// `workflow_id` is a legacy field kept for internal compatibility.
#[derive(Debug)]
pub(crate) struct StdioRpcRequest {
    pub(crate) id: String,
    pub(crate) workflow_id: String,
    pub(crate) method: StdioRpcMethod,
    /// The original JSON value of the request id, preserving its type for
    /// JSON-RPC 2.0 response encoding. `None` for notifications.
    pub(crate) json_id: Option<Value>,
    pub(crate) lane: StdioRpcFrameLane,
}

/// JSON-RPC 2.0 error codes.
pub(crate) const PARSE_ERROR: i64 = -32700;
pub(crate) const INVALID_REQUEST: i64 = -32600;
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const INVALID_PARAMS: i64 = -32602;
pub(crate) const APPLICATION_ERROR: i64 = -32000;

#[derive(Debug)]
pub(crate) struct StdioRpcRequestError {
    pub(crate) code: i64,
    pub(crate) message: String,
    pub(crate) data: Option<Value>,
    /// The original JSON value of the id for response encoding.
    pub(crate) json_id: Value,
}
