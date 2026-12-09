//! Stable composition root for bounded native-agent SQLite history parsing.

pub(super) mod codec;
pub(in crate::domain::conversation::history) use codec::open_read_only_connection;
mod composition;
mod cursor;
mod cursor_projection;
mod fallback;

pub(crate) use composition::{
    CopilotChatSessionsReadError, copilot_chat_sessions_document, parse_sqlite_sessions,
};
pub(crate) use cursor::cursor_composer_catalog;

#[cfg(test)]
mod tests;
