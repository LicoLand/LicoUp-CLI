use super::*;
use crate::driver::supervision::{
    MAX_POOLED_TRANSPORTS, ManagedTransport, bind_session, record_success, supervise,
};
use std::process::Stdio;
use std::sync::{Mutex, MutexGuard};
#[cfg(unix)]
use std::time::Duration;

struct Registry {
    directory: PathBuf,
    _guard: MutexGuard<'static, ()>,
}

impl Registry {
    fn new() -> Self {
        static LOCK: Mutex<()> = Mutex::new(());
        let guard = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self {
            directory: temporary_directory(),
            _guard: guard,
        }
    }

    fn start(&self, mut command: Command) -> Result<Arc<ManagedTransport>, ProtocolFailure> {
        command
            .env_clear()
            .env("LICOUP_HOME", &self.directory)
            .current_dir(&self.directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let identity = LaunchIdentity::new(
            command.get_program().to_str().unwrap(),
            &config(json!({}), "unused", ""),
            Some(&self.directory),
        );
        supervise(identity, command, 1024)
    }

    fn idle(&self, session: &str) -> Arc<ManagedTransport> {
        #[cfg(unix)]
        let command = Command::new("/bin/cat");
        #[cfg(not(unix))]
        let command = Command::new("more.com");
        let managed = self.start(command).unwrap();
        bind_session(&managed, session).unwrap();
        managed
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        let _ = clear_all_for_test();
        let _ = fs::remove_dir(&self.directory);
    }
}

#[test]
fn unknown_session_never_spawns_or_accepts_control() {
    let session = "claude-code-test-session-that-is-not-registered";
    assert!(!has_live_session(session));
    assert_eq!(cancel(session), ControlDisposition::SessionUnavailable);
    assert_eq!(
        steer(session, "guidance"),
        ControlDisposition::SessionUnavailable
    );
    assert_eq!(
        cleanup_session(session),
        ControlDisposition::SessionUnavailable
    );
}

#[cfg(unix)]
#[test]
fn cleanup_detaches_before_wait_and_acknowledges_after_tree_and_io_exit() {
    let registry = Registry::new();
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "/bin/sleep 30 & echo $!; wait"]);
    let managed = registry.start(command).unwrap();
    let session = "cleanup-tree";
    bind_session(&managed, session).unwrap();
    let transport_gate = managed.transport.lock().unwrap();
    let TransportEvent::Line(line) = transport_gate
        .receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
    else {
        panic!("missing descendant pid");
    };
    let pid = std::str::from_utf8(&line)
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    let alive = || {
        Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    assert!(alive());
    let cleanup = thread::spawn(move || cleanup_session(session));
    assert!(managed.lifecycle.wait_until_closing(Duration::from_secs(1)));
    assert!(managed.lifecycle.is_closing());
    assert!(!has_live_session(session));
    assert!(lookup_session_transport(session).is_none());
    assert!(!cleanup.is_finished());
    drop(transport_gate);
    assert_eq!(cleanup.join().unwrap(), ControlDisposition::Accepted);
    assert!(managed.lifecycle.wait_until_closed(Duration::from_secs(1)));
    assert!(matches!(
        managed.transport.lock().unwrap().receiver.try_recv(),
        Ok(TransportEvent::StdoutClosed)
    ));
    assert!(!alive());
    assert!(!has_live_session(session));
}

#[test]
fn cleanup_propagates_a_poisoned_transport_shutdown_failure() {
    let registry = Registry::new();
    let managed = registry.idle("poisoned");
    let poisoned = Arc::clone(&managed);
    assert!(
        thread::spawn(move || {
            let _guard = poisoned.transport.lock().unwrap();
            panic!("synthetic transport-lock failure");
        })
        .join()
        .is_err()
    );
    assert_eq!(
        cleanup_session("poisoned"),
        ControlDisposition::TransportUnavailable
    );
    assert!(!has_live_session("poisoned"));
}

#[test]
fn test_cleanup_clears_the_exact_registry_and_is_idempotent() {
    let registry = Registry::new();
    let first = registry.idle("first");
    assert!(has_live_session("first"));
    assert_eq!(clear_all_for_test(), ControlDisposition::Accepted);
    assert!(first.lifecycle.is_closed());
    assert!(!has_live_session("first"));
    assert_eq!(clear_all_for_test(), ControlDisposition::Accepted);
    let replacement = registry.idle("first");
    assert_ne!(first.id, replacement.id);
    assert!(has_live_session("first"));
    assert_eq!(clear_all_for_test(), ControlDisposition::Accepted);
    assert!(!has_live_session("first"));
}

#[test]
fn bounded_pool_rejects_overflow_then_exact_cleanup_reclaims_one_slot() {
    let registry = Registry::new();
    let mut sessions = Vec::new();
    for index in 0..MAX_POOLED_TRANSPORTS {
        let session = format!("capacity-{index}");
        registry.idle(&session);
        sessions.push(session);
    }
    let overflow = registry
        .start(Command::new(registry.directory.join("missing")))
        .unwrap_err();
    assert_eq!(overflow.code, "claude_code_transport_capacity");
    let reclaimed = sessions.remove(3);
    assert_eq!(cleanup_session(&reclaimed), ControlDisposition::Accepted);
    assert!(!has_live_session(&reclaimed));
    registry.idle("replacement");
    assert!(sessions.iter().all(|session| has_live_session(session)));
    assert_eq!(clear_all_for_test(), ControlDisposition::Accepted);
    assert!(sessions.iter().all(|session| !has_live_session(session)));
    assert!(!has_live_session("replacement"));
}

#[test]
fn history_is_bound_to_the_exact_session_and_cleared_on_release() {
    let registry = Registry::new();
    let session = "history";
    let managed = registry.idle(session);
    assert_eq!(cancel(session), ControlDisposition::NoActiveTurn);
    assert_eq!(steer(session, "guidance"), ControlDisposition::NoActiveTurn);
    assert_eq!(
        bind_session(&managed, "other").unwrap_err().code,
        "claude_code_session_mismatch"
    );
    let evidence = json!({"kind":"processing", "evidenceKind":"tool"});
    record_success(&managed, "one", "first", vec![evidence.clone()], "reply");
    record_success(&managed, "two", "second", vec![], "多字节");
    let transcript = history(session, None, 50).unwrap();
    assert_eq!(
        transcript,
        json!({
            "continuityScope": "process-local",
            "nativeSessionId": session,
            "turnCount": 2,
            "byteCount": "reply多字节".len(),
            "turns": [
                {"turnId":"one", "prompt":"first", "events":[evidence], "output":"reply"},
                {"turnId":"two", "prompt":"second", "events":[], "output":"多字节"}
            ],
            "nextBefore": null,
            "hasMore": false
        })
    );
    let latest = history(session, None, 1).unwrap();
    assert_eq!(latest["turns"], json!([transcript["turns"][1]]));
    assert_eq!(latest["nextBefore"], 1);
    assert_eq!(latest["hasMore"], true);
    let earlier = history(session, Some(1), 1).unwrap();
    assert_eq!(earlier["turns"], json!([transcript["turns"][0]]));
    assert!(earlier["nextBefore"].is_null());
    assert_eq!(earlier["hasMore"], false);
    assert!(history("other", None, 50).is_none());
    assert_eq!(cleanup_session(session), ControlDisposition::Accepted);
    assert!(history(session, None, 50).is_none());
    registry.idle(session);
    assert_eq!(history(session, None, 50).unwrap()["turnCount"], 0);
}
