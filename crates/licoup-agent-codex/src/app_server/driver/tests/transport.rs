use super::support::{config, failed_effect, initialize, open_thread, start_turn};
use crate::parser::{CodexEffect, CodexParser, interrupt_request, steer_request};
use serde_json::json;

#[test]
fn control_responses_preserve_the_active_turn_until_interrupted() {
    let mut parser = CodexParser::new(config(json!({}), "hello", ""));
    initialize(&mut parser);
    open_thread(&mut parser);
    start_turn(&mut parser);

    let (thread, turn) = parser.active_turn_binding().unwrap();
    let (steer_id, steer) = steer_request(thread, turn, "guidance");
    assert!(steer_id.starts_with("lico-steer-"));
    assert_eq!(steer["id"], steer_id);
    assert_eq!(steer["method"], "turn/steer");
    assert_eq!(
        steer["params"],
        json!({
            "threadId":"thread-1", "expectedTurnId":"turn-1",
            "input":[{"type":"text","text":"guidance"}]
        })
    );
    let effects = parser
        .parse_line(br#"{"id":"lico-steer-1","result":{}}"#)
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [CodexEffect::SteerResponse { request_id, accepted: true }] if request_id == "lico-steer-1")
    );

    let (thread, turn) = parser.active_turn_binding().unwrap();
    let (interrupt_id, interrupt) = interrupt_request(thread, turn);
    assert!(interrupt_id.starts_with("lico-interrupt-"));
    assert_eq!(interrupt["id"], interrupt_id);
    assert_eq!(interrupt["method"], "turn/interrupt");
    assert_eq!(
        interrupt["params"],
        json!({"threadId":"thread-1", "turnId":"turn-1"})
    );
    let effects = parser
        .parse_line(br#"{"id":"lico-interrupt-2","result":{}}"#)
        .unwrap();
    assert!(
        matches!(effects.as_slice(), [CodexEffect::SteerResponse { request_id, accepted: true }] if request_id == "lico-interrupt-2")
    );
    let failure = failed_effect(parser.handle_message(json!({
        "method":"turn/completed", "params":{"threadId":"thread-1", "turn":{"id":"turn-1", "status":"interrupted", "items":[]}}
    })));
    assert_eq!(failure.code, "codex_turn_cancelled");
    assert_eq!(failure.session_id.as_deref(), Some("thread-1"));
    assert_eq!(failure.turn_id.as_deref(), Some("turn-1"));
    assert_eq!(failure.turn_status.as_deref(), Some("cancelled"));
    assert!(parser.active_turn_binding().is_none());
}

#[test]
fn control_errors_do_not_acknowledge_delivery() {
    let mut parser = CodexParser::new(config(json!({}), "hello", ""));
    for line in [
        r#"{"id":"lico-steer-1","error":{"code":-1}}"#,
        r#"{"id":"lico-interrupt-2"}"#,
    ] {
        let effects = parser.parse_line(line.as_bytes()).unwrap();
        assert!(matches!(
            effects.as_slice(),
            [CodexEffect::SteerResponse {
                accepted: false,
                ..
            }]
        ));
    }
}

#[cfg(unix)]
#[test]
fn supervised_pipe_preserves_framed_writes_and_raw_capture() {
    use super::support::sent_messages;
    use crate::app_server::driver::io::{
        TransportEvent, drain_stderr, read_protocol_messages, write_message,
    };
    use licoup_foundation::platform::process_supervisor::{
        BoundedStdinWriter, SupervisedChild, finish_protocol_transport,
    };
    use licoup_foundation::platform::raw_execution::{
        RawExecutionBinding, RawExecutionDirection, RawExecutionObserver, RawExecutionReader,
        RawExecutionScope,
    };
    use std::io::BufReader;
    use std::os::unix::fs::DirBuilderExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;

    let directory = std::env::temp_dir().join(format!("lico-pipe-{}", uuid::Uuid::new_v4()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let mut command = Command::new("/usr/bin/tee");
    command
        .arg("/dev/stderr")
        .env_clear()
        .env("LICOUP_HOME", &directory)
        .current_dir(&directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = SupervisedChild::spawn(&mut command).unwrap();
    let mut stdin = BoundedStdinWriter::new(child.stdin().unwrap());
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&records);
    let observer = RawExecutionObserver::new(move |source, direction, text| {
        sink.lock()
            .unwrap()
            .push((source.to_owned(), direction, text.to_owned()));
        Ok(())
    });
    let _scope = RawExecutionScope::enter(Some(observer.clone()));
    let binding = RawExecutionBinding::default();
    let _bound = binding.bind_current();
    let reader = RawExecutionReader::new(
        child.stdout().unwrap(),
        binding,
        "codex-app-server",
        RawExecutionDirection::Received,
    );
    let (sender, receiver) = mpsc::channel();
    let stdout =
        thread::spawn(move || read_protocol_messages(BufReader::new(reader), None, sender));
    let stderr = child.stderr().unwrap();
    let truncated = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&truncated);
    let stderr = thread::spawn(move || {
        let _scope = RawExecutionScope::enter(Some(observer));
        drain_stderr(stderr, 1024, &flag)
    });

    let prompt = "private input".repeat(1024);
    let mut parser = CodexParser::new(config(json!({"model":"explicit-model"}), &prompt, ""));
    initialize(&mut parser);
    let messages = sent_messages(open_thread(&mut parser));
    assert_eq!(messages[0]["method"], "turn/start");
    write_message(&mut stdin, &messages[0]).unwrap();
    finish_protocol_transport(&mut child, &mut stdin, stdout, stderr).unwrap();
    std::fs::remove_dir(directory).unwrap();
    assert!(truncated.load(Ordering::Relaxed));
    let TransportEvent::Line(line) = receiver.try_recv().unwrap() else {
        panic!("missing framed write");
    };
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&line).unwrap(),
        messages[0]
    );
    assert!(matches!(
        receiver.try_recv(),
        Ok(TransportEvent::StdoutClosed)
    ));
    let records = records.lock().unwrap();
    let captured = |direction| {
        records
            .iter()
            .filter(|(source, kind, _)| source == "codex-app-server" && *kind == direction)
            .map(|(_, _, text)| text.as_str())
            .collect::<String>()
    };
    let sent = captured(RawExecutionDirection::Sent);
    assert!(sent.contains(&prompt));
    assert!(sent.ends_with('\n'));
    assert_eq!(captured(RawExecutionDirection::Stderr), sent);
    assert_eq!(captured(RawExecutionDirection::Received), sent);
}
