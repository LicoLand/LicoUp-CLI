use super::*;
use serde_json::json;

#[test]
fn private_instructions_fail_before_process_launch() {
    let result = execute(
        "definitely-not-a-real-deepseek-harness",
        &json!({"model":"test","privateInstructions":"private sentinel"}),
        "exact user prompt",
        "session",
        Some(std::env::temp_dir().as_path()),
        1_000,
        None,
        1_024,
    );
    assert_eq!(
        result.error.as_ref().map(|error| error.code),
        Some("deepseek_harness_private_instructions_unsupported")
    );
}

#[test]
fn protocol_reader_rejects_an_oversized_line_without_buffering_past_cap() {
    let input = format!("{{\"value\":\"{}\"}}\n", "x".repeat(128));
    let mut reader = BufReader::new(input.as_bytes());
    assert!(matches!(
        read_protocol_frame(&mut reader, Some(32)),
        Err(FrameError::OutputLimit)
    ));
}

#[test]
fn raw_execution_preserves_unparsed_frames_and_encoded_requests() {
    use licoup_foundation::platform::raw_execution::RawExecutionScope;
    let records = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&records);
    let observer = RawExecutionObserver::new(move |_, direction, text| {
        captured.lock().unwrap().push((direction, text.to_owned()));
        Ok(())
    });
    let _scope = RawExecutionScope::enter(Some(observer));
    let binding = RawExecutionBinding::default();
    let _guard = binding.bind_current();
    let raw = b" {\"future\":{\"toolResult\":\"exact\"}} \r\n";
    let reader = RawExecutionReader::new(
        raw.as_slice(),
        binding.clone(),
        "deepseek-harness",
        RawExecutionDirection::Received,
    );
    assert!(
        read_protocol_frame(&mut BufReader::new(reader), None)
            .unwrap()
            .is_some()
    );
    let reader = RawExecutionReader::new(
        b"{invalid\r\n".as_slice(),
        binding,
        "deepseek-harness",
        RawExecutionDirection::Received,
    );
    assert!(matches!(
        read_protocol_frame(&mut BufReader::new(reader), None),
        Err(FrameError::InvalidJson)
    ));
    let mut wire = Vec::new();
    write_frame(&mut wire, &json!({"message":"line one\nline two"})).unwrap();
    let captured = records.lock().unwrap();
    assert_eq!(
        captured[0],
        (
            RawExecutionDirection::Received,
            String::from_utf8(raw.to_vec()).unwrap()
        )
    );
    assert_eq!(
        captured[1],
        (RawExecutionDirection::Received, "{invalid\r\n".to_owned())
    );
    assert_eq!(
        captured[2],
        (
            RawExecutionDirection::Sent,
            String::from_utf8(wire).unwrap()
        )
    );
}

#[test]
fn process_identity_changes_on_restart_without_changing_the_caller_prefix() {
    let first = process_scoped_session_id("restart-session");
    let second = process_scoped_session_id("restart-session");
    assert!(first.starts_with("restart-session-"));
    assert!(second.starts_with("restart-session-"));
    assert_ne!(first, second);
}

#[test]
fn handshake_requires_the_sdk_runtime_and_matching_request() {
    for (response, expected) in [
        (json!({"id":"other","result":{}}), None),
        (
            json!({"id":"initialize","error":{"code":-32603}}),
            Some(false),
        ),
        (
            json!({"id":"initialize","result":{"serverInfo":{"name":"other"}}}),
            Some(false),
        ),
        (
            json!({"id":"initialize","result":{"serverInfo":{"name":"deepseek-harness-sdk-runtime"}}}),
            Some(true),
        ),
    ] {
        let frame = FrameParser
            .parse_line(response.to_string().as_bytes())
            .unwrap();
        assert_eq!(initialize_accepted(&frame), expected);
    }
}

#[cfg(unix)]
#[test]
fn pooled_transport_projects_each_turn_and_cleans_up_only_the_exact_session() {
    use licoup_foundation::platform::raw_execution::RawExecutionScope;
    use licoup_foundation::platform::turn_event_emit::{StreamSinkGuard, install_stream_sink};

    let root = std::env::temp_dir().join(format!("lico-dsh-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let config = TransportConfig {
        executable: root.join("absent").to_string_lossy().into_owned(),
        cwd: root.clone(),
        provider: "deepseek-official".into(),
        model: "deepseek-test".into(),
        reasoning_effort: Some("high".into()),
        max_tokens: None,
        output_limit: None,
        stderr_limit: 4096,
    };
    let session = "persistent-session";
    let native = process_scoped_session_id(session);
    // Only a supervised stdin drain; its output cannot enter the frame channel.
    let mut child = SupervisedChild::spawn(
        Command::new("/bin/cat")
            .env_clear()
            .current_dir(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    )
    .unwrap();
    let stdin = child.stdin().unwrap();
    let (sender, receiver) = mpsc::channel();
    let transport = Arc::new(ManagedTransport {
        config: config.clone(),
        state: Mutex::new(Some(TransportState {
            child,
            stdin,
            receiver,
            next_request_id: 1,
            harness_session_id: native.clone(),
            raw_execution: RawExecutionBinding::default(),
            initial_raw_execution: None,
        })),
    });
    assert!(matches!(
        registry_insert_if_absent(
            REGISTRY_NAMESPACE,
            session,
            Arc::clone(&transport),
            MAX_TRANSPORTS
        ),
        Ok(Ok(()))
    ));
    let events = Arc::new(Mutex::new(Vec::<Value>::new()));
    let observed = Arc::clone(&events);
    install_stream_sink(Box::new(move |event| {
        observed.lock().unwrap().push(event);
    }));
    let _guard = StreamSinkGuard;
    let run = |prompt: &str, effort: &str| {
        execute(
            &config.executable,
            &json!({"model":"deepseek-test","reasoningEffort":effort}),
            prompt,
            session,
            Some(&root),
            2_000,
            None,
            4096,
        )
    };

    let drifted = run("must not run", "max");
    assert_eq!(
        drifted.error.unwrap().code,
        "deepseek_harness_session_config_changed"
    );
    assert_eq!(
        cleanup_session(&native),
        CleanupDisposition::SessionUnavailable
    );
    for (index, prompt, reply) in [(1, "one", "first"), (2, "two", "second")] {
        let request_id = format!("prompt-{index}");
        let turn_id = format!("message-{index}");
        for value in [
            json!({"id":request_id,"result":{"messageId":turn_id}}),
            json!({"method":"session.event","params":{"sessionId":native,"event":{
                "type":"agent/inbox/spliced","data":{"inserted":[{"id":turn_id}]}
            }}}),
            json!({"method":"session.event","params":{"sessionId":native,"event":{
                "type":"assistant/message","data":{"message":{"content":[{"type":"text","text":reply}]}}
            }}}),
            json!({"method":"session.status","params":{"sessionId":native,"status":"idle"}}),
        ] {
            sender
                .send(FrameParser.parse_line(value.to_string().as_bytes()))
                .unwrap();
        }
        let requests = Arc::new(Mutex::new(Vec::<Value>::new()));
        let captured = Arc::clone(&requests);
        let observer = RawExecutionObserver::new(move |_, direction, text| {
            assert_eq!(direction, RawExecutionDirection::Sent);
            captured
                .lock()
                .unwrap()
                .push(serde_json::from_str(text).unwrap());
            Ok(())
        });
        let _scope = RawExecutionScope::enter(Some(observer));
        let result = run(prompt, "high");
        assert!(result.ok, "{:?}", result.error);
        assert_eq!(result.output, reply);
        assert_eq!(result.session_id, session);
        assert_eq!(result.turn_id, turn_id);
        assert_eq!(result.effective.reasoning_effort.as_deref(), Some("high"));
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["id"], request_id);
        assert_eq!(requests[0]["method"], "session/prompt");
        assert_eq!(requests[0]["params"]["sessionId"], native);
        assert_eq!(requests[0]["params"]["contentBlocks"][0]["text"], prompt);
        let events = events.lock().unwrap();
        assert_eq!(events.len(), index);
        let event = &events[index - 1];
        assert_eq!(event["event"], "agent.message.completed");
        assert_eq!(event["sessionId"], session);
        assert_eq!(event["turnId"], turn_id);
        assert_eq!(event["payload"]["messageUnit"], "deepseek-harness:reply:1");
        assert_eq!(event["payload"]["text"], reply);
    }
    sender
        .send(FrameParser.parse_line(
            br#"{"id":"prompt-3","error":{"code":-32603,"message":"session already exists"}}"#,
        ))
        .unwrap();
    drop(sender);
    {
        let mut state = transport.state.lock().unwrap();
        let failure =
            execute_turn(state.as_mut().unwrap(), "three", session, None, None).unwrap_err();
        assert_eq!(failure.code, "deepseek_harness_prompt_rejected");
        assert_eq!(failure.stage, "protocol/prompt");
        assert_eq!(events.lock().unwrap().len(), 2);
    }
    assert_eq!(cleanup_session(session), CleanupDisposition::Accepted);
    assert!(transport.state.lock().unwrap().is_none());
    assert_eq!(
        cleanup_session(session),
        CleanupDisposition::SessionUnavailable
    );
    std::fs::remove_dir_all(root).unwrap();
}
