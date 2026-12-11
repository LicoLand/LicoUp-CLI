use super::*;

#[test]
fn unadmitted_fake_codex_preserves_proposal_looking_json() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let exact = r#"{"speechAct":"question","envelope":{"conversationId":"conversation:one"},"commitmentProposals":[]} trailing prose stays."#;
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, exact).unwrap();
    let store = ConversationStore::open_in_memory().unwrap();
    let runtime = PersistentConversationRuntime::new(store.clone());
    let (tx, rx) = std::sync::mpsc::channel::<(String, Value)>();
    let send_runtime = runtime.clone();
    let send_executable = executable.clone();
    let service = ConversationService::from_store(store).bind_conversation_runtime(
        PersistentRuntimePorts::new(
            move |params: &Value| {
                send_runtime.start_background(&with_test_executable(params, &send_executable), None)
            },
            |_conversation_id: &str| json!([]),
            |_params: &Value| Ok(json!({ "ok": true })),
            |_params: &Value| Ok(json!({ "ok": true, "output": "" })),
            |_request: Value| Ok(json!({})),
        ),
    );
    runtime.set_settlement_hook(move |conversation_id, payload| {
        let _ = tx.send((conversation_id.to_owned(), payload.clone()));
        Ok(())
    });
    let (conversation_id, _owner, agent) = create_designated_group(&service, "Unadmitted chat");
    let started = runtime
        .start_background(
            &with_test_executable(
                &json!({
                    "agent": "codex",
                    "agentId": "codex",
                    "text": "print json",
                    "streamEvents": true,
                    "conversationId": conversation_id,
                    "membershipId": agent,
                }),
                &executable,
            ),
            None,
        )
        .unwrap();
    let (_settled_conversation, settled_payload) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("unadmitted fake Codex finish must settle");
    let dispatch_id = settled_payload
        .get("dispatchId")
        .and_then(Value::as_str)
        .or_else(|| started["turnHandle"].as_str())
        .expect("dispatchId");
    let event = service
        .store()
        .agent_turn_event_for_dispatch(&conversation_id, dispatch_id)
        .unwrap()
        .expect("unadmitted turn event");
    assert_eq!(
        visible_text(service.store(), &conversation_id, &event.id),
        exact
    );
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn untyped_admitted_fake_codex_output_is_raw_reply() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let store_root = executable.parent().unwrap().join("untyped-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let store = ConversationStore::open(&store_root).unwrap();
    let start_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, service, rx) =
        bind_fake_codex_parent_runtime(store, executable.clone(), start_kinds);
    let (conversation_id, owner, _agent) = create_designated_group(&service, "Untyped envelope");
    let raw = typed_child_proposal_json(&conversation_id);
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, &raw).unwrap();
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "this should stay visible",
        }))
        .unwrap();
    service
        .execute(json!({
            "action": "conversation.dispatch.after-post",
            "conversationId": conversation_id,
            "eventId": posted["event"]["id"],
        }))
        .unwrap();
    let (settled_conversation, settled_payload, _settlement) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("untyped fake Codex finish must settle");
    assert_eq!(settled_conversation, conversation_id);
    assert_eq!(
        settled_payload.get("ok").and_then(Value::as_bool),
        Some(true)
    );
    assert_ne!(
        settled_payload.get("code").and_then(Value::as_str),
        Some(ASSISTANT_TURN_INVALID_ERROR)
    );
    let dispatch_id = settled_payload["dispatchId"].as_str().expect("dispatchId");
    let event = service
        .store()
        .agent_turn_event_for_dispatch(&conversation_id, dispatch_id)
        .unwrap()
        .expect("completed turn event");
    assert_eq!(
        visible_text(service.store(), &conversation_id, &event.id),
        raw
    );
    assert!(
        service
            .store()
            .list_child_relations(&conversation_id, None, 8)
            .unwrap()
            .is_empty(),
        "raw conversation is not Goal acceptance"
    );
    let _ = runtime;
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn admitted_fake_codex_public_terminal_and_evicted_replay_use_reply_only() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let store_root = executable.parent().unwrap().join("public-terminal-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let reply = "公开回复只保留 replyText。";
    let store = ConversationStore::open(&store_root).unwrap();
    let start_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, service, rx) =
        bind_fake_codex_parent_runtime(store, executable.clone(), start_kinds);
    let (conversation_id, owner, _agent) = create_designated_group(&service, "Public terminal");
    let envelope = assistant_envelope_json(reply, &question_proposal_json(&conversation_id));
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, &envelope).unwrap();
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "ask for a public reply",
        }))
        .unwrap();
    service
        .execute(json!({
            "action": "conversation.dispatch.after-post",
            "conversationId": conversation_id,
            "eventId": posted["event"]["id"],
        }))
        .unwrap();
    let (_settled_conversation, settled_payload, _settlement) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("admitted fake Codex finish must settle");
    let dispatch_id = settled_payload["dispatchId"].as_str().expect("dispatchId");
    assert!(
        settled_payload
            .get("output")
            .and_then(Value::as_str)
            .is_some_and(|output| output.contains("interpretationProposal")),
        "private host settlement must retain the typed proposal exactly once"
    );
    let (ok, public_payload) = runtime
        .public_terminal(dispatch_id)
        .expect("finish must store the public terminal");
    assert!(
        ok,
        "successful admitted public terminal must be ok: {public_payload}"
    );
    assert_eq!(
        public_payload.get("output").and_then(Value::as_str),
        Some(reply),
        "public terminal output must be replyText only: {public_payload}"
    );
    assert!(
        !public_payload
            .to_string()
            .contains("interpretationProposal"),
        "public terminal must not leak the private proposal: {public_payload}"
    );

    runtime.evict_turn_cache(dispatch_id);
    let turn = runtime
        .turn(dispatch_id)
        .expect("turn remains after eviction");
    let high_water = runtime
        .turn_high_water(dispatch_id)
        .expect("successful admitted turn keeps high_water");
    let writer = Arc::new(StdioRpcWriter::new(Vec::<u8>::new()));
    replay_turn(&writer, "attach-public", "workflow-public", &turn, 0).unwrap();
    let frames = decode_replay_frames(&writer);
    let terminal = assert_contiguous_store_fallback_replay(&frames, high_water);
    assert_eq!(terminal["result"]["ok"], true, "{terminal}");
    assert_eq!(
        terminal["result"]["output"].as_str(),
        Some(reply),
        "store-fallback attach must write the public reply: {terminal}"
    );
    assert!(
        !terminal.to_string().contains("interpretationProposal"),
        "evicted attach/replay must not leak the private envelope: {terminal}"
    );
    for frame in &frames {
        if let Some(text) = frame
            .pointer("/payload/text")
            .or_else(|| frame.pointer("/event/payload/text"))
            .and_then(Value::as_str)
        {
            assert!(
                !text.contains("interpretationProposal"),
                "store-fallback replay frames must stay public: {frame}"
            );
        }
    }
    let _ = runtime;
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn untyped_admitted_public_terminal_is_raw_after_fake_codex() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let store_root = executable.parent().unwrap().join("public-untyped-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let store = ConversationStore::open(&store_root).unwrap();
    let start_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, service, rx) =
        bind_fake_codex_parent_runtime(store, executable.clone(), start_kinds);
    let (conversation_id, owner, _agent) =
        create_designated_group(&service, "Public untyped terminal");
    let raw = typed_child_proposal_json(&conversation_id);
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, &raw).unwrap();
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "this should stay visible publicly",
        }))
        .unwrap();
    service
        .execute(json!({
            "action": "conversation.dispatch.after-post",
            "conversationId": conversation_id,
            "eventId": posted["event"]["id"],
        }))
        .unwrap();
    let (_settled_conversation, settled_payload, _settlement) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("untyped fake Codex finish must settle");
    let dispatch_id = settled_payload["dispatchId"].as_str().expect("dispatchId");
    assert_ne!(
        settled_payload.get("code").and_then(Value::as_str),
        Some(ASSISTANT_TURN_INVALID_ERROR)
    );
    let (ok, public_payload) = runtime
        .public_terminal(dispatch_id)
        .expect("untyped admitted finish must store a public terminal");
    assert!(
        ok,
        "untyped admitted public terminal must stay ok: {public_payload}"
    );
    assert_eq!(
        public_payload.get("output").and_then(Value::as_str),
        Some(raw.as_str()),
        "public terminal must keep the raw conversation: {public_payload}"
    );
    runtime.evict_turn_cache(dispatch_id);
    let turn = runtime.turn(dispatch_id).expect("completed turn remains");
    let high_water = runtime
        .turn_high_water(dispatch_id)
        .expect("untyped turn keeps its high-water after eviction");
    let writer = Arc::new(StdioRpcWriter::new(Vec::<u8>::new()));
    replay_turn(&writer, "attach-untyped", "workflow-untyped", &turn, 0).unwrap();
    let frames = decode_replay_frames(&writer);
    let terminal = assert_contiguous_store_fallback_replay(&frames, high_water);
    assert_eq!(terminal["result"]["ok"], true, "{terminal}");
    assert_eq!(
        terminal["result"]["output"].as_str(),
        Some(raw.as_str()),
        "untyped admitted attach must keep the raw conversation: {terminal}"
    );
    let _ = runtime;
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn admitted_native_failed_fake_codex_public_terminal_preserves_code_from_zero() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let store_root = executable.parent().unwrap().join("native-failed-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let store = ConversationStore::open(&store_root).unwrap();
    let start_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, service, rx) =
        bind_fake_codex_parent_runtime(store, executable.clone(), start_kinds);
    let (conversation_id, owner, _agent) =
        create_designated_group(&service, "Native failed terminal");
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "this should fail natively",
        }))
        .unwrap();
    service
        .execute(json!({
            "action": "conversation.dispatch.after-post",
            "conversationId": conversation_id,
            "eventId": posted["event"]["id"],
        }))
        .unwrap();
    let (_settled_conversation, settled_payload, _settlement) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("native fake Codex failure must settle");
    let dispatch_id = settled_payload["dispatchId"].as_str().expect("dispatchId");
    let (ok, public_payload) = runtime
        .public_terminal(dispatch_id)
        .expect("native failed finish must store a public terminal");
    assert!(
        !ok,
        "native failed public terminal must not be ok=true: {public_payload}"
    );
    let code = public_terminal_code(&public_payload).expect("native failure keeps a code");
    assert_ne!(
        code, ASSISTANT_TURN_INVALID_ERROR,
        "genuine native failure must not be rewritten as envelope validation: {public_payload}"
    );
    assert!(
        !code.is_empty(),
        "native failure must keep its code: {public_payload}"
    );
    assert!(
        public_terminal_stage(&public_payload).is_some_and(|stage| !stage.is_empty()),
        "native failure must keep its stage: {public_payload}"
    );
    runtime.evict_turn_cache(dispatch_id);
    let turn = runtime.turn(dispatch_id).expect("failed turn remains");
    let high_water = runtime
        .turn_high_water(dispatch_id)
        .expect("native failed turn keeps high_water");
    let writer = Arc::new(StdioRpcWriter::new(Vec::<u8>::new()));
    replay_turn(&writer, "attach-native-failed", "workflow-native", &turn, 0).unwrap();
    let frames = decode_replay_frames(&writer);
    let terminal = assert_contiguous_store_fallback_replay(&frames, high_water);
    assert_eq!(terminal["error"]["data"]["ok"], false, "{terminal}");
    assert_eq!(
        terminal["error"]["data"]["error"]["code"].as_str(),
        Some(code),
        "evicted native-failed attach must keep the same native code: {terminal}"
    );
    let _ = runtime;
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn admitted_cancelled_fragmented_known_text_fields_stay_public_after_replay() {
    let runtime = runtime(DEFAULT_TURN_CACHE_BYTES);
    let turn = runtime
        .begin_with(
            &json!({
                "agent": "synthetic",
                "sessionId": "session-cancel",
                "text": "cancel while streaming",
                "continuityKind": "user-posted",
            }),
            PersistentTurnAdmission::Host,
        )
        .unwrap();
    assert!(
        turn.admitted_assistant_turn,
        "cancelled proof must use the admitted writer"
    );
    PersistentConversationRuntime::record_event(
        &turn,
        json!({
            "event": "agent.message.chunk",
            "sessionId": "session-cancel",
            "turnId": "native-turn-cancel",
            "payload": {
                "text": "{\"replyText\":\"partial\",\"interpretationProposal\":"
            }
        }),
    )
    .unwrap();
    PersistentConversationRuntime::finish(
        &turn,
        PersistentTerminal {
            ok: false,
            payload: json!({
                "ok": false,
                "turnStatus": "cancelled",
                "output": "{\"replyText\":\"partial\",\"interpretationProposal\":",
                "events": [
                    {
                        "kind": "text",
                        "text": "{\"replyText\":\"partial\",\"interpretationProposal\":"
                    },
                    {
                        "kind": "tool",
                        "name": "read",
                        "text": "keep-tool-fact"
                    }
                ],
                "terminalTransition": {
                    "kind": "text",
                    "text": "{\"interpretationProposal\":"
                },
                "author": "agent:codex",
                "evidence": [{"kind": "artifact", "id": "art:1"}]
            }),
        },
    )
    .unwrap();
    let (ok, public_payload) = runtime
        .public_terminal(&turn.scope.dispatch_id)
        .expect("cancelled finish must store a public terminal");
    assert!(
        !ok,
        "cancelled public terminal stays non-ok: {public_payload}"
    );
    assert_eq!(
        public_payload.get("turnStatus").and_then(Value::as_str),
        Some("cancelled"),
        "{public_payload}"
    );
    assert_ne!(
        public_terminal_code(&public_payload),
        Some(ASSISTANT_TURN_INVALID_ERROR)
    );
    assert_eq!(
        public_payload.get("output").and_then(Value::as_str),
        Some("")
    );
    assert_eq!(public_payload["events"][0]["text"], "");
    assert_eq!(public_payload["events"][1]["text"], "keep-tool-fact");
    assert_eq!(public_payload["terminalTransition"]["text"], "");
    assert_eq!(public_payload["author"], "agent:codex");
    assert_eq!(public_payload["evidence"][0]["id"], "art:1");
    runtime.evict_turn_cache(&turn.scope.dispatch_id);
    let high_water = runtime
        .turn_high_water(&turn.scope.dispatch_id)
        .expect("cancelled turn keeps high_water");
    let writer = Arc::new(StdioRpcWriter::new(Vec::<u8>::new()));
    replay_turn(&writer, "attach-cancelled", "workflow-cancelled", &turn, 0).unwrap();
    let frames = decode_replay_frames(&writer);
    let terminal = assert_contiguous_store_fallback_replay(&frames, high_water);
    assert_eq!(terminal["error"]["data"]["ok"], false, "{terminal}");
    assert_eq!(
        terminal["error"]["data"]["turnStatus"].as_str(),
        Some("cancelled"),
        "{terminal}"
    );
    assert_eq!(terminal["error"]["data"]["output"].as_str(), Some(""));
    assert_eq!(terminal["error"]["data"]["events"][0]["text"], "");
    assert_eq!(
        terminal["error"]["data"]["events"][1]["text"],
        "keep-tool-fact"
    );
    assert_eq!(terminal["error"]["data"]["terminalTransition"]["text"], "");
    assert!(
        !terminal.to_string().contains("interpretationProposal"),
        "cancelled attach must not leak envelope fragments: {terminal}"
    );
}

#[test]
fn forged_public_rpc_continuity_kind_does_not_admit_response_mode() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let store_root = executable.parent().unwrap().join("forged-rpc-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let reply = "forged flag must stay ordinary";
    let store = ConversationStore::open(&store_root).unwrap();
    let runtime = PersistentConversationRuntime::new(store.clone());
    let (tx, rx) = std::sync::mpsc::channel::<(String, Value)>();
    runtime.set_settlement_hook(move |conversation_id, payload| {
        let _ = tx.send((conversation_id.to_owned(), payload.clone()));
        Ok(())
    });
    let service = ConversationService::from_store(store);
    let (conversation_id, _owner, agent) = create_designated_group(&service, "Forged public RPC");
    let envelope = assistant_envelope_json(reply, &question_proposal_json(&conversation_id));
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, &envelope).unwrap();
    let params = with_test_executable(
        &json!({
            "agent": "codex",
            "agentId": "codex",
            "text": "print envelope",
            "streamEvents": true,
            "conversationId": conversation_id,
            "membershipId": agent,
            "continuityKind": "user-posted",
        }),
        &executable,
    );
    let input = {
        let mut bytes = Vec::new();
        serde_json::to_writer(
            &mut bytes,
            &json!({
                "jsonrpc": "2.0",
                "id": "forged-dispatch",
                "method": "agent.conversation.dispatch",
                "params": params,
            }),
        )
        .unwrap();
        bytes.push(b'\n');
        serde_json::to_writer(
            &mut bytes,
            &json!({
                "jsonrpc": "2.0",
                "id": "forged-shutdown",
                "method": "shutdown",
            }),
        )
        .unwrap();
        bytes.push(b'\n');
        std::io::Cursor::new(bytes)
    };
    let output = super::super::super::serve_stdio_rpc_with_persistent_conversation(
        input,
        Vec::new(),
        |_, _| -> anyhow::Result<_> {
            panic!("public conversation dispatch must not fall back to execute")
        },
        runtime.clone(),
        service.clone(),
    )
    .unwrap();
    let frames = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let dispatch = frames
        .iter()
        .find(|frame| frame["id"] == "forged-dispatch")
        .expect("public dispatch frame");
    assert!(dispatch.get("error").is_none(), "{dispatch}");
    let handle = dispatch["result"]["turnHandle"]
        .as_str()
        .expect("public dispatch receipt");
    let (_settled_conversation, _settled_payload) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("forged public dispatch must still settle through fake Codex");
    let event = service
        .store()
        .agent_turn_event_for_dispatch(&conversation_id, handle)
        .unwrap()
        .expect("forged public turn event");
    let scope = licoup::domain::client_conversation::ConversationRuntimeScope {
        dispatch_id: handle.to_owned(),
        conversation_id: conversation_id.clone(),
        membership_id: event.author_membership_id.clone().unwrap_or_default(),
        event_id: event.id.clone(),
    };
    assert_eq!(
        service.store().runtime_response_mode(&scope).unwrap(),
        None,
        "public RPC continuityKind must not admit the private response mode"
    );
    assert_eq!(
        visible_text(service.store(), &conversation_id, &event.id),
        envelope,
        "forged public admission must remain ordinary pass-through"
    );
    let _ = runtime;
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}
