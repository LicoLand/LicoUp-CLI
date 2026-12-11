use super::*;

#[test]
fn persistent_turn_child_work_steers_live_codex_turn_and_rejects_stale_handles() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let mut steer_mode = executable.clone();
    steer_mode.set_extension("steer-mode");
    std::fs::write(&steer_mode, "1").unwrap();
    let mut cancel_mode = executable.clone();
    cancel_mode.set_extension("cancel-mode");
    std::fs::write(&cancel_mode, "1").unwrap();
    let mut interrupt_path = executable.clone();
    interrupt_path.set_extension("interrupt.json");
    let _ = std::fs::remove_file(&interrupt_path);
    let thread_id = format!("fake-cancel-thread-{}", std::process::id());
    let turn_id = format!("fake-cancel-turn-{}", std::process::id());
    let mut identity_path = executable.clone();
    identity_path.set_extension("identity");
    std::fs::write(&identity_path, format!("{thread_id}\n{turn_id}\n")).unwrap();

    let store = ConversationStore::open_in_memory().unwrap();
    let runtime = PersistentConversationRuntime::new(store.clone());
    let start_count = std::sync::Arc::new(AtomicUsize::new(0));
    let service = ConversationService::from_store(store.clone());
    let send_runtime = runtime.clone();
    let active_runtime = runtime.clone();
    let steer_runtime = runtime.clone();
    let cancel_runtime = runtime.clone();
    let inspect_runtime = runtime.clone();
    let start_count_for_send = start_count.clone();
    let send_executable = executable.clone();
    let steer_executable = executable.clone();
    let cancel_executable = executable.clone();
    let service = service.bind_conversation_runtime(
        PersistentRuntimePorts::new(
            move |params: &Value| {
                let params = with_test_executable(params, &send_executable);
                if params.get("continuityKind").and_then(Value::as_str) == Some("child-work") {
                    start_count_for_send.fetch_add(1, Ordering::SeqCst);
                    send_runtime.start_admitted_background(&params, None)
                } else {
                    Ok(json!({
                        "ok": true,
                        "accepted": true,
                        "turnHandle": "turn:parent",
                    }))
                }
            },
            move |conversation_id: &str| {
                active_runtime.active(&json!({ "conversationId": conversation_id }))
            },
            move |params: &Value| {
                steer_runtime.steer_sync(&with_test_executable(params, &steer_executable))
            },
            move |params: &Value| {
                let conversation_id = params
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                Ok(json!({
                    "ok": true,
                    "output": typed_child_proposal_json_with_result(
                        conversation_id,
                        "fake-codex-steer-prompt",
                    ),
                }))
            },
            |_request: Value| Ok(json!({})),
        )
        .with_cancel(move |params: &Value| {
            cancel_runtime
                .request_cancel(&with_test_executable(params, &cancel_executable))
                .map_err(|_| RuntimeAdapterError::ConversationDispatchFailed)
        }),
    );
    if let Some(host) = service.continuity().cloned() {
        let observer_host = host.clone();
        runtime.set_live_turn_observer(
            move |conversation_id, membership_id, dispatch_id, native| {
                observer_host.update_live_native_turn(
                    conversation_id,
                    membership_id,
                    dispatch_id,
                    native,
                );
            },
        );
        host.bind_work_turn_inspect(std::sync::Arc::new(move |handle| {
            inspect_runtime.inspect_turn(handle)
        }));
    }

    let group = service
        .execute(json!({
            "action": "conversation.create",
            "title": "Vertical steer parent",
            "owner": {"id": "human:local", "kind": "human", "displayName": "You"},
            "members": [{
                "principal": {
                    "id": "agent:codex",
                    "kind": "agent",
                    "displayName": "Codex",
                    "agentId": "codex"
                },
                "access": "member"
            }]
        }))
        .unwrap();
    let conversation_id = group["id"].as_str().unwrap().to_owned();
    let owner = group["memberships"]
        .as_array()
        .unwrap()
        .iter()
        .find(|membership| membership["principal"]["kind"] == "human")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let agent = group["memberships"]
        .as_array()
        .unwrap()
        .iter()
        .find(|membership| membership["principal"]["kind"] == "agent")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let revision = service.store().get(&conversation_id).unwrap().revision;
    service
        .execute(json!({
            "action": "conversation.assistant.set",
            "conversationId": conversation_id,
            "ownerMembershipId": owner,
            "expectedRevision": revision,
            "membershipId": agent,
        }))
        .unwrap();
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "prepare notes for the trip",
        }))
        .unwrap();
    let event_id = posted["event"]["id"].as_str().unwrap().to_owned();
    service
        .execute(json!({
            "action": "conversation.dispatch.after-post",
            "conversationId": conversation_id,
            "eventId": event_id,
        }))
        .unwrap();
    service
        .after_runtime_settlement(
            &conversation_id,
            &json!({
                "output": assistant_envelope_json(
                    "I'll prepare the notes in a child conversation.",
                    &typed_child_proposal_json_with_result(
                        &conversation_id,
                        "fake-codex-steer-prompt",
                    ),
                ),
                "membershipId": agent,
                "causationId": event_id,
                "dispatchId": "dispatch:parent-vertical-steer",
            }),
        )
        .unwrap();
    let relation = service
        .store()
        .list_child_relations(&conversation_id, None, 8)
        .unwrap()
        .remove(0);
    let child_id = relation.child_conversation_id.clone();
    let child_member = service
        .store()
        .get(&child_id)
        .unwrap()
        .assistant_membership_id
        .expect("child assistant");
    service.claim_continuity_owner().unwrap();
    let _ = service.attend_due().unwrap();
    let accepted = licoup_conversation::continuity::read_child_work_accepted(
        service.store(),
        &conversation_id,
        &relation.goal_id,
        1,
    )
    .unwrap()
    .expect("accepted child work");
    let dispatch_id = accepted
        .get("dispatchId")
        .and_then(Value::as_str)
        .expect("accepted dispatch")
        .to_owned();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if runtime
            .inspect_turn(&dispatch_id)
            .is_some_and(|(_, native_turn_id)| native_turn_id == turn_id)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        runtime
            .inspect_turn(&dispatch_id)
            .map(|(_, native_turn_id)| native_turn_id),
        Some(turn_id.clone()),
        "live native turn must bind before control"
    );
    // The runtime reports the native turn id as soon as the app-server
    // acknowledges `turn/start`, but the lane only registers its live
    // in-flight control channel later. Wait for the bound frame so the
    // reopened host can actually steer the admitted turn.
    wait_for_bound_native_turn(&service, &child_id, &child_member, &dispatch_id, &turn_id);
    assert_eq!(start_count.load(Ordering::SeqCst), 1);
    let send_runtime = runtime.clone();
    let active_runtime = runtime.clone();
    let steer_runtime = runtime.clone();
    let cancel_runtime = runtime.clone();
    let inspect_runtime = runtime.clone();
    let start_count_for_reopen = start_count.clone();
    let service = ConversationService::from_store(store).bind_conversation_runtime(
        PersistentRuntimePorts::new(
            move |params: &Value| {
                if params.get("continuityKind").and_then(Value::as_str) == Some("child-work") {
                    start_count_for_reopen.fetch_add(1, Ordering::SeqCst);
                    send_runtime.start_admitted_background(params, None)
                } else {
                    Ok(json!({
                        "ok": true,
                        "accepted": true,
                        "turnHandle": "turn:parent",
                    }))
                }
            },
            move |conversation_id: &str| {
                active_runtime.active(&json!({ "conversationId": conversation_id }))
            },
            move |params: &Value| steer_runtime.steer_sync(params),
            move |params: &Value| {
                let conversation_id = params
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                Ok(json!({
                    "ok": true,
                    "output": typed_child_proposal_json_with_result(
                        conversation_id,
                        "fake-codex-steer-prompt",
                    ),
                }))
            },
            |_request: Value| Ok(json!({})),
        )
        .with_cancel(move |params: &Value| {
            cancel_runtime
                .request_cancel(params)
                .map_err(|_| RuntimeAdapterError::ConversationDispatchFailed)
        }),
    );
    if let Some(host) = service.continuity().cloned() {
        let observer_host = host.clone();
        runtime.set_live_turn_observer(
            move |conversation_id, membership_id, dispatch_id, native| {
                observer_host.update_live_native_turn(
                    conversation_id,
                    membership_id,
                    dispatch_id,
                    native,
                );
            },
        );
        host.bind_work_turn_inspect(std::sync::Arc::new(move |handle| {
            inspect_runtime.inspect_turn(handle)
        }));
    }
    service.claim_continuity_owner().unwrap();
    let _ = service.attend_due().unwrap();
    assert_eq!(
        start_count.load(Ordering::SeqCst),
        1,
        "reopened host must restore the started PersistentTurn without a second start"
    );
    let host = service.continuity().cloned().unwrap();
    assert_eq!(
        host.steer_admitted_child_follow_up(
            &child_id,
            &child_member,
            "turn:stale-other",
            "fake-codex-steer-guidance",
        ),
        licoup::domain::assistant_continuity::ChildControlDisposition::Conflict
    );
    assert_eq!(
        host.cancel_admitted_child_turn(&conversation_id, &agent, &dispatch_id),
        licoup::domain::assistant_continuity::ChildControlDisposition::Ordinary
    );
    assert!(
        !interrupt_path.exists(),
        "wrong-scope control must not interrupt the live native turn"
    );
    assert_eq!(
        host.steer_admitted_child_follow_up(
            &child_id,
            &child_member,
            &dispatch_id,
            "fake-codex-steer-guidance",
        ),
        licoup::domain::assistant_continuity::ChildControlDisposition::Accepted,
        "reopened live PersistentTurn must accept the admitted steer"
    );
    let cancel = host.cancel_admitted_child_turn(&child_id, &child_member, &dispatch_id);
    assert_eq!(
        cancel,
        licoup::domain::assistant_continuity::ChildControlDisposition::Accepted,
        "live Codex cancel must be Accepted on the admitted PersistentTurn owner"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let interrupt = loop {
        if let Ok(contents) = std::fs::read_to_string(&interrupt_path)
            && let Ok(interrupt) = serde_json::from_str::<Value>(&contents)
        {
            break interrupt;
        }
        assert!(
            Instant::now() < deadline,
            "native interrupt receipt must become a complete JSON document"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(interrupt["method"], "turn/interrupt");
    assert_eq!(interrupt["threadId"], thread_id);
    assert_eq!(interrupt["turnId"], turn_id);
    let _ = std::fs::remove_file(steer_mode);
    let _ = std::fs::remove_file(cancel_mode);
    let _ = std::fs::remove_file(identity_path);
    let _ = std::fs::remove_file(interrupt_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn ordinary_question_produces_readable_reply_through_fake_codex() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let store_root = executable.parent().unwrap().join("ordinary-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let reply = "标准正态分布的均值为 0，方差为 1。";
    let store = ConversationStore::open(&store_root).unwrap();
    let start_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, service, rx) =
        bind_fake_codex_parent_runtime(store, executable.clone(), start_kinds.clone());
    let (conversation_id, owner, agent) = create_designated_group(&service, "Ordinary question");
    let envelope = assistant_envelope_json(reply, &question_proposal_json(&conversation_id));
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, &envelope).unwrap();
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "解释一下正态分布。",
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
        .expect("ordinary fake Codex finish must settle");
    assert_eq!(settled_conversation, conversation_id);
    assert_ne!(
        settled_payload.get("ok").and_then(Value::as_bool),
        Some(false)
    );
    let dispatch_id = settled_payload["dispatchId"].as_str().expect("dispatchId");
    let event = service
        .store()
        .agent_turn_event_for_dispatch(&conversation_id, dispatch_id)
        .unwrap()
        .expect("parent turn event");
    assert_eq!(event.author_membership_id.as_deref(), Some(agent.as_str()));
    assert_eq!(
        visible_text(service.store(), &conversation_id, &event.id),
        reply
    );
    assert_eq!(
        service
            .store()
            .runtime_response_mode(
                &licoup::domain::client_conversation::ConversationRuntimeScope {
                    dispatch_id: dispatch_id.to_owned(),
                    conversation_id: conversation_id.clone(),
                    membership_id: event.author_membership_id.clone().unwrap_or_default(),
                    event_id: event.id.clone(),
                }
            )
            .unwrap()
            .as_deref(),
        Some(TRUSTED_RESPONSE_MODE_ASSISTANT_TURN),
        "authorized after-post must record the internal admitted response mode"
    );
    assert!(!visible_text(service.store(), &conversation_id, &event.id).contains("speechAct"));
    assert!(
        service
            .store()
            .list_child_relations(&conversation_id, None, 8)
            .unwrap()
            .is_empty()
    );
    let kinds = start_kinds
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    assert_eq!(kinds, vec!["user-posted".to_owned()]);
    let handle = dispatch_id.to_owned();
    for text in runtime.live_message_texts(&handle) {
        assert!(
            !text.contains("interpretationProposal") && !text.contains("speechAct"),
            "live payload must not publish the private envelope: {text}"
        );
    }
    let _ = runtime;
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn durable_delegation_applies_private_proposal_once_through_fake_codex() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let store_root = executable.parent().unwrap().join("delegation-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let reply = "我会在子对话里准备讲义，先把资料边界说清楚。";
    let store = ConversationStore::open(&store_root).unwrap();
    let start_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, service, rx) =
        bind_fake_codex_parent_runtime(store, executable.clone(), start_kinds.clone());
    let (conversation_id, owner, agent) = create_designated_group(&service, "Durable delegation");
    let envelope = assistant_envelope_json(reply, &typed_child_proposal_json(&conversation_id));
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, &envelope).unwrap();
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "帮我筹备团队分享。",
        }))
        .unwrap();
    let posted_id = posted["event"]["id"]
        .as_str()
        .expect("posted event")
        .to_owned();
    service
        .execute(json!({
            "action": "conversation.dispatch.after-post",
            "conversationId": conversation_id,
            "eventId": posted["event"]["id"],
        }))
        .unwrap();
    let (settled_conversation, settled_payload, settlement) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("delegation fake Codex finish must settle");
    assert_eq!(settled_conversation, conversation_id);
    assert_eq!(
        settled_payload.get("causationId").and_then(Value::as_str),
        Some(posted_id.as_str()),
        "settlement must keep the user-posted source event, not the agent turn Event"
    );
    let settlement =
        settlement.unwrap_or_else(|err| panic!("parent proposal settlement must apply: {err}"));
    assert!(
        settlement.is_object(),
        "parent proposal settlement must return a structured drain: {settlement}"
    );
    let dispatch_id = settled_payload["dispatchId"].as_str().expect("dispatchId");
    let event = service
        .store()
        .agent_turn_event_for_dispatch(&conversation_id, dispatch_id)
        .unwrap()
        .expect("parent turn event");
    assert_eq!(event.author_membership_id.as_deref(), Some(agent.as_str()));
    assert_eq!(
        visible_text(service.store(), &conversation_id, &event.id),
        reply
    );
    let relations = service
        .store()
        .list_child_relations(&conversation_id, None, 8)
        .unwrap();
    assert_eq!(relations.len(), 1, "exactly one child card");
    let kinds = start_kinds
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    assert_eq!(
        kinds.iter().filter(|kind| *kind == "user-posted").count(),
        1
    );
    let _ = runtime;
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}

#[test]
fn chunked_envelope_never_publishes_private_text_and_reopens() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let mut chunk_mode = executable.clone();
    chunk_mode.set_extension("chunk-mode");
    std::fs::write(&chunk_mode, "1").unwrap();
    let store_root = executable.parent().unwrap().join("chunk-store");
    std::fs::create_dir_all(&store_root).unwrap();
    let reply = "He said \"use {\\\"ok\\\":true}\" then 均值 0.";
    let store = ConversationStore::open(&store_root).unwrap();
    let start_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (runtime, service, rx) =
        bind_fake_codex_parent_runtime(store, executable.clone(), start_kinds);
    let (conversation_id, owner, _agent) = create_designated_group(&service, "Chunked envelope");
    let envelope = assistant_envelope_json(reply, &question_proposal_json(&conversation_id));
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, &envelope).unwrap();
    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "stream the envelope",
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
        .expect("chunked fake Codex finish must settle");
    let dispatch_id = settled_payload["dispatchId"].as_str().expect("dispatchId");
    let event = service
        .store()
        .agent_turn_event_for_dispatch(&conversation_id, dispatch_id)
        .unwrap()
        .expect("parent turn event");
    assert_eq!(
        visible_text(service.store(), &conversation_id, &event.id),
        reply
    );
    for text in runtime.live_message_texts(dispatch_id) {
        assert!(
            !text.contains("interpretationProposal"),
            "streamed live text leaked private envelope: {text}"
        );
        assert!(text.is_empty() || text == reply);
    }
    runtime.evict_turn_cache(dispatch_id);
    let frames = service
        .store()
        .runtime_frames_after(
            &licoup::domain::client_conversation::ConversationRuntimeScope {
                dispatch_id: dispatch_id.to_owned(),
                conversation_id: conversation_id.clone(),
                membership_id: event.author_membership_id.clone().unwrap_or_default(),
                event_id: event.id.clone(),
            },
            0,
            i64::MAX as u64,
            64,
        )
        .unwrap();
    for frame in frames {
        let redacted = licoup_conversation::continuity::redact_live_runtime_event(&frame);
        if let Some(text) = redacted.pointer("/payload/text").and_then(Value::as_str) {
            assert!(
                !text.contains("interpretationProposal"),
                "store-fallback replay must redact private envelope"
            );
        }
    }
    drop(service);
    drop(runtime);
    let reopened = ConversationStore::open(&store_root).unwrap();
    assert_eq!(visible_text(&reopened, &conversation_id, &event.id), reply);
    assert!(!visible_text(&reopened, &conversation_id, &event.id).contains("speechAct"));
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_file(chunk_mode);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}
