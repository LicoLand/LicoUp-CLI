use super::*;

#[test]
fn detached_conversation_host_waits_for_active_work_to_complete() {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (joined, joined_rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let _ = wait.recv();
    });

    let host = std::thread::spawn(move || {
        let mut workers = vec![worker];
        join_until_completion(&mut workers);
        joined.send(()).unwrap();
    });

    assert!(joined_rx.recv_timeout(Duration::from_millis(20)).is_err());
    release.send(()).unwrap();
    joined_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    host.join().unwrap();
}

#[test]
fn persistent_runtime_drain_admitted_turns_waits_for_completion() {
    let runtime = runtime(64);
    assert!(runtime.drain_admitted_turns(Duration::from_millis(50)));

    let scope = ConversationRuntimeScope {
        conversation_id: "conv-drain".into(),
        membership_id: "mem-drain".into(),
        event_id: "evt-drain".into(),
        dispatch_id: "disp-drain".into(),
    };
    let turn = Arc::new(PersistentTurn {
        scope: scope.clone(),
        agent_id: "agent-drain".into(),
        session_id: Mutex::new("sess-drain".into()),
        turn_id: Mutex::new("turn-drain".into()),
        state: Mutex::new(PersistentTurnState::default()),
        cancel_requested: AtomicBool::new(false),
        changed: Condvar::new(),
        store: runtime.inner.store.clone(),
        cache_budget: 1024,
        runtime: Arc::downgrade(&runtime.inner),
        continuity_kind: None,
        admitted_assistant_turn: false,
    });
    runtime
        .inner
        .turns
        .lock()
        .unwrap()
        .insert(scope.dispatch_id.clone(), Arc::clone(&turn));

    // Active turn causes drain to wait and time out if not terminal
    assert!(!runtime.drain_admitted_turns(Duration::from_millis(30)));

    // Once turn becomes terminal, drain succeeds
    let turn_clone = Arc::clone(&turn);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        PersistentConversationRuntime::force_terminal(
            &turn_clone,
            PersistentTerminal {
                ok: true,
                payload: json!({"output": "done"}),
            },
        );
    });
    assert!(runtime.drain_admitted_turns(Duration::from_secs(1)));
}

#[test]
fn host_stop_requested_rejects_new_turn_admission() {
    let runtime = runtime(64);
    assert!(!runtime.is_host_stop_requested());
    runtime.request_host_stop();
    assert!(runtime.is_host_stop_requested());

    let params = json!({
        "agent": "fixture-agent",
        "sessionId": "sess-1",
        "text": "test turn",
    });
    let adapter_err = runtime.open_turn(&params).unwrap_err();
    assert_eq!(adapter_err, RuntimeAdapterError::ConversationDispatchFailed);
}

#[test]
fn host_boot_rearms_persisted_watchdog_deadlines() {
    let store = ConversationStore::open_in_memory().unwrap();
    let owner = Principal {
        id: "human:owner".into(),
        kind: PrincipalKind::Human,
        display_name: "Owner".into(),
        agent_id: None,
        created_at_unix_ms: 1,
    };
    let conversation = store.create_conversation("Project", owner).unwrap();
    let caller = store
        .add_member(
            &conversation.id,
            Principal {
                id: "agent:codex".into(),
                kind: PrincipalKind::Agent,
                display_name: "Codex".into(),
                agent_id: Some("codex".into()),
                created_at_unix_ms: 1,
            },
            MembershipAccess::Member,
        )
        .unwrap();
    let target = store
        .add_member(
            &conversation.id,
            Principal {
                id: "agent:claude-code".into(),
                kind: PrincipalKind::Agent,
                display_name: "Claude Code".into(),
                agent_id: Some("claude-code".into()),
                created_at_unix_ms: 1,
            },
            MembershipAccess::Member,
        )
        .unwrap();
    let claim = store
        .claim_subagent_dispatch(&conversation.id, &caller.id, &target.id, None)
        .unwrap();
    store
        .set_subagent_watchdog_deadline(&claim.id, unix_now_ms() + 60_000)
        .unwrap();

    let runtime = PersistentConversationRuntime::with_cache_budget(store, 1024);
    let armed = runtime
        .inner
        .subagent_watchdog
        .lock()
        .unwrap()
        .contains_key(&claim.id);
    assert!(armed);
}

#[test]
fn live_turn_lookup_tracks_active_memberships() {
    let runtime = runtime(64);
    let store = runtime.inner.store.clone();
    let conversation = store
        .create_conversation(
            "Project",
            Principal {
                id: "human:owner".into(),
                kind: PrincipalKind::Human,
                display_name: "Owner".into(),
                agent_id: None,
                created_at_unix_ms: 1,
            },
        )
        .unwrap();
    let membership = store
        .add_member(
            &conversation.id,
            Principal {
                id: "agent:entry".into(),
                kind: PrincipalKind::Agent,
                display_name: "Entry".into(),
                agent_id: Some("entry-agent".into()),
                created_at_unix_ms: 1,
            },
            MembershipAccess::Member,
        )
        .unwrap();
    let params = json!({
        "agent": "entry-agent",
        "text": "Adaptive Flywheel notice",
        "conversationId": conversation.id,
        "membershipId": membership.id,
    });
    let handle = runtime.open_turn(&params).unwrap();
    assert!(runtime.live_turn_for_membership(&membership.id));
    assert!(!runtime.live_turn_for_membership("membership-elsewhere"));
    runtime.abandon_turn(&handle);
    assert!(!runtime.live_turn_for_membership(&membership.id));
}

#[test]
fn assistant_wake_skips_memberships_with_a_live_turn() {
    let runtime = runtime(64);
    let store = runtime.inner.store.clone();
    let conversation = store
        .create_conversation(
            "Project",
            Principal {
                id: "human:owner".into(),
                kind: PrincipalKind::Human,
                display_name: "Owner".into(),
                agent_id: None,
                created_at_unix_ms: 1,
            },
        )
        .unwrap();
    let membership = store
        .add_member(
            &conversation.id,
            Principal {
                id: "agent:entry".into(),
                kind: PrincipalKind::Agent,
                display_name: "Entry".into(),
                agent_id: Some("entry-agent".into()),
                created_at_unix_ms: 1,
            },
            MembershipAccess::Member,
        )
        .unwrap();
    let params = json!({
        "agent": "entry-agent",
        "text": "Adaptive Flywheel notice",
        "conversationId": conversation.id,
        "membershipId": membership.id,
    });
    let handle = runtime.open_turn(&params).unwrap();
    let port = assistant_wake_port(runtime.clone(), None);
    let notice = json!({
        "kind": "strategy-flow-settled",
        "runId": "run-1",
        "stateId": "greet",
        "stateVisit": 1,
        "mode": "flow",
    });
    let before = runtime.inner.turns.lock().unwrap().len();
    (port.wake)(&conversation.id, &membership.id, &notice).unwrap();
    let after = runtime.inner.turns.lock().unwrap().len();
    assert_eq!(
        before, after,
        "a live membership turn keeps the notice timeline-only"
    );
    runtime.abandon_turn(&handle);
}

#[test]
fn strategy_turn_port_routes_open_through_host_admission() {
    let runtime = runtime(DEFAULT_TURN_CACHE_BYTES);
    let service = ConversationService::from_store(runtime.inner.store.clone());
    let (conversation_id, _owner, agent) = create_designated_group(&service, "Strategy admission");
    let port = strategy_turn_port(runtime.clone(), None);
    let handle = (port.open)(&json!({
        "agent": "codex",
        "text": "run the graph actor",
        "conversationId": conversation_id,
        "membershipId": agent,
        "causationId": "run:strategy-admission",
        "continuityKind": CONTINUITY_KIND_USER_POSTED,
    }))
    .unwrap();
    let turn = runtime.turn(&handle).expect("strategy PersistentTurn");
    assert!(
        turn.admitted_assistant_turn,
        "strategy actor admission must use the host-only turn boundary"
    );
    runtime.abandon_turn(&handle);
}

#[test]
fn persistent_turn_child_work_finishes_through_fake_lowest_codex() {
    let _guard = FAKE_CODEX_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let executable = compile_fake_codex();
    let mut result_path = executable.clone();
    result_path.set_extension("result.json");
    std::fs::write(&result_path, "VERTICAL-CHILD-RECEIPT").unwrap();

    let store = ConversationStore::open_in_memory().unwrap();
    let runtime = PersistentConversationRuntime::new(store.clone());
    let (tx, rx) = std::sync::mpsc::channel::<(String, Value)>();
    let service = ConversationService::from_store(store);
    let send_runtime = runtime.clone();
    let send_executable = executable.clone();
    let service = service.bind_conversation_runtime(PersistentRuntimePorts::new(
        move |params: &Value| {
            let params = with_test_executable(params, &send_executable);
            if params.get("continuityKind").and_then(Value::as_str) == Some("child-work") {
                send_runtime.start_admitted_background(&params, None)
            } else {
                Ok(json!({
                    "ok": true,
                    "accepted": true,
                    "turnHandle": "turn:parent",
                }))
            }
        },
        |_conversation_id: &str| json!([]),
        |_params: &Value| Ok(json!({ "ok": true })),
        move |params: &Value| {
            let conversation_id = params
                .get("conversationId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            Ok(json!({
                "ok": true,
                "output": typed_child_proposal_json(conversation_id),
            }))
        },
        |_request: Value| Ok(json!({})),
    ));
    let hooked = service.clone();
    runtime.set_settlement_hook(move |conversation_id, payload| {
        let result = hooked
            .after_runtime_settlement(conversation_id, payload)
            .map(|_| ())
            .map_err(|err| err.to_string());
        let _ = tx.send((conversation_id.to_owned(), payload.clone()));
        result
    });

    let group = service
        .execute(json!({
            "action": "conversation.create",
            "title": "Vertical parent",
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
                    &typed_child_proposal_json(&conversation_id),
                ),
                "membershipId": agent,
                "causationId": event_id,
                "dispatchId": "dispatch:parent-vertical",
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
    let (settled_conversation, settled_payload) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("fake Codex finish must invoke the settlement hook");
    assert_eq!(settled_conversation, child_id);
    let dispatch_id = settled_payload
        .get("dispatchId")
        .and_then(Value::as_str)
        .expect("finish must stamp dispatchId");
    assert!(settlement_applied(service.store(), &child_id, dispatch_id).unwrap());
    let event = service
        .store()
        .agent_turn_event_for_dispatch(&child_id, dispatch_id)
        .unwrap()
        .expect("canonical child turn event");
    assert_eq!(
        event.author_membership_id.as_deref(),
        Some(child_member.as_str())
    );
    assert_eq!(event.correlation_id.as_deref(), Some(dispatch_id));
    let duplicates = service
        .store()
        .page_events(&child_id, None, 50)
        .unwrap()
        .events
        .iter()
        .filter(|item| item.correlation_id.as_deref() == Some(dispatch_id))
        .count();
    assert_eq!(duplicates, 1, "finish must reuse the admitted turn Event");
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}
