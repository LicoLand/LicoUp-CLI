use super::*;

#[test]
fn persistent_turn_child_work_delivers_granted_source_to_fake_lowest_codex() {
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
    let started_kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let started_kinds_for_send = started_kinds.clone();
    let service = service.bind_conversation_runtime(PersistentRuntimePorts::new(
        move |params: &Value| {
            let kind = params
                .get("continuityKind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            started_kinds_for_send
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .push(kind.clone());
            let params = with_test_executable(params, &send_executable);
            if kind == "child-work" {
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

    let (conversation_id, owner, agent) = create_designated_group(&service, "Vertical grants");
    let secret = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "OUT-OF-SCOPE-SECRET chitchat only",
        }))
        .unwrap();
    let secret_id = secret["event"]["id"].as_str().unwrap().to_owned();
    service
        .execute(json!({
            "action": "conversation.dispatch.after-post",
            "conversationId": conversation_id,
            "eventId": secret_id,
        }))
        .unwrap();
    service
        .after_runtime_settlement(
            &conversation_id,
            &json!({
                "output": assistant_envelope_json(
                    "Ordinary chitchat.",
                    &question_proposal_json(&conversation_id),
                ),
                "membershipId": agent,
                "causationId": secret_id,
                "dispatchId": "dispatch:parent-chitchat",
            }),
        )
        .unwrap();

    let posted = service
        .execute(json!({
            "action": "conversation.message.post",
            "conversationId": conversation_id,
            "authorMembershipId": owner,
            "content": "PRODUCTION-GRANT-SENTINEL prepare notes",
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
                "dispatchId": "dispatch:parent-vertical-grant",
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
    let grants = list_all_parent_grants(service.store()).unwrap();
    assert!(
        grants.iter().any(|grant| {
            grant.recipient_conversation_id == child_id
                && grant.recipient_membership_id == child_member
                && grant
                    .source_refs
                    .iter()
                    .any(|source| source.opaque_id == event_id)
        }),
        "admitted child grant must bind the posted sentinel event"
    );
    assert!(
        !grants.iter().any(|grant| {
            grant
                .source_refs
                .iter()
                .any(|source| source.opaque_id == secret_id)
        }),
        "chitchat without admission must not receive a grant"
    );
    let (settled_conversation, settled_payload) = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("fake Codex finish must invoke the settlement hook");
    assert_eq!(settled_conversation, child_id);
    let dispatch_id = settled_payload
        .get("dispatchId")
        .and_then(Value::as_str)
        .expect("finish must stamp dispatchId");
    assert!(
        started_kinds
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .iter()
            .any(|kind| kind == "child-work"),
        "child-work must reach PersistentTurn start_admitted_background"
    );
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
    let (session_id, turn_id) = runtime
        .inspect_turn(dispatch_id)
        .expect("PersistentTurn remains inspectable after finish");
    assert!(
        !session_id.is_empty() || !turn_id.is_empty(),
        "native session or turn identity must be non-empty"
    );
    let frames = service
        .store()
        .runtime_frames_after(
            &licoup::domain::client_conversation::ConversationRuntimeScope {
                dispatch_id: dispatch_id.to_owned(),
                conversation_id: child_id.clone(),
                membership_id: child_member.clone(),
                event_id: event.id.clone(),
            },
            0,
            i64::MAX as u64,
            64,
        )
        .unwrap();
    assert!(
        !frames.is_empty(),
        "PersistentTurn must persist a non-empty native frame"
    );
    let mut seen = executable.clone();
    seen.set_extension("turn-start.seen");
    let seen = std::fs::read_to_string(&seen).unwrap_or_default();
    assert_eq!(
        seen.trim(),
        "1",
        "lowest fake process must observe the granted sentinel"
    );
    let mut leak = executable.clone();
    leak.set_extension("leak.seen");
    assert!(
        !leak.exists(),
        "lowest fake process must not observe out-of-scope material"
    );
    let _ = std::fs::remove_file(result_path);
    let _ = std::fs::remove_dir_all(executable.parent().unwrap());
}
