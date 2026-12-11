use super::*;

#[test]
fn migrates_v2_reserved_group_and_preserves_everything_else() {
    let root = std::env::temp_dir().join(format!("lico-conv-v2-{}", Uuid::new_v4()));
    std::fs::create_dir_all(fixture_database(&root).parent().unwrap()).unwrap();
    let fixture = open_fixture_connection(&root);
    seed_v2_database(&fixture, false);
    fixture.close().unwrap();

    let custom_before = snapshot_group(&root, "custom-group");
    let store = ConversationStore::open_for_migration(&root).unwrap();
    assert_eq!(schema_version(&root), CURRENT_SCHEMA_VERSION);

    let conversation = store.get("legacy-reserved-group").unwrap();
    assert_eq!(conversation.title, DEFAULT_LOCAL_AGENT_GROUP_TITLE);
    assert!(conversation.pinned);
    assert!(conversation.is_group);
    assert_eq!(conversation.event_count, 9);
    assert_eq!(conversation.memberships.len(), 3);
    let mut by_principal = std::collections::HashMap::new();
    for membership in &conversation.memberships {
        by_principal.insert(membership.principal.id.as_str(), membership);
    }
    assert_eq!(by_principal.len(), 3);
    for principal_id in ["human:local", "agent:one", "agent:two"] {
        let membership = by_principal[principal_id];
        assert_eq!(membership.status, MembershipStatus::Active);
        assert_eq!(membership.left_at_unix_ms, None);
    }

    let remaining: Vec<(String, String, i64)> = store
        .with_connection(|connection| {
            let mut statement = connection
                .prepare(
                    "SELECT id, kind, sequence FROM events
                         WHERE conversation_id=?1 ORDER BY sequence ASC",
                )
                .unwrap();
            let rows = statement
                .query_map(params!["legacy-reserved-group"], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(
        remaining,
        vec![
            ("e1".to_owned(), "message".to_owned(), 1),
            ("e4".to_owned(), "message".to_owned(), 2),
            ("e6".to_owned(), "membership-changed".to_owned(), 3),
            ("e7".to_owned(), "membership-changed".to_owned(), 4),
            ("e8".to_owned(), "message".to_owned(), 5),
            ("e9".to_owned(), "membership-changed".to_owned(), 6),
            ("e10".to_owned(), "membership-changed".to_owned(), 7),
            ("e11".to_owned(), "membership-changed".to_owned(), 8),
            ("e12".to_owned(), "membership-changed".to_owned(), 9),
        ]
    );

    let search: Vec<(String, String)> = store
        .with_connection(|connection| {
            let mut statement = connection
                .prepare(
                    "SELECT event_id, content FROM event_search
                         WHERE conversation_id=?1 ORDER BY rowid",
                )
                .unwrap();
            let rows = statement
                .query_map(params!["legacy-reserved-group"], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
        })
        .unwrap();
    assert_eq!(
        search,
        vec![
            ("e1".to_owned(), "first hello".to_owned()),
            ("e4".to_owned(), "middle message".to_owned()),
            ("e8".to_owned(), "final hello".to_owned()),
        ]
    );

    assert_eq!(snapshot_group(&root, "custom-group"), custom_before);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reopening_a_newer_continuity_schema_version_is_tolerated() {
    let root = std::env::temp_dir().join(format!("lico-conv-newer-cont-{}", Uuid::new_v4()));
    let store = ConversationStore::open(&root).unwrap();
    store.ensure_continuity_migrated().unwrap();
    store
        .with_connection(|connection| {
            connection.execute(
                "UPDATE continuity_schema SET value='99' WHERE key='version'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    store.checkpoint().unwrap();
    drop(store);

    // A newer owner wrote the continuity marker: reopening tolerates and
    // preserves it exactly like the forward schema_meta boundary does.
    let reopened = ConversationStore::open(&root).unwrap();
    reopened
        .with_connection(|connection| {
            let version: String = connection.query_row(
                "SELECT value FROM continuity_schema WHERE key='version'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(version, "99");
            Ok(())
        })
        .unwrap();
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reopening_current_schema_and_legacy_import_closure_are_no_ops() {
    let root = std::env::temp_dir().join(format!("lico-conv-v4-{}", Uuid::new_v4()));
    std::fs::create_dir_all(fixture_database(&root).parent().unwrap()).unwrap();
    let fixture = open_fixture_connection(&root);
    seed_v2_database(&fixture, false);
    fixture.close().unwrap();

    let store = ConversationStore::open_for_migration(&root).unwrap();
    let after_first_open = snapshot_database(&root);
    drop(store);
    let reopened = ConversationStore::open(&root).unwrap();
    assert_eq!(snapshot_database(&root), after_first_open);
    reopened
        .normalize_reserved_default_group_after_legacy_import()
        .unwrap();
    assert_eq!(snapshot_database(&root), after_first_open);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn failed_v3_migration_rolls_back_and_retry_succeeds() {
    let root = std::env::temp_dir().join(format!("lico-conv-rollback-{}", Uuid::new_v4()));
    std::fs::create_dir_all(fixture_database(&root).parent().unwrap()).unwrap();
    let fixture = open_fixture_connection(&root);
    seed_v2_database(&fixture, true);
    fixture.close().unwrap();

    assert!(ConversationStore::open_for_migration(&root).is_err());
    assert_eq!(schema_version(&root), "2");
    let check = open_fixture_connection(&root);
    let event_count: i64 = check
        .query_row(
            "SELECT COUNT(*) FROM events WHERE conversation_id='legacy-reserved-group'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(event_count, 12);
    let m_two: String = check
        .query_row(
            "SELECT status FROM memberships WHERE id='m-two'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(m_two, "left");
    let automatic_survived: i64 = check
        .query_row(
            "SELECT COUNT(*) FROM events WHERE id IN ('e2','e3','e5')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(automatic_survived, 3);
    check
        .execute_batch(
            "DROP TABLE schema_meta;
                 CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO schema_meta(key, value) VALUES ('version', '2');",
        )
        .unwrap();
    drop(check);

    let store = ConversationStore::open_for_migration(&root).unwrap();
    assert_eq!(schema_version(&root), CURRENT_SCHEMA_VERSION);
    let conversation = store.get("legacy-reserved-group").unwrap();
    assert_eq!(conversation.event_count, 9);
    for membership in conversation.memberships {
        assert_eq!(membership.status, MembershipStatus::Active);
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn published_store_upgrade_creates_dispatch_delivery_storage() {
    let root =
        std::env::temp_dir().join(format!("lico-conv-published-delivery-{}", Uuid::new_v4()));
    std::fs::create_dir_all(fixture_database(&root).parent().unwrap()).unwrap();
    let store = ConversationStore::open_for_migration(&root).unwrap();
    assert_eq!(schema_version(&root), CURRENT_SCHEMA_VERSION);
    drop(store);

    let fixture = open_fixture_connection(&root);
    fixture
        .execute_batch(
            "DROP TABLE subagent_dispatch_deliveries;
                 UPDATE schema_meta SET value='12' WHERE key='version';",
        )
        .unwrap();
    fixture.close().unwrap();

    let store = ConversationStore::open_for_migration(&root).unwrap();
    store
        .with_connection(|connection| {
            connection
                .query_row(
                    "SELECT COUNT(*) FROM subagent_dispatch_deliveries",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
            Ok(())
        })
        .unwrap();
    drop(store);
    ConversationStore::open(&root).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn migrates_v5_conversations_to_durable_strategy_selection() {
    let root = std::env::temp_dir().join(format!("lico-conv-v5-{}", Uuid::new_v4()));
    std::fs::create_dir_all(fixture_database(&root).parent().unwrap()).unwrap();
    let fixture = open_fixture_connection(&root);
    fixture
        .execute_batch(&released_source::supported_conversation_schema(5))
        .unwrap();
    fixture
        .execute_batch(
            "INSERT INTO schema_meta(key, value) VALUES ('version', '5');
                 INSERT INTO conversations(id,title,created_at,updated_at)
                 VALUES ('retained-conversation','Synthetic retained title',1,1);",
        )
        .unwrap();
    fixture.close().unwrap();

    let store = ConversationStore::open_for_migration(&root).unwrap();
    assert_eq!(schema_version(&root), CURRENT_SCHEMA_VERSION);
    let has_strategy_revision = store
        .with_connection(|connection| {
            let mut statement = connection.prepare("PRAGMA table_info(conversations)")?;
            Ok(statement
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .iter()
                .any(|column| column == "strategy_revision"))
        })
        .unwrap();
    assert!(has_strategy_revision);
    assert_eq!(
        store.get("retained-conversation").unwrap().title,
        "Synthetic retained title"
    );

    drop(store);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn fresh_install_stays_empty_and_closure_is_a_no_op() {
    let root = std::env::temp_dir().join(format!("lico-conv-fresh-{}", Uuid::new_v4()));
    let store = ConversationStore::open(&root).unwrap();
    assert!(store.list(false).unwrap().is_empty());
    assert!(store.get(DEFAULT_LOCAL_AGENT_GROUP_ID).is_err());
    store
        .normalize_reserved_default_group_after_legacy_import()
        .unwrap();
    assert!(store.list(false).unwrap().is_empty());
    assert!(store.get(DEFAULT_LOCAL_AGENT_GROUP_ID).is_err());
    assert_eq!(schema_version(&root), CURRENT_SCHEMA_VERSION);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn default_local_group_adopts_legacy_identity_without_losing_content() {
    let store = ConversationStore::open_in_memory().unwrap();
    let legacy = store
        .create_group_with_id("legacy-local-group", "Lico", owner())
        .unwrap();
    store
        .source_link(&legacy.id, "group", DEFAULT_LOCAL_AGENT_GROUP_ID)
        .unwrap();
    let owner = legacy.memberships[0].id.clone();
    store
        .append_event(
            &legacy.id,
            Some(&owner),
            EventKind::Message,
            &[NewEventPart {
                id: String::new(),
                kind: EventPartKind::Text,
                content: "kept".into(),
            }],
            None,
            None,
            true,
        )
        .unwrap();

    let local = store.ensure_default_local_group().unwrap();

    assert_eq!(local.id, DEFAULT_LOCAL_AGENT_GROUP_ID);
    assert_eq!(local.title, DEFAULT_LOCAL_AGENT_GROUP_TITLE);
    assert_eq!(local.event_count, 1);
    assert_eq!(local.memberships.len(), 1);
    assert_eq!(store.list(false).unwrap().len(), 1);
    assert!(store.get("legacy-local-group").is_err());
    assert_eq!(
        store
            .page_events(DEFAULT_LOCAL_AGENT_GROUP_ID, None, 10)
            .unwrap()
            .events[0]
            .parts[0]
            .content,
        "kept"
    );
}

#[test]
fn runtime_message_chunks_become_visible_text_parts() {
    let store = ConversationStore::open_in_memory().unwrap();
    let conversation = store.create_conversation("Project", owner()).unwrap();
    let agent = store
        .add_member(
            &conversation.id,
            Principal {
                id: "agent:one".into(),
                kind: PrincipalKind::Agent,
                display_name: "One".into(),
                agent_id: Some("one".into()),
                created_at_unix_ms: 1,
            },
            MembershipAccess::Member,
        )
        .unwrap();
    let scope = store
        .prepare_runtime_dispatch(
            "one",
            "",
            "hello",
            Some(&conversation.id),
            Some(&agent.id),
            Some("event:user"),
            None,
        )
        .unwrap();
    store
        .append_runtime_frame(
            &scope,
            1,
            &serde_json::json!({
                "event": "agent.message.chunk",
                "sessionId": "session-1",
                "turnId": "turn-1",
                "payload": {"messageUnit": "1", "text": "Hel"}
            }),
        )
        .unwrap();
    store
        .append_runtime_frame(
            &scope,
            2,
            &serde_json::json!({
                "event": "agent.message.chunk",
                "sessionId": "session-1",
                "turnId": "turn-1",
                "payload": {"messageUnit": "1", "text": "l"}
            }),
        )
        .unwrap();
    store
        .append_runtime_frame(
            &scope,
            3,
            &serde_json::json!({
                "event": "agent.message.completed",
                "sessionId": "session-1",
                "turnId": "turn-1",
                "payload": {"messageUnit": "1", "text": "Hello"}
            }),
        )
        .unwrap();
    store
        .append_runtime_frame(
            &scope,
            4,
            &serde_json::json!({
                "event": "agent.message.chunk",
                "sessionId": "session-1",
                "turnId": "turn-1",
                "payload": {"messageUnit": "2", "text": "Wor"}
            }),
        )
        .unwrap();
    store
        .append_runtime_frame(
            &scope,
            5,
            &serde_json::json!({
                "event": "agent.message.completed",
                "sessionId": "session-1",
                "turnId": "turn-1",
                "payload": {"messageUnit": "2", "text": "World"}
            }),
        )
        .unwrap();
    store
        .finish_runtime_dispatch(
            &scope,
            &serde_json::json!({"output": "World"}),
            DispatchState::Completed,
            None,
        )
        .unwrap();
    let event = store
        .page_events(&conversation.id, None, 50)
        .unwrap()
        .events
        .into_iter()
        .find(|candidate| candidate.id == scope.event_id)
        .unwrap();
    let text = event
        .parts
        .iter()
        .filter(|part| part.kind == EventPartKind::Text)
        .map(|part| part.content.as_str())
        .collect::<String>();
    assert_eq!(text, "HelloWorld");
    // Canonical Event Parts stay intact: each chunk keeps its own part
    // identity and ordinal instead of being folded into one aggregate
    // part at readback time.
    let text_parts: Vec<_> = event
        .parts
        .iter()
        .filter(|part| part.kind == EventPartKind::Text)
        .collect();
    assert_eq!(text_parts.len(), 5);
    assert_eq!(text_parts[0].content, "Hel");
    assert_eq!(text_parts[1].content, "l");
    assert_eq!(text_parts[2].content, "o");
    assert_eq!(text_parts[3].content, "Wor");
    assert_eq!(text_parts[4].content, "ld");
    assert!(text_parts[0].ordinal < text_parts[1].ordinal);
    assert_ne!(text_parts[0].id, text_parts[1].id);
    assert_eq!(
        event
            .parts
            .iter()
            .filter(|part| part.content == r#"{"messageUnit":"1"}"#)
            .count(),
        1
    );
    assert_eq!(
        event
            .parts
            .iter()
            .filter(|part| part.content == r#"{"messageUnit":"2"}"#)
            .count(),
        1
    );
}
