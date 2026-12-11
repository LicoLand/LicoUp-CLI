use super::*;

#[test]
fn open_preserves_unpublished_schema_rows_while_initializing() {
    let root = std::env::temp_dir().join(format!("lico-conv-unsupported-{}", Uuid::new_v4()));
    assert_open_preserves_unrecognized_schema(&root, "13", ConversationStore::open);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn open_initializes_existing_empty_or_unrelated_store_without_losing_rows() {
    for seed in [
        "",
        "CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO schema_meta VALUES ('format', 'synthetic'); CREATE TABLE retained_fixture(value TEXT NOT NULL); INSERT INTO retained_fixture VALUES ('synthetic retained data');",
    ] {
        let root = std::env::temp_dir().join(format!("lico-conv-empty-{}", Uuid::new_v4()));
        let database = fixture_database(&root);
        std::fs::create_dir_all(database.parent().unwrap()).unwrap();
        let connection = Connection::open(&database).unwrap();
        connection.execute_batch(seed).unwrap();
        drop(connection);
        let store = ConversationStore::open(&root).unwrap();
        store.checkpoint().unwrap();
        let connection = Connection::open(&database).unwrap();
        assert_eq!(
            connection
                .query_row(
                    "SELECT value FROM schema_meta WHERE key='version'",
                    [],
                    |row| row.get::<_, String>(0)
                )
                .unwrap(),
            CURRENT_SCHEMA_VERSION
        );
        if !seed.is_empty() {
            assert_eq!(
                connection
                    .query_row("SELECT value FROM retained_fixture", [], |row| row
                        .get::<_, String>(0))
                    .unwrap(),
                "synthetic retained data"
            );
        }
        drop(connection);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn open_upgrades_published_schema_without_admission() {
    let root = std::env::temp_dir().join(format!("lico-conv-admission-{}", Uuid::new_v4()));
    std::fs::create_dir_all(fixture_database(&root).parent().unwrap()).unwrap();
    let fixture = open_fixture_connection(&root);
    fixture
        .execute_batch(&released_source::supported_conversation_schema(12))
        .unwrap();
    fixture
        .execute_batch("INSERT INTO schema_meta(key, value) VALUES ('version', '12');")
        .unwrap();
    fixture.close().unwrap();

    // Stateless boot: the ordinary open owns the published upgrade
    // itself instead of rejecting the store behind an admission gate.
    let store = ConversationStore::open(&root).unwrap();
    assert_eq!(schema_version(&root), CURRENT_SCHEMA_VERSION);
    drop(store);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn open_preserves_rows_in_a_wal_backed_unsupported_schema() {
    let root = std::env::temp_dir().join(format!("lico-conv-wal-{}", Uuid::new_v4()));
    let database = fixture_database(&root);
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    let connection = Connection::open(&database).unwrap();
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "wal");
    connection
        .execute_batch(
            "CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO schema_meta VALUES ('version', '13');
                 CREATE TABLE retained_fixture(value TEXT NOT NULL);
                 INSERT INTO retained_fixture VALUES ('synthetic retained data');",
        )
        .unwrap();
    drop(connection);

    let store = ConversationStore::open(&root).unwrap();
    store.checkpoint().unwrap();
    drop(store);

    let connection = Connection::open(&database).unwrap();
    assert_eq!(
        connection
            .query_row(
                "SELECT value FROM schema_meta WHERE key='version'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "13"
    );
    assert_eq!(
        connection
            .query_row("SELECT value FROM retained_fixture", [], |row| row
                .get::<_, String>(0))
            .unwrap(),
        "synthetic retained data"
    );
    drop(connection);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn open_rejects_incomplete_current_schema_without_configuring_sqlite() {
    let root = std::env::temp_dir().join(format!("lico-conv-incomplete-{}", Uuid::new_v4()));
    assert_open_refuses_without_database_changes(
        &root,
        "CREATE TABLE schema_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO schema_meta VALUES ('version', '19');
             CREATE TABLE retained_fixture(value TEXT NOT NULL);
             INSERT INTO retained_fixture VALUES ('synthetic retained data');",
        "conversation_schema_incomplete",
        ConversationStore::open,
    );
}

#[test]
fn open_rejects_missing_current_runtime_column_without_changes() {
    let root = std::env::temp_dir().join(format!("lico-conv-missing-column-{}", Uuid::new_v4()));
    let database = fixture_database(&root);
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    let mut connection = Connection::open(&database).unwrap();
    initialize_schema(&mut connection).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=DELETE;
                 CREATE TABLE retained_fixture(value TEXT NOT NULL);
                 INSERT INTO retained_fixture VALUES ('synthetic retained data');
                 ALTER TABLE events DROP COLUMN finalized;",
        )
        .unwrap();
    let before_layout = database_layout(&connection);
    let before_journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(before_journal_mode, "delete");
    drop(connection);

    let database_before = std::fs::read(&database).unwrap();
    let sidecars_before = ["-wal", "-shm"].map(|suffix| {
        let mut sidecar = database.as_os_str().to_os_string();
        sidecar.push(suffix);
        std::fs::symlink_metadata(Path::new(&sidecar)).is_ok()
    });
    #[cfg(unix)]
    let (before_file_permissions, before_directory_permissions) = {
        use std::os::unix::fs::PermissionsExt;
        (
            std::fs::metadata(&database).unwrap().permissions().mode(),
            std::fs::metadata(database.parent().unwrap())
                .unwrap()
                .permissions()
                .mode(),
        )
    };

    let error = ConversationStore::open(&root).unwrap_err().to_string();
    assert!(error.contains("conversation_schema_incomplete"), "{error}");
    assert_eq!(std::fs::read(&database).unwrap(), database_before);
    let sidecars_after = ["-wal", "-shm"].map(|suffix| {
        let mut sidecar = database.as_os_str().to_os_string();
        sidecar.push(suffix);
        std::fs::symlink_metadata(Path::new(&sidecar)).is_ok()
    });
    assert_eq!(sidecars_after, sidecars_before);
    let connection =
        Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(database_layout(&connection), before_layout);
    assert_eq!(
        connection
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "delete"
    );
    assert_eq!(
        connection
            .query_row("SELECT value FROM retained_fixture", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
        "synthetic retained data"
    );
    drop(connection);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&database).unwrap().permissions().mode(),
            before_file_permissions
        );
        assert_eq!(
            std::fs::metadata(database.parent().unwrap())
                .unwrap()
                .permissions()
                .mode(),
            before_directory_permissions
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn migration_open_preserves_unpublished_schema_rows_while_initializing() {
    let root = std::env::temp_dir().join(format!("lico-conv-migration-{}", Uuid::new_v4()));
    assert_open_preserves_unrecognized_schema(&root, "17", ConversationStore::open_for_migration);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn open_preserves_orphaned_sqlite_sidecars_without_creating_a_database() {
    for suffix in ["-wal", "-shm"] {
        let root = std::env::temp_dir().join(format!(
            "lico-conv-orphan-{}-{}",
            suffix.trim_start_matches('-'),
            Uuid::new_v4()
        ));
        let database = fixture_database(&root);
        std::fs::create_dir_all(database.parent().unwrap()).unwrap();
        let mut sidecar = database.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar = PathBuf::from(sidecar);
        std::fs::write(&sidecar, b"synthetic retained sidecar").unwrap();
        #[cfg(unix)]
        let before_directory_permissions = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(database.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
        };

        assert!(ConversationStore::open(&root).is_err());
        assert!(!database.exists());
        assert_eq!(
            std::fs::read(&sidecar).unwrap(),
            b"synthetic retained sidecar"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(database.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode(),
                before_directory_permissions
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
