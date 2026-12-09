use crate::model::CatalogSnapshot;
use anyhow::{Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const STORE_SCHEMA: &str = "v0.0.1:licoup:catalog-cache-store-1";
const LEGACY_IMPORT_META_KEY: &str = "legacy_partitions_sha256";
const MAX_STORE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PARTITIONS: usize = 64;
const MAX_TOOLS_PER_PARTITION: usize = 4096;

/// Cache layout: one row per partition key in a SQLite store. Each flush
/// touches only the named partition instead of serializing every unrelated
/// partition, and the single transaction keeps the replace and the capacity
/// bound atomic. `partitions.json` is the retired pre-SQLite layout: a file
/// left by an older release is imported into the store on open so saved
/// revisions and reconnect fences survive the upgrade, and the file itself
/// is left in place for a downgrade to read.
pub struct CatalogCacheStore {
    root: PathBuf,
    connection: Mutex<Connection>,
}

/// The envelope the retired file store wrote. Mirrors its serde contract so
/// an upgrade can read exactly what a downgrade would read.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LegacyStoreEnvelope {
    schema_version: String,
    partitions: Vec<CatalogSnapshot>,
}

impl CatalogCacheStore {
    pub fn open(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        }
        let connection = Connection::open(root.join("partitions.db"))?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta(
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS partitions(
                 partition_key TEXT PRIMARY KEY,
                 snapshot TEXT NOT NULL
             );",
        )?;
        connection.execute(
            "INSERT INTO meta(key, value) VALUES('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![STORE_SCHEMA],
        )?;
        let store = Self {
            root,
            connection: Mutex::new(connection),
        };
        store.import_legacy_partitions()?;
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Merges a `partitions.json` left by the pre-SQLite layout into the
    /// store. Every importable snapshot lands in one transaction together
    /// with the processed-file digest, so an interrupted open simply retries
    /// and a rerun skips a file it already merged. Rows the store already
    /// holds keep precedence — they reflect the newer runtime — while a file
    /// rewritten by a downgrade has a different digest and is imported again.
    /// A file that does not parse, names a foreign schema, or would overflow
    /// the capacity bound is left untouched for a downgrade to read.
    fn import_legacy_partitions(&self) -> Result<()> {
        let path = self.root.join("partitions.json");
        let Ok(bytes) = fs::read(&path) else {
            return Ok(());
        };
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("catalog_cache_store_lock_failed"))?;
        let processed: Option<String> = connection
            .query_row(
                "SELECT value FROM meta WHERE key=?1",
                params![LEGACY_IMPORT_META_KEY],
                |row| row.get(0),
            )
            .optional()?;
        if processed.as_deref() == Some(digest.as_str()) {
            return Ok(());
        }
        let snapshots = legacy_import_candidates(&bytes);
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(snapshots) = snapshots {
            let existing: HashSet<String> = {
                let mut statement = transaction.prepare("SELECT partition_key FROM partitions")?;
                statement
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            let additional = snapshots
                .iter()
                .filter(|snapshot| !existing.contains(&snapshot.partition_key))
                .count();
            if existing.len() + additional <= MAX_PARTITIONS {
                for snapshot in snapshots {
                    // OR IGNORE: a row the store already holds is newer
                    // runtime state than anything the retired file recorded.
                    transaction.execute(
                        "INSERT OR IGNORE INTO partitions(partition_key, snapshot)
                         VALUES(?1, ?2)",
                        params![snapshot.partition_key, serde_json::to_string(&snapshot)?],
                    )?;
                }
            }
        }
        transaction.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)",
            params![LEGACY_IMPORT_META_KEY, digest],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn persist_partition(&self, snapshot: &CatalogSnapshot) -> Result<()> {
        validate_snapshot(snapshot)?;
        let content = serde_json::to_string(snapshot)?;
        ensure!(
            content.len() <= MAX_STORE_BYTES,
            "catalog_cache_store_oversized"
        );
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("catalog_cache_store_lock_failed"))?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // INSERT OR REPLACE reinserts the row, so a refreshed partition keeps
        // the most-recent-last ordering the file layout had.
        transaction.execute(
            "INSERT OR REPLACE INTO partitions(partition_key, snapshot)
             VALUES(?1, ?2)",
            params![snapshot.partition_key, content],
        )?;
        let count: i64 =
            transaction.query_row("SELECT COUNT(*) FROM partitions", [], |row| row.get(0))?;
        ensure!(
            count <= MAX_PARTITIONS as i64,
            "catalog_cache_store_capacity"
        );
        transaction.commit()?;
        Ok(())
    }

    pub fn remove_partition(&self, partition_key: &str) -> Result<()> {
        let key = partition_key.trim();
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("catalog_cache_store_lock_failed"))?;
        connection.execute(
            "DELETE FROM partitions WHERE partition_key=?1",
            params![key],
        )?;
        Ok(())
    }

    pub fn purge_all(&self) -> Result<()> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("catalog_cache_store_lock_failed"))?;
        connection.execute("DELETE FROM partitions", [])?;
        drop(connection);
        // The retired pre-SQLite file layout is cleared alongside the store so
        // a downgrade never resurrects purged partitions.
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("partitions.json") {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    pub fn load_partitions(&self) -> Result<Vec<CatalogSnapshot>> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| anyhow!("catalog_cache_store_lock_failed"))?;
        let schema: Option<String> = connection
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        ensure!(
            schema.as_deref() == Some(STORE_SCHEMA),
            "catalog_cache_store_schema_unknown"
        );
        let mut statement =
            connection.prepare("SELECT snapshot FROM partitions ORDER BY rowid ASC")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut partitions = Vec::new();
        for row in rows {
            let content = row?;
            ensure!(
                content.len() <= MAX_STORE_BYTES,
                "catalog_cache_store_oversized"
            );
            let snapshot: CatalogSnapshot = serde_json::from_str(&content)
                .map_err(|_| anyhow!("catalog_cache_store_invalid"))?;
            validate_snapshot(&snapshot)?;
            partitions.push(snapshot);
        }
        ensure!(
            partitions.len() <= MAX_PARTITIONS,
            "catalog_cache_store_capacity"
        );
        Ok(partitions)
    }
}

fn validate_snapshot(snapshot: &CatalogSnapshot) -> Result<()> {
    ensure!(
        !snapshot.partition_key.trim().is_empty(),
        "catalog_cache_store_partition_invalid"
    );
    ensure!(
        snapshot.source_revision >= 0 && snapshot.audience_revision >= 0,
        "catalog_cache_store_revision_invalid"
    );
    ensure!(
        !snapshot.catalog_revision.trim().is_empty(),
        "catalog_cache_store_revision_invalid"
    );
    ensure!(
        snapshot.tools.len() <= MAX_TOOLS_PER_PARTITION,
        "catalog_cache_store_tool_capacity"
    );
    ensure!(
        snapshot.tool_count == snapshot.tools.len(),
        "catalog_cache_store_tool_count_invalid"
    );
    let mut names = HashSet::new();
    for tool in &snapshot.tools {
        ensure!(
            !tool.name.trim().is_empty(),
            "catalog_cache_store_tool_invalid"
        );
        ensure!(
            names.insert(tool.name.clone()),
            "catalog_cache_store_duplicate_tool"
        );
    }
    let expected = crate::model::digest_catalog_snapshot(
        &snapshot.partition_key,
        snapshot.source_revision,
        &snapshot.catalog_revision,
        snapshot.audience_revision,
        &snapshot.tools,
    );
    ensure!(
        snapshot.digest == expected,
        "catalog_cache_store_digest_mismatch"
    );
    Ok(())
}

/// The snapshots a legacy `partitions.json` contributes: `None` when the
/// bytes are not a readable envelope of this schema, otherwise the
/// per-snapshot-valid subset. Duplicate keys resolve to the last occurrence,
/// the same "most recent wins" the retired writer produced by re-appending
/// the partition on every flush.
fn legacy_import_candidates(bytes: &[u8]) -> Option<Vec<CatalogSnapshot>> {
    if bytes.len() > MAX_STORE_BYTES {
        return None;
    }
    let envelope: LegacyStoreEnvelope = serde_json::from_slice(bytes).ok()?;
    if envelope.schema_version != STORE_SCHEMA || envelope.partitions.len() > MAX_PARTITIONS {
        return None;
    }
    let mut last: HashMap<String, usize> = HashMap::new();
    for (index, snapshot) in envelope.partitions.iter().enumerate() {
        last.insert(snapshot.partition_key.clone(), index);
    }
    let snapshots = envelope
        .partitions
        .into_iter()
        .enumerate()
        .filter(|(index, snapshot)| {
            last[snapshot.partition_key.as_str()] == *index && validate_snapshot(snapshot).is_ok()
        })
        .map(|(_, snapshot)| snapshot)
        .collect();
    Some(snapshots)
}
