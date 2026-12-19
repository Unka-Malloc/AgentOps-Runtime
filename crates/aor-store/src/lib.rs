//! aor-store — production SQLite implementation of `aor::Store`.
//!
//! `SqliteStore` is the runtime's durable evidence store: gate records,
//! raw observations, threshold counters, tracked todos and curated memory
//! all persist to one SQLite database. Ordering matches
//! `aor::mem::MemStore`: `records` and `memory` return newest-first.
//! Records carry the host trace id behind `idx_records_trace_ts`, so
//! `Store::records_by_trace` projects one trace without scanning the
//! whole ledger.
//!
//! This crate is shared machinery, not a gate — it declares no
//! `DESCRIPTOR` and implements no `Gate`.

use aor::{Enforcement, Error, MemoryEntry, Record, Severity, Store, Todo};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Current schema version. Bump and append a migration step on change.
const SCHEMA_VERSION: i64 = 3;

const MIGRATION_V1: &str = "
CREATE TABLE IF NOT EXISTS records(
    id INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    gate TEXT NOT NULL,
    channel TEXT,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    artifact TEXT
);
CREATE INDEX IF NOT EXISTS idx_records_gate_ts ON records(gate, ts_ms);

CREATE TABLE IF NOT EXISTS observations(
    id INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS counters(
    \"key\" TEXT NOT NULL,
    ts_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_counters_key_ts ON counters(\"key\", ts_ms);

CREATE TABLE IF NOT EXISTS todos(
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    state TEXT NOT NULL,
    owner TEXT,
    updated_ms INTEGER NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_todos_state ON todos(state);

CREATE TABLE IF NOT EXISTS memory(
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    tags TEXT,
    source TEXT,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_kind ON memory(kind);
";

/// v2: the observation stream becomes tamper-evident — each row carries
/// the previous row's checksum and its own, so rewrite/reorder/delete
/// inside the log breaks the chain and is detectable offline.
const MIGRATION_V2: &str = "
ALTER TABLE observations ADD COLUMN prev TEXT;
ALTER TABLE observations ADD COLUMN hash TEXT;
";

/// v3: records carry the host trace they belong to, indexed so a ledger
/// query for one trace does not scan every record.
const MIGRATION_V3: &str = "
ALTER TABLE records ADD COLUMN trace_id TEXT;
CREATE INDEX IF NOT EXISTS idx_records_trace_ts ON records(trace_id, ts_ms);
";

fn err(e: impl std::fmt::Display) -> Error {
    Error::msg(e.to_string())
}

/// SQLite-backed `aor::Store`. Cheap to share: the connection lives
/// behind a `Mutex` (`rusqlite::Connection` is `Send` but not `Sync`),
/// so the store itself is `Send + Sync` as the `Store` trait requires.
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    /// Open (creating if needed) the database at `path` and run pending
    /// migrations. Parent directories are created. Use `":memory:"` for
    /// an ephemeral database.
    pub fn open(path: impl AsRef<Path>) -> aor::Result<SqliteStore> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(err)?;
            }
        }
        let mut conn = Connection::open(path).map_err(err)?;
        migrate(&mut conn)?;
        Ok(SqliteStore {
            conn: Mutex::new(conn),
        })
    }

    /// `$AGENTOPS_HOME/agentops.db`, or `~/.agentops/agentops.db` when
    /// `AGENTOPS_HOME` is unset.
    pub fn default_path() -> PathBuf {
        if let Some(home) = std::env::var_os("AGENTOPS_HOME") {
            return PathBuf::from(home).join("agentops.db");
        }
        home_dir().join(".agentops").join("agentops.db")
    }

    fn lock(&self) -> aor::Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(err)
    }
}

/// FNV-1a 64-bit checksum over `prev | ts | kind | detail`. This is a
/// tamper-evidence chain, not a signature: it detects local edits,
/// reordering and mid-log deletion; it does not prove authorship.
fn chain_hash(prev: &str, ts_ms: u64, kind: &str, detail: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in prev
        .as_bytes()
        .iter()
        .chain(ts_ms.to_be_bytes().iter())
        .chain(kind.as_bytes().iter())
        .chain(detail.as_bytes().iter())
    {
        h ^= u64::from(*byte);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// One row's chain state for `verify_chain`.
struct ChainRow {
    id: i64,
    ts_ms: i64,
    kind: String,
    detail: String,
    prev: Option<String>,
    hash: Option<String>,
}

/// Outcome of walking the observation chain.
pub struct ChainReport {
    pub checked: u64,
    /// Rows written before the chain existed (hash NULL); they anchor
    /// nothing and are reported, not verified.
    pub legacy: u64,
    /// First row whose stored `prev`/`hash` disagree with recomputation.
    pub broken_at: Option<i64>,
}

impl SqliteStore {
    /// Re-walk the observation stream and recompute every checksum.
    /// The first chained row must reference empty history; every later
    /// row must reference the previous row's hash.
    pub fn verify_chain(&self) -> aor::Result<ChainReport> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT id, ts_ms, kind, detail, prev, hash FROM observations ORDER BY id")
            .map_err(err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ChainRow {
                    id: row.get(0)?,
                    ts_ms: row.get(1)?,
                    kind: row.get(2)?,
                    detail: row.get(3)?,
                    prev: row.get(4)?,
                    hash: row.get(5)?,
                })
            })
            .map_err(err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(err)?;
        let mut report = ChainReport {
            checked: 0,
            legacy: 0,
            broken_at: None,
        };
        let mut expected_prev = String::new();
        let mut chaining = false;
        for row in &rows {
            let (Some(prev), Some(hash)) = (&row.prev, &row.hash) else {
                if chaining {
                    // An unchained row inside the chain means something
                    // wrote past `append_observation` — that is a break.
                    report.broken_at = Some(row.id);
                    break;
                }
                report.legacy += 1;
                continue;
            };
            if !chaining && !prev.is_empty() {
                report.broken_at = Some(row.id);
                break;
            }
            chaining = true;
            report.checked += 1;
            if *prev != expected_prev
                || *hash != chain_hash(prev, row.ts_ms as u64, &row.kind, &row.detail)
            {
                report.broken_at = Some(row.id);
                break;
            }
            expected_prev = hash.clone();
        }
        Ok(report)
    }
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn migrate(conn: &mut Connection) -> aor::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations(
            version INTEGER PRIMARY KEY,
            applied_ms INTEGER NOT NULL
        );",
    )
    .map_err(err)?;
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(err)?;
    if version < 1 {
        let tx = conn.transaction().map_err(err)?;
        tx.execute_batch(MIGRATION_V1).map_err(err)?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_ms) VALUES (1, ?1)",
            params![aor::now_ms() as i64],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
    }
    if version < 2 {
        let tx = conn.transaction().map_err(err)?;
        tx.execute_batch(MIGRATION_V2).map_err(err)?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_ms) VALUES (2, ?1)",
            params![aor::now_ms() as i64],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
    }
    if version < 3 {
        let tx = conn.transaction().map_err(err)?;
        tx.execute_batch(MIGRATION_V3).map_err(err)?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_ms) VALUES (3, ?1)",
            params![aor::now_ms() as i64],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
    }
    // Only stamp the header when a migration actually ran — an
    // unconditional pragma_update turns every read-only open into a
    // committed write.
    if version < SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(err)?;
    }
    Ok(())
}

// Enums persist as their serde kebab-case text ("warn", "managed-dispatch").
fn severity_to(sev: &Severity) -> aor::Result<String> {
    match serde_json::to_value(sev).map_err(err)? {
        serde_json::Value::String(s) => Ok(s),
        _ => Err(Error::msg("severity did not serialize to a string")),
    }
}

fn severity_from(s: String) -> aor::Result<Severity> {
    serde_json::from_value(serde_json::Value::String(s)).map_err(err)
}

fn channel_to(ch: &Enforcement) -> aor::Result<String> {
    match serde_json::to_value(ch).map_err(err)? {
        serde_json::Value::String(s) => Ok(s),
        _ => Err(Error::msg("channel did not serialize to a string")),
    }
}

fn channel_from(s: String) -> aor::Result<Enforcement> {
    serde_json::from_value(serde_json::Value::String(s)).map_err(err)
}

impl Store for SqliteStore {
    fn append_record(&self, r: &Record) -> aor::Result<i64> {
        let conn = self.lock()?;
        let channel = r.channel.as_ref().map(channel_to).transpose()?;
        conn.execute(
            "INSERT INTO records(ts_ms, gate, channel, severity, summary, artifact, trace_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                r.ts_ms as i64,
                r.gate,
                channel,
                severity_to(&r.severity)?,
                r.summary,
                r.artifact,
                r.trace_id
            ],
        )
        .map_err(err)?;
        Ok(conn.last_insert_rowid())
    }

    fn records(&self, gate: Option<&str>, limit: usize) -> aor::Result<Vec<Record>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, ts_ms, gate, channel, severity, summary, artifact, trace_id
                 FROM records
                 WHERE (?1 IS NULL OR gate = ?1)
                 ORDER BY id DESC
                 LIMIT ?2",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map(params![gate, limit as i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            })
            .map_err(err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts_ms, gate, channel, severity, summary, artifact, trace_id) =
                row.map_err(err)?;
            out.push(Record {
                id,
                ts_ms: ts_ms as u64,
                gate,
                channel: channel.map(channel_from).transpose()?,
                severity: severity_from(severity)?,
                summary,
                artifact,
                trace_id,
            });
        }
        Ok(out)
    }

    fn records_by_trace(&self, trace_id: &str, limit: usize) -> aor::Result<Vec<Record>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, ts_ms, gate, channel, severity, summary, artifact, trace_id
                 FROM records
                 WHERE trace_id = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map(params![trace_id, limit as i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            })
            .map_err(err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts_ms, gate, channel, severity, summary, artifact, trace_id) =
                row.map_err(err)?;
            out.push(Record {
                id,
                ts_ms: ts_ms as u64,
                gate,
                channel: channel.map(channel_from).transpose()?,
                severity: severity_from(severity)?,
                summary,
                artifact,
                trace_id,
            });
        }
        Ok(out)
    }

    fn append_observation(
        &self,
        kind: &str,
        detail: &serde_json::Value,
        ts_ms: u64,
    ) -> aor::Result<i64> {
        let conn = self.lock()?;
        let detail = serde_json::to_string(detail).map_err(err)?;
        // An empty table and a real query error must not look alike: a
        // swallowed error would silently re-anchor the hash chain.
        let prev: String = conn
            .query_row(
                "SELECT COALESCE(hash, '') FROM observations ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(err)?
            .unwrap_or_default();
        let hash = chain_hash(&prev, ts_ms, kind, &detail);
        conn.execute(
            "INSERT INTO observations(ts_ms, kind, detail, prev, hash)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ts_ms as i64, kind, detail, prev, hash],
        )
        .map_err(err)?;
        Ok(conn.last_insert_rowid())
    }

    fn counter_hit(&self, key: &str, ts_ms: u64) -> aor::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO counters(\"key\", ts_ms) VALUES (?1, ?2)",
            params![key, ts_ms as i64],
        )
        .map_err(err)?;
        Ok(())
    }

    fn counter_count(&self, key: &str, since_ms: u64) -> aor::Result<u64> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM counters WHERE \"key\" = ?1 AND ts_ms >= ?2",
                params![key, since_ms as i64],
                |row| row.get(0),
            )
            .map_err(err)?;
        Ok(n as u64)
    }

    fn upsert_todo(&self, t: &Todo) -> aor::Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO todos(id, title, state, owner, updated_ms, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 title = excluded.title,
                 state = excluded.state,
                 owner = excluded.owner,
                 updated_ms = excluded.updated_ms,
                 detail = excluded.detail",
            params![
                t.id,
                t.title,
                t.state,
                t.owner,
                t.updated_ms as i64,
                serde_json::to_string(&t.detail).map_err(err)?
            ],
        )
        .map_err(err)?;
        Ok(())
    }

    fn todos(&self, state: Option<&str>) -> aor::Result<Vec<Todo>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, title, state, owner, updated_ms, detail
                 FROM todos
                 WHERE (?1 IS NULL OR state = ?1)
                 ORDER BY rowid",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map(params![state], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, title, state, owner, updated_ms, detail) = row.map_err(err)?;
            out.push(Todo {
                id,
                title,
                state,
                owner,
                updated_ms: updated_ms as u64,
                detail: detail
                    .map(|s| serde_json::from_str(&s).unwrap_or(serde_json::Value::Null))
                    .unwrap_or(serde_json::Value::Null),
            });
        }
        Ok(out)
    }

    fn append_memory(&self, m: &MemoryEntry) -> aor::Result<i64> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO memory(kind, title, body, tags, source, created_ms, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                m.kind,
                m.title,
                m.body,
                serde_json::to_string(&m.tags).map_err(err)?,
                m.source,
                m.created_ms as i64,
                m.updated_ms as i64
            ],
        )
        .map_err(err)?;
        Ok(conn.last_insert_rowid())
    }

    fn memory(&self, kind: Option<&str>, limit: usize) -> aor::Result<Vec<MemoryEntry>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, title, body, tags, source, created_ms, updated_ms
                 FROM memory
                 WHERE (?1 IS NULL OR kind = ?1)
                 ORDER BY id DESC
                 LIMIT ?2",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map(params![kind, limit as i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })
            .map_err(err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, kind, title, body, tags, source, created_ms, updated_ms) = row.map_err(err)?;
            out.push(MemoryEntry {
                id,
                kind,
                title,
                body,
                tags: tags
                    .map(|s| serde_json::from_str(&s).unwrap_or_default())
                    .unwrap_or_default(),
                source,
                created_ms: created_ms as u64,
                updated_ms: updated_ms as u64,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agentops.db");
        (dir, path)
    }

    fn record(gate: &str, summary: &str, ts_ms: u64) -> Record {
        Record {
            id: 0,
            ts_ms,
            gate: gate.to_string(),
            channel: Some(Enforcement::ManagedDispatch),
            severity: Severity::Warn,
            summary: summary.to_string(),
            artifact: Some(format!("artifacts/{summary}.md")),
            trace_id: None,
        }
    }

    fn traced_record(gate: &str, summary: &str, ts_ms: u64, trace_id: &str) -> Record {
        Record {
            trace_id: Some(trace_id.to_string()),
            ..record(gate, summary, ts_ms)
        }
    }

    #[test]
    fn open_creates_schema_and_roundtrips() {
        let (_dir, path) = db_path();
        let store = SqliteStore::open(&path).unwrap();

        // record
        let rid = store
            .append_record(&record("handoff", "first", 1_000))
            .unwrap();
        assert_eq!(rid, 1);
        let recs = store.records(None, 10).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].id, rid);
        assert_eq!(recs[0].ts_ms, 1_000);
        assert_eq!(recs[0].gate, "handoff");
        assert_eq!(recs[0].channel, Some(Enforcement::ManagedDispatch));
        assert_eq!(recs[0].severity, Severity::Warn);
        assert_eq!(recs[0].summary, "first");
        assert_eq!(recs[0].artifact.as_deref(), Some("artifacts/first.md"));

        // observation (no trait query — verify the stored row directly)
        let oid = store
            .append_observation("tool-call", &serde_json::json!({"tool": "sh"}), 1_500)
            .unwrap();
        assert_eq!(oid, 1);
        {
            let conn = store.conn.lock().unwrap();
            let (kind, detail): (String, String) = conn
                .query_row(
                    "SELECT kind, detail FROM observations WHERE id = ?1",
                    params![oid],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(kind, "tool-call");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&detail).unwrap(),
                serde_json::json!({"tool": "sh"})
            );
        }

        // counter
        store.counter_hit("sweep", 2_000).unwrap();
        assert_eq!(store.counter_count("sweep", 0).unwrap(), 1);
        assert_eq!(store.counter_count("other", 0).unwrap(), 0);

        // todo
        let todo = Todo {
            id: "t-1".to_string(),
            title: "ship it".to_string(),
            state: "in_progress".to_string(),
            owner: Some("agent".to_string()),
            updated_ms: 3_000,
            detail: serde_json::json!({"note": "draft"}),
        };
        store.upsert_todo(&todo).unwrap();
        let todos = store.todos(None).unwrap();
        assert_eq!(todos.len(), 1);
        assert_eq!(todos[0].id, "t-1");
        assert_eq!(todos[0].title, "ship it");
        assert_eq!(todos[0].state, "in_progress");
        assert_eq!(todos[0].owner.as_deref(), Some("agent"));
        assert_eq!(todos[0].updated_ms, 3_000);
        assert_eq!(todos[0].detail, serde_json::json!({"note": "draft"}));

        // upsert replaces
        let mut done = todo.clone();
        done.state = "done".to_string();
        store.upsert_todo(&done).unwrap();
        assert_eq!(store.todos(None).unwrap().len(), 1);
        assert_eq!(store.todos(Some("done")).unwrap()[0].state, "done");

        // memory
        let m = MemoryEntry {
            id: 0,
            kind: "decision".to_string(),
            title: "sqlite store".to_string(),
            body: "single db file".to_string(),
            tags: vec!["store".to_string(), "sqlite".to_string()],
            source: Some("design".to_string()),
            created_ms: 4_000,
            updated_ms: 4_500,
        };
        let mid = store.append_memory(&m).unwrap();
        assert_eq!(mid, 1);
        let mem = store.memory(None, 10).unwrap();
        assert_eq!(mem.len(), 1);
        assert_eq!(mem[0].id, mid);
        assert_eq!(mem[0].kind, "decision");
        assert_eq!(mem[0].tags, vec!["store", "sqlite"]);
        assert_eq!(mem[0].source.as_deref(), Some("design"));
        assert_eq!(mem[0].created_ms, 4_000);
        assert_eq!(mem[0].updated_ms, 4_500);
    }

    #[test]
    fn records_newest_first_and_gate_filter() {
        let (_dir, path) = db_path();
        let store = SqliteStore::open(&path).unwrap();
        store.append_record(&record("a", "r1", 100)).unwrap();
        store.append_record(&record("b", "r2", 200)).unwrap();
        store.append_record(&record("a", "r3", 300)).unwrap();

        let all = store.records(None, 10).unwrap();
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 2, 1]);

        let gate_a = store.records(Some("a"), 10).unwrap();
        assert_eq!(gate_a.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 1]);
        assert!(gate_a.iter().all(|r| r.gate == "a"));

        let limited = store.records(None, 2).unwrap();
        assert_eq!(limited.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 2]);

        assert!(store.records(Some("missing"), 10).unwrap().is_empty());
    }

    #[test]
    fn counter_window_excludes_older_hits() {
        let (_dir, path) = db_path();
        let store = SqliteStore::open(&path).unwrap();
        store.counter_hit("k", 100).unwrap();
        store.counter_hit("k", 200).unwrap();
        store.counter_hit("k", 300).unwrap();

        assert_eq!(store.counter_count("k", 0).unwrap(), 3);
        assert_eq!(store.counter_count("k", 200).unwrap(), 2);
        assert_eq!(store.counter_count("k", 301).unwrap(), 0);
        assert_eq!(store.counter_count("k", 250).unwrap(), 1);
    }

    #[test]
    fn trace_index_roundtrips_and_filters_newest_first() {
        let (_dir, path) = db_path();
        let store = SqliteStore::open(&path).unwrap();
        store
            .append_record(&traced_record("verify", "first", 100, "trace-a"))
            .unwrap();
        store
            .append_record(&traced_record("resource", "other", 200, "trace-b"))
            .unwrap();
        store
            .append_record(&traced_record("close", "second", 300, "trace-a"))
            .unwrap();
        store
            .append_record(&record("handoff", "untraced", 400))
            .unwrap();

        let traced = store.records_by_trace("trace-a", 10).unwrap();
        assert_eq!(
            traced
                .iter()
                .map(|r| r.summary.as_str())
                .collect::<Vec<_>>(),
            vec!["second", "first"]
        );
        assert!(traced
            .iter()
            .all(|r| r.trace_id.as_deref() == Some("trace-a")));
        assert_eq!(traced[0].artifact.as_deref(), Some("artifacts/second.md"));

        let limited = store.records_by_trace("trace-a", 1).unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].summary, "second");
        assert!(store.records_by_trace("trace-a", 0).unwrap().is_empty());
        assert!(store.records_by_trace("missing", 10).unwrap().is_empty());
        // The unfiltered projection still returns every row.
        assert_eq!(store.records(None, 10).unwrap().len(), 4);

        let conn = store.conn.lock().unwrap();
        let indexed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_records_trace_ts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(indexed, 1, "trace index missing after migration");
    }

    #[test]
    fn v2_database_migrates_to_trace_index_without_losing_records() {
        let (_dir, path) = db_path();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(MIGRATION_V1).unwrap();
            conn.execute_batch(MIGRATION_V2).unwrap();
            conn.execute(
                "INSERT INTO records(ts_ms, gate, channel, severity, summary, artifact)
                 VALUES (100, 'handoff', NULL, 'warn', 'legacy', NULL)",
                [],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 2).unwrap();
        }

        let store = SqliteStore::open(&path).unwrap();
        let legacy = store.records(None, 10).unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].summary, "legacy");
        assert!(legacy[0].trace_id.is_none());

        store
            .append_record(&traced_record("verify", "new", 200, "trace-migrated"))
            .unwrap();
        let traced = store.records_by_trace("trace-migrated", 10).unwrap();
        assert_eq!(traced.len(), 1);
        assert_eq!(traced[0].summary, "new");

        let conn = store.conn.lock().unwrap();
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn migration_is_idempotent() {
        let (_dir, path) = db_path();
        let store = SqliteStore::open(&path).unwrap();
        store.append_record(&record("a", "persist", 1)).unwrap();
        drop(store);

        // Reopening the same file must not fail or duplicate schema.
        let store = SqliteStore::open(&path).unwrap();
        assert_eq!(store.records(None, 10).unwrap().len(), 1);

        let conn = store.conn.lock().unwrap();
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let applied: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(applied, SCHEMA_VERSION);
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;
    use aor::Store;

    fn db() -> (tempfile::TempDir, SqliteStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(dir.path().join("c.db")).unwrap();
        (dir, store)
    }

    #[test]
    fn chain_verifies_and_detects_tamper() {
        let (_d, store) = db();
        store
            .append_observation("k", &serde_json::json!({"a":1}), 1000)
            .unwrap();
        store
            .append_observation("k", &serde_json::json!({"b":2}), 2000)
            .unwrap();
        let r = store.verify_chain().unwrap();
        assert_eq!(r.checked, 2);
        assert_eq!(r.legacy, 0);
        assert_eq!(r.broken_at, None);

        // Rewrite the first row's detail behind the store's back.
        store
            .lock()
            .unwrap()
            .execute("UPDATE observations SET detail='{\"a\":9}' WHERE id=1", [])
            .unwrap();
        let r = store.verify_chain().unwrap();
        assert_eq!(r.broken_at, Some(1));
    }

    #[test]
    fn mid_log_delete_breaks_at_the_row_after_the_hole() {
        let (_d, store) = db();
        for i in 0..4u64 {
            store
                .append_observation("k", &serde_json::json!({"i": i}), 1_000 + i)
                .unwrap();
        }
        store
            .lock()
            .unwrap()
            .execute("DELETE FROM observations WHERE id = 2", [])
            .unwrap();
        let r = store.verify_chain().unwrap();
        // row 3 still anchors on the deleted row 2's hash
        assert_eq!(r.broken_at, Some(3));
    }

    #[test]
    fn reordered_rows_break_the_chain() {
        let (_d, store) = db();
        for i in 0..3u64 {
            store
                .append_observation("k", &serde_json::json!({"i": i}), 1_000 + i)
                .unwrap();
        }
        // Swap ids 2 and 3 — ORDER BY id now walks them out of sequence.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE observations SET id = -1 WHERE id = 2;
                 UPDATE observations SET id = 2 WHERE id = 3;
                 UPDATE observations SET id = 3 WHERE id = -1;",
            )
            .unwrap();
        let r = store.verify_chain().unwrap();
        assert_eq!(r.broken_at, Some(2));
    }

    #[test]
    fn a_forged_row_hash_still_breaks_the_next_link() {
        let (_d, store) = db();
        for i in 0..3u64 {
            store
                .append_observation("k", &serde_json::json!({"i": i}), 1_000 + i)
                .unwrap();
        }
        // Rewrite row 2's detail AND recompute its checksum so the row
        // itself verifies — the forgery is still caught because row 3's
        // stored prev references the original hash.
        let conn = store.lock().unwrap();
        let (prev2, ts2, kind2): (String, i64, String) = conn
            .query_row(
                "SELECT prev, ts_ms, kind FROM observations WHERE id = 2",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let forged = chain_hash(&prev2, ts2 as u64, &kind2, "{\"i\":9}");
        conn.execute(
            "UPDATE observations SET detail = ?1, hash = ?2 WHERE id = 2",
            params!["{\"i\":9}", forged],
        )
        .unwrap();
        drop(conn);
        let r = store.verify_chain().unwrap();
        assert_eq!(r.broken_at, Some(3));
    }

    #[test]
    fn legacy_unchained_rows_report_without_breaking() {
        let (_d, store) = db();
        // Simulate a pre-chain row by nulling the columns.
        store
            .append_observation("k", &serde_json::json!({"x":0}), 500)
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE observations SET prev=NULL, hash=NULL WHERE id=1",
                [],
            )
            .unwrap();
        store
            .append_observation("k", &serde_json::json!({"y":1}), 600)
            .unwrap();
        let r = store.verify_chain().unwrap();
        assert_eq!(r.legacy, 1);
        assert_eq!(r.checked, 1);
        assert_eq!(r.broken_at, None);
    }
}
