//! Crash recovery over the durable store: a runtime can die mid-flight
//! and a restarted runtime over the same database replays persisted
//! state — gate counters keep their pre-crash counts, emitted records
//! stay queryable, and the observation chain keeps anchoring new rows
//! onto the pre-crash head instead of restarting a fresh log.

use aor::mem::MemArtifacts;
use aor::{Event, EventKind, Severity};
use aor_runtime::Runtime;
use aor_store::SqliteStore;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "aor-crash-replay-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create a new fixture directory");
        Self { root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).expect("remove self-created fixture directory");
    }
}

fn verify_event() -> Event {
    Event::new(
        EventKind::Verify,
        json!({
            "command": "cargo test",
            "task": "crash-task",
            "head_sha": "0123456789abcdef",
            "result": "pass",
        }),
    )
}

#[test]
fn a_crash_replays_store_state_and_the_chain_keeps_chaining() {
    let fixture = Fixture::new();
    let db = fixture.root.join("agentops.db");

    // Pre-crash runtime: one verify run lands a counter hit, a bound
    // evidence record and a chained observation — then the process dies
    // (the runtime is dropped with no graceful shutdown).
    {
        let rt = Runtime::new(
            Box::new(SqliteStore::open(&db).expect("open store")),
            Box::new(MemArtifacts::new()),
        );
        let findings = rt.dispatch(&verify_event()).expect("dispatch");
        assert!(
            findings.iter().any(
                |f| f.severity == Severity::Info && f.message.contains("first full regression")
            ),
            "first: {findings:?}"
        );
    }

    // Post-crash runtime over the same database: the interrupted event's
    // evidence record is still queryable, and the threshold counter
    // survived — the identical run escalates instead of reporting
    // "first" again, so paid work is not replayed as new.
    {
        let rt = Runtime::new(
            Box::new(SqliteStore::open(&db).expect("reopen store")),
            Box::new(MemArtifacts::new()),
        );
        let records = rt.store().records(Some("verify"), 10).expect("records");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].artifact.as_deref(),
            Some("verify/crash-task-0123456789abcdef.json")
        );

        let findings = rt.dispatch(&verify_event()).expect("dispatch");
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Warn
                    && f.message.contains("repeated full regression")),
            "restarted: {findings:?}"
        );
    }

    // The chain spans the crash boundary intact: pre- and post-restart
    // observations verify as one log — the post-crash row anchored onto
    // the pre-crash head rather than re-anchoring a fresh chain.
    let store = SqliteStore::open(&db).expect("open for verify_chain");
    let report = store.verify_chain().expect("verify chain");
    assert_eq!(report.legacy, 0);
    assert_eq!(report.broken_at, None);
    assert_eq!(report.checked, 2);
}
