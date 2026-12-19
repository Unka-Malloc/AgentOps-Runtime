//! aor-close — Close-Gate gate for AgentOps-Runtime.
//!
//! Close-Gate: delivery closure as a sweep-based advisory plus a
//! fail-closed evidence binding on close events. The gate emits findings,
//! stable rejection codes and records only; it never blocks. `High`
//! findings fold to `Verdict::Refuse`, and the host channel that owns the
//! close action applies the fail-closed decision.
//!
//! ## Todo `detail` fields read (sweep)
//!
//! - `detail.scope` — string, delivery scope (e.g. `"main"`,
//!   `"worktree"`). Todos sharing a `title` while carrying different
//!   `scope` values flag a duplicate delivery state. Todos without a
//!   string `scope` take no part in the duplicate check.
//!
//! ## Event `detail` fields read (observe)
//!
//! On `EventKind::Close` only:
//! - `detail.todo_id` — string, id of the delivery being closed.
//! - `detail.evidence` or `detail.verification` — an evidence reference:
//!   either an object with `artifact` and `sha256` keys, or a bare
//!   artifact string. `detail.verify_artifact` + `detail.verify_sha256`
//!   is the equivalent flat form.
//! - `detail.head_sha` — optional; when present it must match the
//!   evidence record's `head_sha`.
//!
//! The referenced artifact must be a [`aor::VerificationEvidence`]
//! record with a non-empty `command` and `head_sha`, a `task` matching
//! `todo_id`, a passing `result`, and bytes matching the declared
//! digest. Otherwise the close is a pseudo-completion and every failure
//! carries a stable [`codes`] value.
//!
//! ## Outputs
//!
//! `sweep` findings — each fires at most once per sweep and lists its
//! members inline:
//! - `N stale in-progress deliveries: <ids>` — `Warn`; `in_progress`
//!   todos whose `updated_ms` is older than [`STALE_MS`].
//! - `N long-blocked deliveries: <ids>` — `High`; `blocked` todos whose
//!   `updated_ms` is older than [`BLOCKED_MS`].
//! - `duplicate delivery state: <titles>` — `Warn`; titles carried by
//!   todos under more than one distinct `detail.scope`.
//!
//! When any of the three counts is nonzero, `sweep` also queues one
//! summary `Record` (`severity: Info`) via `ctx.emit`:
//! `sweep: N stale, M blocked, K duplicates`.
//!
//! `observe` findings are `Info` only for a verified binding
//! (`close.verified`, plus a `Record`); every unverifiable or mismatched
//! close is `High` with its rejection code.

use aor::{
    Enforcement, Event, EventKind, EvidenceCheck, EvidenceRef, Finding, Gate, GateContext,
    GateDescriptor, Profile, ProfileState, Record, Severity, VerificationEvidence,
};
use std::collections::{BTreeMap, BTreeSet};

/// Stable machine-readable codes carried by close findings. A `High`
/// with one of these codes folds to `Verdict::Refuse` at the host.
pub mod codes {
    pub const TODO_ID_MISSING: &str = "close.todo_id_missing";
    pub const VERIFICATION_MISSING: &str = "close.verification_missing";
    pub const EVIDENCE_MISSING: &str = "close.evidence_missing";
    pub const DIGEST_MISSING: &str = "close.digest_missing";
    pub const DIGEST_MALFORMED: &str = "close.digest_malformed";
    pub const DIGEST_MISMATCH: &str = "close.digest_mismatch";
    pub const EVIDENCE_MALFORMED: &str = "close.evidence_malformed";
    pub const TASK_MISMATCH: &str = "close.task_mismatch";
    pub const HEAD_MISMATCH: &str = "close.head_mismatch";
    pub const EVIDENCE_NOT_SUBSTANTIVE: &str = "close.evidence_not_substantive";
    pub const VERIFICATION_NOT_PASSING: &str = "close.verification_not_passing";
    pub const VERIFIED: &str = "close.verified";
}

/// Age after which an `in_progress` delivery counts as stale: 7 days.
pub const STALE_MS: u64 = 7 * 24 * 3600 * 1000;

/// Age after which a `blocked` delivery counts as long-blocked: 14 days.
pub const BLOCKED_MS: u64 = 14 * 24 * 3600 * 1000;

/// Declared coverage. Both channels run the same advisory sweep and
/// close-observation logic; strength is the host adapter's decision.
const PROFILES: &[Profile] = &[
    Profile::new(Enforcement::ManagedDispatch, ProfileState::Implemented),
    Profile::new(Enforcement::HookObserve, ProfileState::Implemented),
];

pub const DESCRIPTOR: GateDescriptor = GateDescriptor {
    name: "close",
    summary: "Close-Gate: stale in-progress harvest, main/worktree state reconciliation and a definition-of-done checklist.",
    profiles: PROFILES,
};

pub const fn descriptor() -> &'static GateDescriptor {
    &DESCRIPTOR
}

/// Close-Gate. Stateless; every check reads through `GateContext`.
pub struct CloseGate;

impl Gate for CloseGate {
    fn descriptor(&self) -> &'static GateDescriptor {
        &DESCRIPTOR
    }

    fn observe(&self, event: &Event, ctx: &mut dyn GateContext) -> aor::Result<Vec<Finding>> {
        if event.kind != EventKind::Close {
            return Ok(Vec::new());
        }
        let Some(todo_id) = event
            .detail
            .get("todo_id")
            .and_then(|v| v.as_str())
            .filter(|id| !id.trim().is_empty())
        else {
            return Ok(vec![Finding::coded(
                "close",
                Severity::High,
                codes::TODO_ID_MISSING,
                "close request has no todo_id — cannot bind delivery evidence",
            )]);
        };

        let Some(reference) = evidence_ref(&event.detail) else {
            return Ok(vec![Finding::coded(
                "close",
                Severity::High,
                codes::VERIFICATION_MISSING,
                format!("close requested for {todo_id} without verification evidence"),
            )]);
        };

        let check = reference.check(ctx.artifacts())?;
        let (code, message) = match check {
            EvidenceCheck::Verified => {
                return verified_close(
                    todo_id,
                    &reference,
                    &event.detail,
                    event.ts_ms,
                    ctx,
                );
            }
            EvidenceCheck::ArtifactMissing => (
                codes::EVIDENCE_MISSING,
                format!("verification artifact not found: {}", reference.artifact),
            ),
            EvidenceCheck::DigestMissing => (
                codes::DIGEST_MISSING,
                format!(
                    "verification evidence carries no digest — cannot bind: {}",
                    reference.artifact
                ),
            ),
            EvidenceCheck::DigestMalformed => (
                codes::DIGEST_MALFORMED,
                format!(
                    "verification evidence digest is not a 64-character hexadecimal sha256: {}",
                    reference.artifact
                ),
            ),
            EvidenceCheck::DigestMismatch { declared, computed } => (
                codes::DIGEST_MISMATCH,
                format!(
                    "verification evidence drifted from declared digest: {} (declared {}…, computed {}…)",
                    reference.artifact,
                    declared.get(..8).unwrap_or(&declared),
                    computed.get(..8).unwrap_or(&computed)
                ),
            ),
        };
        Ok(vec![rejection(code, message, &reference.artifact)])
    }

    fn sweep(&self, ctx: &mut dyn GateContext) -> aor::Result<Vec<Finding>> {
        let now = aor::now_ms();
        let mut findings = Vec::new();

        let stale_ids: Vec<String> = ctx
            .store()
            .todos(Some("in_progress"))?
            .into_iter()
            .filter(|t| now.saturating_sub(t.updated_ms) > STALE_MS)
            .map(|t| t.id)
            .collect();
        if !stale_ids.is_empty() {
            findings.push(Finding::new(
                "close",
                Severity::Warn,
                format!(
                    "{} stale in-progress deliveries: {}",
                    stale_ids.len(),
                    stale_ids.join(", ")
                ),
            ));
        }

        let blocked_ids: Vec<String> = ctx
            .store()
            .todos(Some("blocked"))?
            .into_iter()
            .filter(|t| now.saturating_sub(t.updated_ms) > BLOCKED_MS)
            .map(|t| t.id)
            .collect();
        if !blocked_ids.is_empty() {
            findings.push(Finding::new(
                "close",
                Severity::High,
                format!(
                    "{} long-blocked deliveries: {}",
                    blocked_ids.len(),
                    blocked_ids.join(", ")
                ),
            ));
        }

        // Duplicate delivery state: one title tracked under more than one
        // scope (e.g. a main checkout and a worktree). Todos without a
        // string `detail.scope` are excluded.
        let mut scopes_by_title: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for t in ctx.store().todos(None)? {
            if let Some(scope) = t.detail.get("scope").and_then(|v| v.as_str()) {
                scopes_by_title
                    .entry(t.title)
                    .or_default()
                    .insert(scope.to_string());
            }
        }
        let dup_titles: Vec<&str> = scopes_by_title
            .iter()
            .filter(|(_, scopes)| scopes.len() > 1)
            .map(|(title, _)| title.as_str())
            .collect();
        if !dup_titles.is_empty() {
            findings.push(Finding::new(
                "close",
                Severity::Warn,
                format!("duplicate delivery state: {}", dup_titles.join(", ")),
            ));
        }

        if !stale_ids.is_empty() || !blocked_ids.is_empty() || !dup_titles.is_empty() {
            ctx.emit(Record {
                id: 0,
                ts_ms: now,
                gate: "close".to_string(),
                channel: None,
                severity: Severity::Info,
                summary: format!(
                    "sweep: {} stale, {} blocked, {} duplicates",
                    stale_ids.len(),
                    blocked_ids.len(),
                    dup_titles.len()
                ),
                artifact: None,
                trace_id: None,
            });
        }

        Ok(findings)
    }
}

/// Resolve the close request's evidence reference. The nested
/// `evidence`/`verification` object wins, then the flat
/// `verify_artifact` + `verify_sha256` pair (with the
/// `evidence_artifact`/`evidence_ref` aliases).
fn evidence_ref(detail: &serde_json::Value) -> Option<EvidenceRef> {
    for key in ["evidence", "verification"] {
        if let Some(value) = detail.get(key).filter(|v| !v.is_null()) {
            return EvidenceRef::from_value(value);
        }
    }
    let artifact = detail
        .get("verify_artifact")
        .or_else(|| detail.get("evidence_artifact"))
        .or_else(|| detail.get("evidence_ref"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|artifact| !artifact.is_empty())?;
    let sha256 = detail
        .get("verify_sha256")
        .or_else(|| detail.get("evidence_sha256"))
        .or_else(|| detail.get("evidence_digest"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Some(EvidenceRef::new(artifact, sha256))
}

/// Validate a digest-verified artifact as substantive verification
/// evidence for this delivery. Any failure is a `High` pseudo-completion
/// rejection.
fn verified_close(
    todo_id: &str,
    reference: &EvidenceRef,
    detail: &serde_json::Value,
    ts_ms: u64,
    ctx: &mut dyn GateContext,
) -> aor::Result<Vec<Finding>> {
    let bytes = match ctx.artifacts().read(&reference.artifact) {
        Ok(bytes) => bytes,
        Err(_) => {
            return Ok(vec![rejection(
                codes::EVIDENCE_MISSING,
                format!("verification artifact not found: {}", reference.artifact),
                &reference.artifact,
            )])
        }
    };
    let evidence: VerificationEvidence = match serde_json::from_slice(&bytes) {
        Ok(evidence) => evidence,
        Err(e) => {
            return Ok(vec![rejection(
                codes::EVIDENCE_MALFORMED,
                format!(
                    "verification artifact is not a VerificationEvidence record: {}: {e}",
                    reference.artifact
                ),
                &reference.artifact,
            )])
        }
    };

    if evidence.task.trim().is_empty() || evidence.task != todo_id {
        return Ok(vec![rejection(
            codes::TASK_MISMATCH,
            format!(
                "verification evidence task {:?} does not match close todo_id {:?}",
                evidence.task, todo_id
            ),
            &reference.artifact,
        )]);
    }

    match detail.get("head_sha").filter(|v| !v.is_null()) {
        None => {}
        Some(value) => {
            let matches = value
                .as_str()
                .is_some_and(|head| head.eq_ignore_ascii_case(&evidence.head_sha));
            if !matches {
                return Ok(vec![rejection(
                    codes::HEAD_MISMATCH,
                    format!(
                        "close head_sha {:?} does not match evidence head_sha {:?}",
                        value, evidence.head_sha
                    ),
                    &reference.artifact,
                )]);
            }
        }
    }

    if evidence.command.trim().is_empty() || evidence.head_sha.trim().is_empty() {
        return Ok(vec![rejection(
            codes::EVIDENCE_NOT_SUBSTANTIVE,
            format!(
                "verification evidence for {todo_id} has no substantive command/HEAD binding: {}",
                reference.artifact
            ),
            &reference.artifact,
        )]);
    }

    if !evidence.is_passing() {
        return Ok(vec![rejection(
            codes::VERIFICATION_NOT_PASSING,
            format!(
                "verification evidence result {:?} does not prove completion for {todo_id}",
                evidence.result
            ),
            &reference.artifact,
        )]);
    }

    let digest = reference.sha256.as_deref().unwrap_or_default();
    let digest8 = digest.get(..16).unwrap_or(digest);
    ctx.emit(Record {
        id: 0,
        ts_ms,
        gate: "close".to_string(),
        channel: None,
        severity: Severity::Info,
        summary: format!(
            "close {todo_id} verified against {} sha256 {digest8}",
            reference.artifact
        ),
        artifact: Some(reference.artifact.clone()),
        trace_id: None,
    });
    let mut finding = Finding::coded(
        "close",
        Severity::Info,
        codes::VERIFIED,
        format!("close requested for {todo_id} — verification evidence verified"),
    );
    finding.artifact = Some(reference.artifact.clone());
    Ok(vec![finding])
}

fn rejection(code: &str, message: String, artifact: &str) -> Finding {
    let mut finding = Finding::coded("close", Severity::High, code, message);
    finding.artifact = Some(artifact.to_string());
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use aor::mem::{MemArtifacts, MemStore, TestContext};
    use aor::{ArtifactSink, Store, Todo};

    fn make_ctx() -> TestContext {
        TestContext::new(MemStore::new(), MemArtifacts::new())
    }

    /// Persist a passing verification evidence record and return its
    /// artifact id plus the digest a close request must declare.
    fn bind_evidence(ctx: &TestContext, task: &str) -> (String, String) {
        let evidence = VerificationEvidence {
            task: task.to_string(),
            head_sha: "abcdef1234567890".to_string(),
            command: "cargo test".to_string(),
            result: "pass".to_string(),
            ts_ms: 1,
        };
        let bytes = evidence.to_json().into_bytes();
        let artifact = ctx
            .artifacts
            .write(&format!("verify/{task}-abcdef1234567890.json"), &bytes)
            .unwrap();
        (artifact, aor::sha256_hex(&bytes))
    }

    fn todo(id: &str, title: &str, state: &str, updated_ms: u64, scope: Option<&str>) -> Todo {
        let detail = match scope {
            Some(s) => serde_json::json!({ "scope": s }),
            None => serde_json::Value::Null,
        };
        Todo {
            id: id.to_string(),
            title: title.to_string(),
            state: state.to_string(),
            owner: None,
            updated_ms,
            detail,
        }
    }

    #[test]
    fn stale_in_progress_harvest_fires_once_listing_ids() {
        let mut ctx = make_ctx();
        let old = aor::now_ms() - STALE_MS - 1_000;
        ctx.store
            .upsert_todo(&todo("t1", "alpha", "in_progress", old, None))
            .unwrap();
        ctx.store
            .upsert_todo(&todo("t2", "beta", "in_progress", old, None))
            .unwrap();

        let findings = CloseGate.sweep(&mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].gate, "close");
        assert_eq!(findings[0].severity, Severity::Warn);
        assert!(findings[0]
            .message
            .contains("2 stale in-progress deliveries"));
        assert!(findings[0].message.contains("t1"));
        assert!(findings[0].message.contains("t2"));

        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(
            ctx.emitted[0].summary,
            "sweep: 2 stale, 0 blocked, 0 duplicates"
        );
        assert_eq!(ctx.emitted[0].severity, Severity::Info);
    }

    #[test]
    fn fresh_in_progress_is_silent() {
        let mut ctx = make_ctx();
        ctx.store
            .upsert_todo(&todo("t1", "alpha", "in_progress", aor::now_ms(), None))
            .unwrap();
        assert!(CloseGate.sweep(&mut ctx).unwrap().is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn long_blocked_fires_high_tier() {
        let mut ctx = make_ctx();
        let old = aor::now_ms() - BLOCKED_MS - 1_000;
        ctx.store
            .upsert_todo(&todo("b1", "gamma", "blocked", old, None))
            .unwrap();

        let findings = CloseGate.sweep(&mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].message, "1 long-blocked deliveries: b1");
        assert_eq!(
            ctx.emitted[0].summary,
            "sweep: 0 stale, 1 blocked, 0 duplicates"
        );
    }

    #[test]
    fn recently_blocked_is_silent() {
        let mut ctx = make_ctx();
        ctx.store
            .upsert_todo(&todo("b1", "gamma", "blocked", aor::now_ms(), None))
            .unwrap();
        assert!(CloseGate.sweep(&mut ctx).unwrap().is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn duplicate_title_across_scopes_flagged() {
        let mut ctx = make_ctx();
        let now = aor::now_ms();
        ctx.store
            .upsert_todo(&todo(
                "m1",
                "ship release",
                "in_progress",
                now,
                Some("main"),
            ))
            .unwrap();
        ctx.store
            .upsert_todo(&todo("w1", "ship release", "done", now, Some("worktree")))
            .unwrap();

        let findings = CloseGate.sweep(&mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(
            findings[0].message,
            "duplicate delivery state: ship release"
        );
        assert_eq!(
            ctx.emitted[0].summary,
            "sweep: 0 stale, 0 blocked, 1 duplicates"
        );
    }

    #[test]
    fn same_title_same_scope_is_not_duplicate() {
        let mut ctx = make_ctx();
        let now = aor::now_ms();
        ctx.store
            .upsert_todo(&todo("a", "t", "in_progress", now, Some("main")))
            .unwrap();
        ctx.store
            .upsert_todo(&todo("b", "t", "done", now, Some("main")))
            .unwrap();
        assert!(CloseGate.sweep(&mut ctx).unwrap().is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn title_without_scope_is_not_duplicate() {
        let mut ctx = make_ctx();
        let now = aor::now_ms();
        ctx.store
            .upsert_todo(&todo("a", "t", "in_progress", now, None))
            .unwrap();
        ctx.store
            .upsert_todo(&todo("b", "t", "done", now, Some("main")))
            .unwrap();
        assert!(CloseGate.sweep(&mut ctx).unwrap().is_empty());
    }

    #[test]
    fn empty_store_sweeps_clean() {
        let mut ctx = make_ctx();
        assert!(CloseGate.sweep(&mut ctx).unwrap().is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn verified_close_is_info_and_records_binding() {
        let mut ctx = make_ctx();
        let (artifact, digest) = bind_evidence(&ctx, "t9");
        let ev = Event::new(
            EventKind::Close,
            serde_json::json!({
                "todo_id": "t9",
                "verify_artifact": artifact.clone(),
                "verify_sha256": digest,
                "head_sha": "abcdef1234567890",
            }),
        );
        let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].code.as_deref(), Some(codes::VERIFIED));
        assert_eq!(findings[0].artifact.as_deref(), Some(artifact.as_str()));
        assert!(!aor::Verdict::of(&findings).refused());

        assert_eq!(ctx.emitted.len(), 1);
        let record = &ctx.emitted[0];
        assert_eq!(record.gate, "close");
        assert_eq!(record.artifact.as_deref(), Some(artifact.as_str()));
        assert!(record.summary.contains("t9"));
    }

    #[test]
    fn nested_evidence_object_is_accepted() {
        let mut ctx = make_ctx();
        let (artifact, digest) = bind_evidence(&ctx, "t9");
        let ev = Event::new(
            EventKind::Close,
            serde_json::json!({
                "todo_id": "t9",
                "evidence": {"artifact": artifact, "sha256": digest},
            }),
        );
        let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings[0].code.as_deref(), Some(codes::VERIFIED));
        assert_eq!(ctx.emitted.len(), 1);
    }

    #[test]
    fn close_without_evidence_is_refused() {
        let mut ctx = make_ctx();
        let ev = Event::new(EventKind::Close, serde_json::json!({ "todo_id": "t9" }));
        let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(
            findings[0].code.as_deref(),
            Some(codes::VERIFICATION_MISSING)
        );
        assert!(aor::Verdict::of(&findings).refused());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn close_without_todo_id_is_refused() {
        let mut ctx = make_ctx();
        let ev = Event::new(EventKind::Close, serde_json::json!({}));
        let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].code.as_deref(), Some(codes::TODO_ID_MISSING));
        assert!(aor::Verdict::of(&findings).refused());
    }

    #[test]
    fn unverifiable_evidence_is_refused_with_coded_rejection() {
        let mut ctx = make_ctx();
        let (artifact, digest) = bind_evidence(&ctx, "t9");
        for (detail, code) in [
            (
                serde_json::json!({
                    "todo_id": "t9",
                    "verify_artifact": "verify/missing.json",
                    "verify_sha256": digest.clone(),
                }),
                codes::EVIDENCE_MISSING,
            ),
            (
                serde_json::json!({
                    "todo_id": "t9",
                    "verify_artifact": artifact.clone(),
                }),
                codes::DIGEST_MISSING,
            ),
            (
                serde_json::json!({
                    "todo_id": "t9",
                    "verify_artifact": artifact.clone(),
                    "verify_sha256": "not-a-digest",
                }),
                codes::DIGEST_MALFORMED,
            ),
            (
                serde_json::json!({
                    "todo_id": "t9",
                    "verify_artifact": artifact.clone(),
                    "verify_sha256": "0".repeat(64),
                }),
                codes::DIGEST_MISMATCH,
            ),
        ] {
            let ev = Event::new(EventKind::Close, detail);
            let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
            assert_eq!(findings[0].severity, Severity::High, "{code}");
            assert_eq!(findings[0].code.as_deref(), Some(code));
            assert!(aor::Verdict::of(&findings).refused());
        }
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn non_substantive_evidence_is_refused() {
        let mut ctx = make_ctx();
        for (mut evidence, code) in [
            (
                VerificationEvidence {
                    task: "t9".into(),
                    head_sha: "abcdef1234567890".into(),
                    command: String::new(),
                    result: "pass".into(),
                    ts_ms: 1,
                },
                codes::EVIDENCE_NOT_SUBSTANTIVE,
            ),
            (
                VerificationEvidence {
                    task: "t9".into(),
                    head_sha: String::new(),
                    command: "cargo test".into(),
                    result: "pass".into(),
                    ts_ms: 1,
                },
                codes::EVIDENCE_NOT_SUBSTANTIVE,
            ),
            (
                VerificationEvidence {
                    task: "other".into(),
                    head_sha: "abcdef1234567890".into(),
                    command: "cargo test".into(),
                    result: "pass".into(),
                    ts_ms: 1,
                },
                codes::TASK_MISMATCH,
            ),
            (
                VerificationEvidence {
                    task: "t9".into(),
                    head_sha: "abcdef1234567890".into(),
                    command: "cargo test".into(),
                    result: "fail".into(),
                    ts_ms: 1,
                },
                codes::VERIFICATION_NOT_PASSING,
            ),
        ] {
            evidence.ts_ms = 1;
            let bytes = evidence.to_json().into_bytes();
            let artifact = ctx
                .artifacts
                .write(
                    &format!("verify/{}-{}.json", evidence.task, evidence.head_sha),
                    &bytes,
                )
                .unwrap();
            let digest = aor::sha256_hex(&bytes);
            let ev = Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "t9",
                    "verify_artifact": artifact,
                    "verify_sha256": digest,
                }),
            );
            let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
            assert_eq!(findings[0].severity, Severity::High, "{code}");
            assert_eq!(findings[0].code.as_deref(), Some(code));
            assert!(aor::Verdict::of(&findings).refused());
        }
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn head_mismatch_and_malformed_evidence_are_refused() {
        let mut ctx = make_ctx();
        let (artifact, digest) = bind_evidence(&ctx, "t9");
        let ev = Event::new(
            EventKind::Close,
            serde_json::json!({
                "todo_id": "t9",
                "verify_artifact": artifact,
                "verify_sha256": digest,
                "head_sha": "deadbeef00",
            }),
        );
        let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].code.as_deref(), Some(codes::HEAD_MISMATCH));

        let malformed = ctx
            .artifacts
            .write("verify/t9-bad.json", b"not json")
            .unwrap();
        let digest = aor::sha256_hex(b"not json");
        let ev = Event::new(
            EventKind::Close,
            serde_json::json!({
                "todo_id": "t9",
                "verify_artifact": malformed,
                "verify_sha256": digest,
            }),
        );
        let findings = CloseGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].code.as_deref(), Some(codes::EVIDENCE_MALFORMED));
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn observe_ignores_other_kinds() {
        let mut ctx = make_ctx();
        let other = Event::new(EventKind::Dispatch, serde_json::json!({ "todo_id": "t9" }));
        assert!(CloseGate.observe(&other, &mut ctx).unwrap().is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn descriptor_declares_both_channels_implemented() {
        let d = CloseGate.descriptor();
        assert_eq!(d.name, "close");
        assert_eq!(d.profiles.len(), 2);
        assert!(d
            .profiles
            .iter()
            .all(|p| p.state == ProfileState::Implemented));
    }
}
