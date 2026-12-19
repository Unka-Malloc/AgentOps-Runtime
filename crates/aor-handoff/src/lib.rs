//! aor-handoff — Handoff-Protocol gate for AgentOps-Runtime.
//!
//! Handoff-Protocol: durable conclusion / verified / file-status index at compaction and dispatch; references replace paraphrase.
//!
//! # Detail contract
//!
//! `observe()` evaluates only [`EventKind::Compact`] and
//! [`EventKind::Dispatch`] events — the moments where prior context is
//! paraphrased or a sub-agent is primed. Every other event kind is
//! ignored, whatever its detail. Within those events it reads:
//!
//! - `handoff_index` (object): an inline [`HandoffIndex`]. The index is
//!   serialized and persisted to the [`aor::ArtifactSink`] as
//!   `handoff/<ts_ms>.json`; the `Info` finding and the emitted record
//!   carry the returned artifact id. A present-but-malformed value is a
//!   `High` rejection: an unreadable artifact cannot prove anything.
//! - `handoff_sha256` (string): sha256 hex the caller declares for the
//!   index bytes or referenced artifact. With an inline index it is
//!   checked before persistence; with `handoff_ref` it binds the
//!   reference to stored bytes. Missing, malformed or mismatched
//!   digests are `High` rejections.
//! - `handoff_ref` (string): reference to a handoff artifact persisted
//!   earlier. The gate reads it back and verifies the declared digest;
//!   a missing artifact is a `High` rejection. Checked only when no
//!   `handoff_index` is present.
//!
//! A Compact/Dispatch event with no evidence field warns — no durable
//! artifact stands behind the handoff. Claimed-but-unverifiable evidence
//! is `High` so the host channel can fail closed. Every finding carries a
//! stable [`codes`] value. The gate emits findings and records only;
//! whether they block is the host channel's decision.

use aor::{
    Enforcement, Event, EventKind, EvidenceCheck, EvidenceRef, Finding, Gate, GateContext,
    GateDescriptor, Profile, ProfileState, Record, Severity,
};
use serde::{Deserialize, Serialize};

/// Stable machine-readable codes carried by handoff findings. A `High`
/// with one of these codes folds to `Verdict::Refuse` at the host.
pub mod codes {
    pub const INDEX_PERSISTED: &str = "handoff.index_persisted";
    pub const INDEX_MALFORMED: &str = "handoff.index_malformed";
    pub const INDEX_EMPTY: &str = "handoff.index_empty";
    pub const DIGEST_MISSING: &str = "handoff.digest_missing";
    pub const DIGEST_MALFORMED: &str = "handoff.digest_malformed";
    pub const DIGEST_MISMATCH: &str = "handoff.digest_mismatch";
    pub const REF_MISSING: &str = "handoff.ref_missing";
    pub const REF_INVALID: &str = "handoff.ref_invalid";
    pub const REF_VERIFIED: &str = "handoff.ref_verified";
    pub const ARTIFACT_MISSING: &str = "handoff.artifact_missing";
}

/// Declared coverage: detection, persistence and reporting run on both
/// the managed-dispatch channel and the hook-observe channel.
const PROFILES: &[Profile] = &[
    Profile::new(Enforcement::ManagedDispatch, ProfileState::Implemented),
    Profile::new(Enforcement::HookObserve, ProfileState::Implemented),
];

pub const DESCRIPTOR: GateDescriptor = GateDescriptor {
    name: "handoff",
    summary: "Handoff-Protocol: durable conclusion / verified / file-status index at compaction and dispatch; references replace paraphrase.",
    profiles: PROFILES,
};

pub const fn descriptor() -> &'static GateDescriptor {
    &DESCRIPTOR
}

/// Structured handoff index — the durable payload a `handoff_ref`
/// points at. Hosts carry either this object inline or a reference to
/// it; paraphrased free-text summaries are what this gate warns on.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HandoffIndex {
    /// Conclusions the agent stands behind.
    pub conclusions: Vec<String>,
    /// Claims verified by an executed command, not just asserted.
    pub verified: Vec<String>,
    /// Files touched and their state at handoff time.
    pub files: Vec<FileStatus>,
    /// Decisions taken, as references or short ids.
    pub decisions: Vec<String>,
    /// Open risks the recipient must inherit.
    pub risks: Vec<String>,
}

/// One file's state at handoff time.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileStatus {
    pub path: String,
    /// Free-form host vocabulary: `created`, `modified`, `deleted`, ...
    pub status: String,
}

impl HandoffIndex {
    /// Canonical compact JSON — the persisted artifact form.
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// Whether the index contains any durable content at all. An empty
    /// index is a shape without substance and never proves a handoff.
    pub fn is_empty(&self) -> bool {
        self.conclusions.is_empty()
            && self.verified.is_empty()
            && self.files.is_empty()
            && self.decisions.is_empty()
            && self.risks.is_empty()
    }

    /// Lowercase hex sha256 of the canonical JSON — the digest a
    /// `handoff_sha256` declares.
    pub fn digest(&self) -> aor::Result<String> {
        let json = self.to_json().map_err(|e| aor::Error::msg(e.to_string()))?;
        Ok(aor::sha256_hex(json.as_bytes()))
    }
}

/// The Handoff-Protocol gate.
pub struct HandoffGate;

impl Gate for HandoffGate {
    fn descriptor(&self) -> &'static GateDescriptor {
        &DESCRIPTOR
    }

    fn observe(&self, event: &Event, ctx: &mut dyn GateContext) -> aor::Result<Vec<Finding>> {
        if !matches!(event.kind, EventKind::Compact | EventKind::Dispatch) {
            return Ok(Vec::new());
        }
        let detail = &event.detail;

        if let Some(raw) = detail.get("handoff_index").filter(|v| !v.is_null()) {
            let index: HandoffIndex = match serde_json::from_value(raw.clone()) {
                Ok(index) => index,
                Err(e) => {
                    return Ok(vec![Finding::coded(
                        "handoff",
                        Severity::High,
                        codes::INDEX_MALFORMED,
                        format!("malformed handoff_index — rejected, not paraphrased: {e}"),
                    )]);
                }
            };
            if index.is_empty() {
                return Ok(vec![Finding::coded(
                    "handoff",
                    Severity::High,
                    codes::INDEX_EMPTY,
                    "handoff_index carries no conclusions, verified claims, files, decisions or risks",
                )]);
            }
            let json = index
                .to_json()
                .map_err(|e| aor::Error::msg(e.to_string()))?;
            let digest = aor::sha256_hex(json.as_bytes());
            match detail.get("handoff_sha256").filter(|v| !v.is_null()) {
                None => {}
                Some(value) => {
                    let Some(declared) = value.as_str() else {
                        return Ok(vec![Finding::coded(
                            "handoff",
                            Severity::High,
                            codes::DIGEST_MALFORMED,
                            "handoff_sha256 must be a 64-character hexadecimal sha256",
                        )]);
                    };
                    if !aor::is_sha256_hex(declared) {
                        return Ok(vec![Finding::coded(
                            "handoff",
                            Severity::High,
                            codes::DIGEST_MALFORMED,
                            "handoff_sha256 is not a 64-character hexadecimal sha256",
                        )]);
                    }
                    if !declared.eq_ignore_ascii_case(&digest) {
                        return Ok(vec![Finding::coded(
                            "handoff",
                            Severity::High,
                            codes::DIGEST_MISMATCH,
                            "handoff_index does not match the declared handoff_sha256",
                        )]);
                    }
                }
            }
            let id = ctx
                .artifacts()
                .write(&format!("handoff/{}.json", event.ts_ms), json.as_bytes())?;
            let digest8 = digest.get(..16).unwrap_or(&digest);
            ctx.emit(Record {
                id: 0,
                ts_ms: event.ts_ms,
                gate: "handoff".into(),
                channel: None,
                severity: Severity::Info,
                summary: format!("handoff index persisted sha256 {digest8}"),
                artifact: Some(id.clone()),
                trace_id: None,
            });
            let mut finding = Finding::coded(
                "handoff",
                Severity::Info,
                codes::INDEX_PERSISTED,
                format!("handoff index persisted: {id}"),
            );
            finding.artifact = Some(id);
            return Ok(vec![finding]);
        }

        if let Some(raw) = detail.get("handoff_ref").filter(|v| !v.is_null()) {
            let Some(reference) = EvidenceRef::from_value(raw) else {
                return Ok(vec![Finding::coded(
                    "handoff",
                    Severity::High,
                    codes::REF_INVALID,
                    "handoff_ref must be a non-empty string or evidence object",
                )]);
            };
            let declared = match detail.get("handoff_sha256").filter(|v| !v.is_null()) {
                None => reference.sha256,
                Some(value) => match value.as_str() {
                    Some(digest) if !digest.trim().is_empty() => Some(digest.to_string()),
                    _ => {
                        return Ok(vec![Finding::coded(
                            "handoff",
                            Severity::High,
                            codes::DIGEST_MALFORMED,
                            "handoff_sha256 must be a 64-character hexadecimal sha256",
                        )]);
                    }
                },
            };
            let reference = EvidenceRef::new(reference.artifact, declared);
            return Ok(vec![evidence_finding(
                &reference,
                reference.check(ctx.artifacts())?,
            )]);
        }

        if detail.get("handoff_sha256").is_some_and(|v| !v.is_null()) {
            return Ok(vec![Finding::coded(
                "handoff",
                Severity::High,
                codes::DIGEST_MISSING,
                "handoff_sha256 declared without handoff_index or handoff_ref",
            )]);
        }

        Ok(vec![Finding::coded(
            "handoff",
            Severity::Warn,
            codes::ARTIFACT_MISSING,
            "no handoff artifact — paraphrase risk",
        )])
    }
}

/// Turn a shared evidence check into a coded handoff finding. Only
/// `Verified` is accepted; every other state is a `High` rejection.
fn evidence_finding(reference: &EvidenceRef, check: EvidenceCheck) -> Finding {
    let artifact = Some(reference.artifact.clone());
    match check {
        EvidenceCheck::Verified => {
            let mut finding = Finding::coded(
                "handoff",
                Severity::Info,
                codes::REF_VERIFIED,
                format!("handoff reference verified: {}", reference.artifact),
            );
            finding.artifact = artifact;
            finding
        }
        EvidenceCheck::ArtifactMissing => {
            let mut finding = Finding::coded(
                "handoff",
                Severity::High,
                codes::REF_MISSING,
                format!("handoff artifact not found: {}", reference.artifact),
            );
            finding.artifact = artifact;
            finding
        }
        EvidenceCheck::DigestMissing => {
            let mut finding = Finding::coded(
                "handoff",
                Severity::High,
                codes::DIGEST_MISSING,
                format!(
                    "handoff reference carries no digest — cannot verify: {}",
                    reference.artifact
                ),
            );
            finding.artifact = artifact;
            finding
        }
        EvidenceCheck::DigestMalformed => {
            let mut finding = Finding::coded(
                "handoff",
                Severity::High,
                codes::DIGEST_MALFORMED,
                format!(
                    "handoff reference digest is not a 64-character hexadecimal sha256: {}",
                    reference.artifact
                ),
            );
            finding.artifact = artifact;
            finding
        }
        EvidenceCheck::DigestMismatch { declared, computed } => {
            let mut finding = Finding::coded(
                "handoff",
                Severity::High,
                codes::DIGEST_MISMATCH,
                format!(
                    "handoff artifact drifted from declared digest: {} (declared {}…, computed {}…)",
                    reference.artifact,
                    declared.get(..8).unwrap_or(&declared),
                    computed.get(..8).unwrap_or(&computed)
                ),
            );
            finding.artifact = artifact;
            finding
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aor::mem::{MemArtifacts, MemStore, TestContext};
    use aor::ArtifactSink;
    use serde_json::json;

    fn ctx() -> TestContext {
        TestContext::new(MemStore::new(), MemArtifacts::new())
    }

    #[test]
    fn missing_ref_on_compact_warns() {
        let mut ctx = ctx();
        let event = Event::new(EventKind::Compact, json!({}));
        let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[0].code.as_deref(), Some(codes::ARTIFACT_MISSING));
        assert!(findings[0].message.contains("paraphrase"));
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn missing_ref_on_dispatch_warns() {
        let mut ctx = ctx();
        let event = Event::new(EventKind::Dispatch, json!({}));
        let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[0].code.as_deref(), Some(codes::ARTIFACT_MISSING));
        assert!(findings[0].message.contains("paraphrase"));
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn inline_index_persists_artifact_and_record() {
        let mut ctx = ctx();
        let event = Event::new(
            EventKind::Compact,
            json!({
                "handoff_index": {
                    "conclusions": ["auth rewrite complete"],
                    "verified": ["cargo test -p aor"],
                    "files": [{"path": "src/lib.rs", "status": "modified"}],
                    "decisions": ["memo:m-1"],
                    "risks": ["token expiry"],
                }
            }),
        );
        let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].code.as_deref(), Some(codes::INDEX_PERSISTED));

        let id = findings[0].artifact.clone().expect("finding artifact id");
        assert!(id.contains("handoff/"));

        let bytes = ctx.artifacts.read(&id).unwrap();
        let parsed: HandoffIndex = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.conclusions, vec!["auth rewrite complete"]);
        assert_eq!(parsed.files[0].path, "src/lib.rs");
        assert_eq!(parsed.files[0].status, "modified");
        assert_eq!(parsed.digest().unwrap(), aor::sha256_hex(&bytes));

        assert_eq!(ctx.emitted.len(), 1);
        let record = &ctx.emitted[0];
        assert_eq!(record.gate, "handoff");
        assert_eq!(record.severity, Severity::Info);
        assert!(record.summary.contains("handoff index persisted"));
        assert!(record.summary.contains(&parsed.digest().unwrap()[..16]));
        assert_eq!(record.artifact.as_deref(), Some(id.as_str()));
        assert_eq!(record.ts_ms, event.ts_ms);
        assert!(record.channel.is_none());
    }

    #[test]
    fn inline_index_with_matching_digest_is_accepted() {
        let mut ctx = ctx();
        let index = HandoffIndex {
            conclusions: vec!["done".into()],
            ..HandoffIndex::default()
        };
        let digest = index.digest().unwrap();
        let event = Event::new(
            EventKind::Dispatch,
            json!({"handoff_index": index, "handoff_sha256": digest}),
        );
        let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(ctx.emitted.len(), 1);
    }

    #[test]
    fn inline_index_digest_mismatch_is_high_and_not_persisted() {
        let mut ctx = ctx();
        let event = Event::new(
            EventKind::Compact,
            json!({
                "handoff_index": {"conclusions": ["done"]},
                "handoff_sha256": "0".repeat(64),
            }),
        );
        let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].code.as_deref(), Some(codes::DIGEST_MISMATCH));
        assert!(aor::Verdict::of(&findings).refused());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn malformed_or_empty_index_is_rejected() {
        let mut ctx = ctx();
        for (detail, code) in [
            (
                json!({"handoff_index": {"conclusions": "not-a-list"}}),
                codes::INDEX_MALFORMED,
            ),
            (json!({"handoff_index": {}}), codes::INDEX_EMPTY),
            (
                json!({
                    "handoff_index": {"conclusions": ["done"]},
                    "handoff_sha256": "short",
                }),
                codes::DIGEST_MALFORMED,
            ),
            (
                json!({"handoff_sha256": "0".repeat(64)}),
                codes::DIGEST_MISSING,
            ),
        ] {
            let event = Event::new(EventKind::Compact, detail);
            let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
            assert_eq!(findings[0].severity, Severity::High, "{code}");
            assert_eq!(findings[0].code.as_deref(), Some(code));
            assert!(aor::Verdict::of(&findings).refused());
        }
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn verified_ref_is_info() {
        let mut ctx = ctx();
        let artifact = ctx
            .artifacts
            .write("handoff/1700000000000.json", br#"{"conclusions":["done"]}"#)
            .unwrap();
        let digest = aor::sha256_hex(br#"{"conclusions":["done"]}"#);
        let event = Event::new(
            EventKind::Dispatch,
            json!({"handoff_ref": artifact, "handoff_sha256": digest}),
        );
        let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].code.as_deref(), Some(codes::REF_VERIFIED));
        assert_eq!(findings[0].artifact.as_deref(), Some(artifact.as_str()));
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn unverifiable_refs_are_high_rejections() {
        let mut ctx = ctx();
        let artifact = ctx
            .artifacts
            .write("handoff/1700000000000.json", br#"{"conclusions":["done"]}"#)
            .unwrap();
        for (detail, code) in [
            (
                json!({"handoff_ref": artifact.clone()}),
                codes::DIGEST_MISSING,
            ),
            (
                json!({"handoff_ref": artifact.clone(), "handoff_sha256": "not-a-digest"}),
                codes::DIGEST_MALFORMED,
            ),
            (
                json!({"handoff_ref": artifact.clone(), "handoff_sha256": "0".repeat(64)}),
                codes::DIGEST_MISMATCH,
            ),
            (
                json!({
                    "handoff_ref": "handoff/missing.json",
                    "handoff_sha256": "0".repeat(64),
                }),
                codes::REF_MISSING,
            ),
            (json!({"handoff_ref": 42}), codes::REF_INVALID),
        ] {
            let event = Event::new(EventKind::Dispatch, detail);
            let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
            assert_eq!(findings[0].severity, Severity::High, "{code}");
            assert_eq!(findings[0].code.as_deref(), Some(code));
            assert!(aor::Verdict::of(&findings).refused());
        }
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn toolcall_ignored() {
        let mut ctx = ctx();
        // Even carrying a reference, a non-handoff moment is out of scope.
        let event = Event::new(
            EventKind::ToolCall,
            json!({"handoff_ref": "handoff/1700000000000.json"}),
        );
        let findings = HandoffGate.observe(&event, &mut ctx).unwrap();
        assert!(findings.is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn profiles_declared_implemented() {
        for profile in DESCRIPTOR.profiles {
            assert_eq!(profile.state, ProfileState::Implemented);
        }
    }
}
