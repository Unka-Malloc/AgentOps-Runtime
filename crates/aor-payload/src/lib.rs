//! aor-payload — Payload-Gate gate for AgentOps-Runtime.
//!
//! Payload-Gate: payload size budget for handoff bodies and dispatch
//! payloads; windowed-read strategy and oversized-input split
//! authorization.
//!
//! ## Detail contract (`EventKind::Compact` and `EventKind::Dispatch`)
//!
//! The budget applies to the handoff body written at compaction and to
//! the dispatch payload built from it. `event.detail` is host-provided
//! JSON; the gate reads:
//!
//! - `content` — optional string; inline task content. When this single
//!   field alone exceeds [`WARN_BYTES`], the finding message carries
//!   `"; large inline content — prefer path reference"`. Every field in
//!   `detail` still counts toward the serialized size estimate.
//!
//! The estimate is the byte length of `serde_json::to_string(&detail)`
//! (see [`estimate_bytes`]). Payloads over [`WARN_BYTES`] produce a Warn
//! finding, over [`HIGH_BYTES`] a High finding — message
//! `"payload ~<size>B exceeds <budget>B — split task or window reads"` —
//! plus an emitted `Record` (`"payload <size>B over <level> budget"`).
//! Under budget the gate stays silent. The gate never blocks — the
//! managed-dispatch adapter owns the fail-closed dispatch decision.
//!
//! ## Structured repair payload
//!
//! Every over-budget finding carries [`codes::BUDGET_EXCEEDED`] plus a
//! `Finding.repairs` list a host can act on without parsing the message:
//!
//! - `payload.split_task` — `tier`, `size_bytes`, `budget_bytes`,
//!   `overflow_bytes`.
//! - `payload.window_read` — `size_bytes`, `budget_bytes`,
//!   `suggested_chunk_bytes`.
//! - `payload.path_reference` — only for oversized inline `content`:
//!   `field`, `content_bytes`, `budget_bytes`.
//!
//! Other event kinds are ignored.

use aor::{
    Enforcement, Event, EventKind, Finding, Gate, GateContext, GateDescriptor, Profile,
    ProfileState, Record, Repair, Result, Severity,
};

/// Stable machine-readable codes carried by payload findings.
pub mod codes {
    /// The serialized payload crossed a [`super::WARN_BYTES`] or
    /// [`super::HIGH_BYTES`] budget tier.
    pub const BUDGET_EXCEEDED: &str = "payload.budget_exceeded";
}

/// Serialized payload size at which the gate warns.
pub const WARN_BYTES: usize = 64 * 1024;
/// Serialized payload size at which the gate escalates to High.
pub const HIGH_BYTES: usize = 256 * 1024;

/// Declared coverage: the size budget applies identically on
/// managed-dispatch, hook-observe and outbound-boundary.
const PROFILES: &[Profile] = &[
    Profile::new(Enforcement::ManagedDispatch, ProfileState::Implemented),
    Profile::new(Enforcement::HookObserve, ProfileState::Implemented),
    Profile::new(Enforcement::OutboundBoundary, ProfileState::Implemented),
];

pub const DESCRIPTOR: GateDescriptor = GateDescriptor {
    name: "payload",
    summary: "Payload-Gate: handoff/dispatch payload size budget; windowed-read strategy and oversized-input split authorization.",
    profiles: PROFILES,
};

pub const fn descriptor() -> &'static GateDescriptor {
    &DESCRIPTOR
}

/// Payload-Gate: enforces the payload size budget on `EventKind::Compact`
/// (handoff body) and `EventKind::Dispatch`.
pub struct PayloadGate;

impl Gate for PayloadGate {
    fn descriptor(&self) -> &'static GateDescriptor {
        &DESCRIPTOR
    }

    fn observe(&self, event: &Event, ctx: &mut dyn GateContext) -> Result<Vec<Finding>> {
        if !matches!(event.kind, EventKind::Dispatch | EventKind::Compact) {
            return Ok(Vec::new());
        }
        let size = estimate_bytes(&event.detail);
        let (severity, budget, level) = if size > HIGH_BYTES {
            (Severity::High, HIGH_BYTES, "high")
        } else if size > WARN_BYTES {
            (Severity::Warn, WARN_BYTES, "warn")
        } else {
            return Ok(Vec::new());
        };
        let mut message =
            format!("payload ~{size}B exceeds {budget}B — split task or window reads");
        let repairs = budget_repairs(&event.detail, size, budget, level);
        if repairs.iter().any(|r| r.action == "payload.path_reference") {
            message.push_str("; large inline content — prefer path reference");
        }
        ctx.emit(Record {
            id: 0,
            ts_ms: event.ts_ms,
            gate: DESCRIPTOR.name.to_string(),
            channel: None,
            severity,
            summary: format!("payload {size}B over {level} budget"),
            artifact: None,
            trace_id: None,
        });
        Ok(vec![Finding::coded(
            DESCRIPTOR.name,
            severity,
            codes::BUDGET_EXCEEDED,
            message,
        )
        .with_repairs(repairs)])
    }
}

/// Serialized byte size of `detail` — the payload estimate the budget is
/// applied to. Pure check shared with the managed-dispatch adapter.
pub fn estimate_bytes(detail: &serde_json::Value) -> usize {
    serde_json::to_string(detail).unwrap_or_default().len()
}

/// Byte length of the inline `content` string, when present.
fn inline_content_bytes(detail: &serde_json::Value) -> Option<usize> {
    detail.get("content").and_then(|v| v.as_str()).map(str::len)
}

/// Structured remediation for an over-budget payload, in host
/// consideration order. `tier` is the budget tier that was crossed.
fn budget_repairs(
    detail: &serde_json::Value,
    size: usize,
    budget: usize,
    tier: &str,
) -> Vec<Repair> {
    let mut repairs = vec![
        Repair::new(
            "payload.split_task",
            "split the task into smaller dispatches under the budget",
        )
        .with_params(serde_json::json!({
            "tier": tier,
            "size_bytes": size,
            "budget_bytes": budget,
            "overflow_bytes": size.saturating_sub(budget),
        })),
        Repair::new(
            "payload.window_read",
            "replace bulk inline reads with windowed file reads",
        )
        .with_params(serde_json::json!({
            "size_bytes": size,
            "budget_bytes": budget,
            "suggested_chunk_bytes": WARN_BYTES,
        })),
    ];
    if let Some(content_bytes) = inline_content_bytes(detail).filter(|b| *b > WARN_BYTES) {
        repairs.push(
            Repair::new(
                "payload.path_reference",
                "move the inline content behind a path reference",
            )
            .with_params(serde_json::json!({
                "field": "content",
                "content_bytes": content_bytes,
                "budget_bytes": WARN_BYTES,
            })),
        );
    }
    repairs
}

#[cfg(test)]
mod tests {
    use super::*;
    use aor::mem::{MemArtifacts, MemStore, TestContext};
    use serde_json::json;

    fn ctx() -> TestContext {
        TestContext::new(MemStore::new(), MemArtifacts::new())
    }

    fn dispatch(detail: serde_json::Value) -> Event {
        Event::new(EventKind::Dispatch, detail)
    }

    #[test]
    fn under_budget_is_silent() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        let ev = dispatch(json!({"task": "fix the typo", "content": "small"}));
        assert!(gate.observe(&ev, &mut ctx).unwrap().is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn warn_tier_finding_and_record() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        // ~80 KiB total, no `content` field -> warn, no inline hint.
        let ev = dispatch(json!({
            "a": "x".repeat(40 * 1024),
            "b": "y".repeat(40 * 1024),
        }));
        let size = estimate_bytes(&ev.detail);
        assert!(size > WARN_BYTES && size <= HIGH_BYTES);
        let findings = gate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].gate, "payload");
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(
            findings[0].message,
            format!("payload ~{size}B exceeds {WARN_BYTES}B — split task or window reads")
        );
        assert_eq!(ctx.emitted.len(), 1);
        let record = &ctx.emitted[0];
        assert_eq!(record.gate, "payload");
        assert_eq!(record.severity, Severity::Warn);
        assert_eq!(record.summary, format!("payload {size}B over warn budget"));
    }

    #[test]
    fn high_tier_finding_and_record() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        // ~300 KiB total via two non-`content` fields -> high, no hint.
        let ev = dispatch(json!({
            "a": "x".repeat(150 * 1024),
            "b": "y".repeat(150 * 1024),
        }));
        let size = estimate_bytes(&ev.detail);
        assert!(size > HIGH_BYTES);
        let findings = gate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(
            findings[0].message,
            format!("payload ~{size}B exceeds {HIGH_BYTES}B — split task or window reads")
        );
        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(ctx.emitted[0].severity, Severity::High);
        assert_eq!(
            ctx.emitted[0].summary,
            format!("payload {size}B over high budget")
        );
    }

    #[test]
    fn large_content_appends_hint() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        // `content` alone over WARN_BYTES, total under HIGH_BYTES.
        let ev = dispatch(json!({"content": "x".repeat(WARN_BYTES + 1024)}));
        let findings = gate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert!(findings[0]
            .message
            .ends_with("; large inline content — prefer path reference"));
        assert_eq!(ctx.emitted.len(), 1);
    }

    #[test]
    fn estimate_bytes_matches_serialization() {
        let detail = json!({"a": 1, "b": ["x", "y"], "c": {"d": null}});
        assert_eq!(
            estimate_bytes(&detail),
            serde_json::to_string(&detail).unwrap().len()
        );
    }

    #[test]
    fn non_budget_events_are_ignored() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        let big = "x".repeat(HIGH_BYTES + 1024);
        for kind in [
            EventKind::Verify,
            EventKind::Close,
            EventKind::ToolCall,
            EventKind::Sweep,
        ] {
            let ev = Event::new(kind, json!({"content": big}));
            assert!(gate.observe(&ev, &mut ctx).unwrap().is_empty());
        }
        assert!(ctx.emitted.is_empty());
    }

    /// A detail whose serialized size is exactly `total` bytes.
    fn sized_detail(total: usize) -> serde_json::Value {
        let overhead = serde_json::to_string(&json!({"a": ""})).unwrap().len();
        let detail = json!({"a": "x".repeat(total - overhead)});
        assert_eq!(estimate_bytes(&detail), total);
        detail
    }

    #[test]
    fn budget_boundaries_are_exclusive() {
        let gate = PayloadGate;
        let at_warn = sized_detail(WARN_BYTES);
        let over_warn = sized_detail(WARN_BYTES + 1);
        let at_high = sized_detail(HIGH_BYTES);
        let over_high = sized_detail(HIGH_BYTES + 1);

        let mut ctx = ctx();
        assert!(gate
            .observe(&dispatch(at_warn), &mut ctx)
            .unwrap()
            .is_empty());

        let warn = gate.observe(&dispatch(over_warn), &mut ctx).unwrap();
        assert_eq!(warn[0].severity, Severity::Warn);

        let still_warn = gate.observe(&dispatch(at_high), &mut ctx).unwrap();
        assert_eq!(still_warn[0].severity, Severity::Warn);

        let high = gate.observe(&dispatch(over_high), &mut ctx).unwrap();
        assert_eq!(high[0].severity, Severity::High);
        assert_eq!(ctx.emitted.len(), 3);
    }

    #[test]
    fn compact_handoff_body_is_budgeted() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        let ev = Event::new(
            EventKind::Compact,
            json!({"handoff": "x".repeat(WARN_BYTES + 1024)}),
        );
        let findings = gate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[0].code.as_deref(), Some(codes::BUDGET_EXCEEDED));
        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(ctx.emitted[0].gate, "payload");
    }

    #[test]
    fn over_budget_finding_carries_structured_repairs() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        let ev = dispatch(sized_detail(WARN_BYTES + 1));
        let finding = gate.observe(&ev, &mut ctx).unwrap().remove(0);
        assert_eq!(finding.code.as_deref(), Some(codes::BUDGET_EXCEEDED));
        assert_eq!(finding.repairs.len(), 2);

        let split = &finding.repairs[0];
        assert_eq!(split.action, "payload.split_task");
        assert_eq!(split.params["tier"], "warn");
        assert_eq!(split.params["size_bytes"], WARN_BYTES + 1);
        assert_eq!(split.params["budget_bytes"], WARN_BYTES);
        assert_eq!(split.params["overflow_bytes"], 1);

        let window = &finding.repairs[1];
        assert_eq!(window.action, "payload.window_read");
        assert_eq!(window.params["suggested_chunk_bytes"], WARN_BYTES);
    }

    #[test]
    fn high_tier_repair_reports_high_budget() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        let ev = dispatch(sized_detail(HIGH_BYTES + 1));
        let finding = gate.observe(&ev, &mut ctx).unwrap().remove(0);
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.repairs[0].params["tier"], "high");
        assert_eq!(finding.repairs[0].params["budget_bytes"], HIGH_BYTES);
    }

    #[test]
    fn inline_content_adds_path_reference_repair() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        let ev = dispatch(json!({"content": "x".repeat(WARN_BYTES + 1)}));
        let finding = gate.observe(&ev, &mut ctx).unwrap().remove(0);
        let reference = finding
            .repairs
            .iter()
            .find(|r| r.action == "payload.path_reference")
            .expect("path reference repair");
        assert_eq!(reference.params["field"], "content");
        assert_eq!(reference.params["content_bytes"], WARN_BYTES + 1);
        assert_eq!(reference.params["budget_bytes"], WARN_BYTES);
        assert!(finding
            .message
            .ends_with("; large inline content — prefer path reference"));
    }

    #[test]
    fn serialized_finding_exposes_repairs_to_hosts() {
        let gate = PayloadGate;
        let mut ctx = ctx();
        let ev = dispatch(sized_detail(WARN_BYTES + 1));
        let finding = gate.observe(&ev, &mut ctx).unwrap().remove(0);
        let value = serde_json::to_value(finding).unwrap();
        assert_eq!(value["code"], codes::BUDGET_EXCEEDED);
        assert_eq!(value["repairs"][0]["action"], "payload.split_task");
        assert_eq!(value["repairs"][0]["params"]["budget_bytes"], WARN_BYTES);
    }

    #[test]
    fn profiles_are_implemented() {
        assert!(DESCRIPTOR
            .profiles
            .iter()
            .all(|p| p.state == ProfileState::Implemented));
    }
}
