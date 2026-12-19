use aor::mem::{MemArtifacts, MemStore, TestContext};
use aor::{Event, EventKind, Gate, Severity, Verdict};
use aor_runtime::Runtime;
use serde_json::json;

fn main() -> aor::Result<()> {
    let event = Event::new(EventKind::Compact, json!({}));
    let mut context = TestContext::new(MemStore::new(), MemArtifacts::new());
    let selected = aor_handoff::HandoffGate.observe(&event, &mut context)?;
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].severity, Severity::Warn);
    let runtime = Runtime::new(Box::new(MemStore::new()), Box::new(MemArtifacts::new()));
    let findings = runtime.dispatch(&event)?;
    assert!(findings
        .iter()
        .any(|finding| finding.gate == "handoff" && finding.severity == Severity::Warn));
    println!(
        "{}",
        json!({"findings": findings, "verdict": Verdict::of(&findings)})
    );
    Ok(())
}
