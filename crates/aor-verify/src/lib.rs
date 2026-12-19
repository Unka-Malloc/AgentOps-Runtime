//! aor-verify — Verify-Budget gate for AgentOps-Runtime.
//!
//! Verify-Budget: targeted checks run freely, full regression is a one-shot
//! event, outbound evidence binds HEAD.
//!
//! ## Observed events
//!
//! [`VerifyGate`] observes [`EventKind::Verify`]. `Event.detail` fields:
//!
//! - `command` (string, **required**): the verification command about to
//!   run. Missing or non-string → a `Warn` finding and nothing else.
//!   Present but empty → a `High` rejection (no substantive check).
//! - `task` (string, default `"default"`): work-item id; scopes the
//!   full-regression counter key `verify.full.<task>` (24 h window).
//! - `head_sha` (string, optional): commit the run validates. Must be a
//!   7–64 character hexadecimal git object id when supplied.
//! - `result` (string, optional): outcome vocabulary owned by the host
//!   (`"pass"`, `"fail"`, ...); stored verbatim, never interpreted here.
//!
//! When both `head_sha` and `result` are present, a [`VerifyEvidence`]
//! artifact is written as `verify/<task>-<lowercase head_sha>.json` and a [`Record`]
//! carrying the artifact id is emitted — the evidence an outbound-boundary
//! checker consumes at the outbound-boundary channel and a close request
//! binds by artifact id plus [`VerifyEvidence::digest`].
//!
//! A claimed binding must be complete. Supplying `head_sha` without
//! `result`, or `result` without `head_sha`, is a `High` finding with a
//! stable [`codes`] value and no evidence artifact: half a binding is
//! not proof. A malformed `head_sha` or an empty `result` is likewise
//! rejected. Gates still never block — `High` folds to `Verdict::Refuse`
//! and the host channel owns fail-closed execution.
//!
//! ## Full vs targeted
//!
//! [`classify`] marks a command [`VerifyClass::Full`] when it plausibly runs
//! the whole suite, [`VerifyClass::Targeted`] otherwise:
//!
//! - `cargo test` / `cargo nextest run`: `Full` only with no positional
//!   filter and no subset selector (`-p`/`--package`, `--bin`, `--test`,
//!   `--example`, `--bench`, `--exclude`, `-E`/`--filter-expr`, `--skip`).
//! - `pytest` / `py.test`: `Full` only with no path argument and no
//!   `-k`/`-m`/`--deselect`/`--ignore`/`--lf`/`--ff` filter.
//! - `flutter test`: `Full` only with no path and no
//!   `--plain-name`/`--tags`/`--exclude-tags` filter.
//! - `npm test` / `npm run test`: `Full` only when bare.
//!
//! Scope-neutral flags are skipped, including the separate value token of
//! known flags (`cargo test --features x`, `pytest -n auto`). Anything
//! unrecognized — including unknown commands and filter-looking positionals
//! — errs toward `Targeted`: a missed `Full` only delays a budget hint,
//! while a false `Full` would nag on every targeted check.

use aor::{
    Enforcement, Event, EventKind, Finding, Gate, GateContext, GateDescriptor, Profile,
    ProfileState, Record, Result, Severity,
};

/// Stable machine-readable codes carried by verify findings. A `High`
/// with one of these codes folds to `Verdict::Refuse` at the host.
pub mod codes {
    pub const COMMAND_MISSING: &str = "verify.command_missing";
    pub const COMMAND_EMPTY: &str = "verify.command_empty";
    pub const TARGETED: &str = "verify.targeted";
    pub const FULL_FIRST: &str = "verify.full_first";
    pub const FULL_REPEATED: &str = "verify.full_repeated";
    pub const HEAD_WITHOUT_RESULT: &str = "verify.head_without_result";
    pub const RESULT_WITHOUT_HEAD: &str = "verify.result_without_head";
    pub const HEAD_INVALID: &str = "verify.head_sha_invalid";
    pub const RESULT_INVALID: &str = "verify.result_invalid";
    pub const EVIDENCE_BOUND: &str = "verify.evidence_bound";
}

/// Evidence schema shared with close through `aor` core. Re-exported
/// under the gate's historical name.
pub use aor::VerificationEvidence as VerifyEvidence;

/// 24 h window for the per-task full-regression counter.
const FULL_WINDOW_MS: u64 = 24 * 60 * 60 * 1_000;

/// Flags that reduce a `cargo test`/`nextest` run to a subset → `Targeted`.
const CARGO_SELECT: &[&str] = &[
    "-p",
    "--package",
    "--bin",
    "--test",
    "--example",
    "--bench",
    "--exclude",
    "-E",
    "--filter-expr",
    "--skip",
];
/// Scope-neutral `cargo`/`nextest`/libtest flags taking a separate value.
const CARGO_VALUE: &[&str] = &[
    "-j",
    "--jobs",
    "--features",
    "--target",
    "--target-dir",
    "--manifest-path",
    "--config",
    "--profile",
    "--color",
    "-Z",
    "--test-threads",
    "--format",
    "--report-time",
    "--logfile",
    "--partition",
    "--run-count",
    "--retries",
    "-P",
];
/// Flags that reduce a `pytest` run to a subset → `Targeted`.
const PYTEST_SELECT: &[&str] = &[
    "-k",
    "-m",
    "--deselect",
    "--ignore",
    "--ignore-glob",
    "--lf",
    "--last-failed",
    "--ff",
    "--failed-first",
];
/// Scope-neutral `pytest` flags taking a separate value.
const PYTEST_VALUE: &[&str] = &[
    "-n",
    "-c",
    "-o",
    "-p",
    "-W",
    "--maxfail",
    "--junitxml",
    "--junit-xml",
    "--tb",
    "--rootdir",
    "--basetemp",
    "--confcutdir",
    "--color",
    "--verbosity",
    "--pythonwarnings",
];
/// Flags that reduce a `flutter test` run to a subset → `Targeted`.
const FLUTTER_SELECT: &[&str] = &["--plain-name", "--tags", "--exclude-tags"];
/// Scope-neutral `flutter test` flags taking a separate value.
const FLUTTER_VALUE: &[&str] = &[
    "-r",
    "--reporter",
    "-j",
    "--concurrency",
    "--timeout",
    "--platform",
    "--device-id",
    "-d",
    "--flavor",
    "--dart-define",
    "--dart-define-from-file",
    "--test-randomize-ordering-seed",
    "--coverage-path",
];

/// Declared coverage: regression discipline on the dispatch + observation
/// channels, evidence production for the outbound boundary.
const PROFILES: &[Profile] = &[
    Profile::new(Enforcement::ManagedDispatch, ProfileState::Implemented),
    Profile::new(Enforcement::HookObserve, ProfileState::Implemented),
    Profile::new(Enforcement::OutboundBoundary, ProfileState::Implemented),
];

pub const DESCRIPTOR: GateDescriptor = GateDescriptor {
    name: "verify",
    summary: "Verify-Budget: targeted checks run freely, full regression is a one-shot event, outbound evidence binds HEAD.",
    profiles: PROFILES,
};

pub const fn descriptor() -> &'static GateDescriptor {
    &DESCRIPTOR
}

/// Scope of a verification command, per [`classify`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyClass {
    /// Runs (or plausibly runs) the whole suite.
    Full,
    /// Explicitly filtered / pathed / packaged run — or anything the
    /// heuristic cannot prove `Full`.
    Targeted,
}

/// Classify a verification command by suite scope.
///
/// Token-based heuristic: find a runner token (`cargo`, `pytest`, `flutter`,
/// `npm`) at command start or right after a shell separator, then scan its
/// arguments. A positional token is a test-name filter or path (`Targeted`);
/// a flag in the runner's select-list is a subset selector (`Targeted`);
/// other flags are scope-neutral, with known value-taking flags also
/// consuming the next token. Rules per runner are documented in the module
/// docs; anything unrecognized returns [`VerifyClass::Targeted`].
pub fn classify(command: &str) -> VerifyClass {
    let tokens: Vec<&str> = command.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        // A runner only counts at command start or after a shell separator,
        // so `echo cargo test` and paths like `bin/pytest` do not match.
        let preceded = i == 0 || matches!(tokens[i - 1], "&&" | "||" | ";" | "|");
        if !preceded {
            continue;
        }
        let rest = &tokens[i + 1..];
        match *tok {
            "cargo" if rest.first() == Some(&"test") => {
                return classify_rest(&rest[1..], CARGO_SELECT, CARGO_VALUE);
            }
            "cargo" if rest.first() == Some(&"nextest") => {
                let args = if rest.get(1) == Some(&"run") {
                    &rest[2..]
                } else {
                    &rest[1..]
                };
                return classify_rest(args, CARGO_SELECT, CARGO_VALUE);
            }
            "pytest" | "py.test" => {
                return classify_rest(rest, PYTEST_SELECT, PYTEST_VALUE);
            }
            "flutter" if rest.first() == Some(&"test") => {
                return classify_rest(&rest[1..], FLUTTER_SELECT, FLUTTER_VALUE);
            }
            "npm" if rest.first() == Some(&"test") => {
                return if rest.len() == 1 {
                    VerifyClass::Full
                } else {
                    VerifyClass::Targeted
                };
            }
            "npm" if rest.first() == Some(&"run") => {
                return if rest.len() == 2 && rest.get(1) == Some(&"test") {
                    VerifyClass::Full
                } else {
                    VerifyClass::Targeted
                };
            }
            _ => {}
        }
    }
    VerifyClass::Targeted
}

/// Joined short-flag form of a subset selector, e.g. `-pfoo` or `-kexpr`.
fn joined_select(token: &str, select: &[&str]) -> bool {
    !token.starts_with("--")
        && token.len() > 2
        && select.iter().any(|s| s.len() == 2 && token.starts_with(s))
}

/// Scan a runner's arguments: positional → `Targeted`, subset selector →
/// `Targeted`, neutral flag → skip (known value flags skip one extra token).
fn classify_rest(rest: &[&str], select: &[&str], value_flags: &[&str]) -> VerifyClass {
    let mut i = 0;
    while i < rest.len() {
        let token = rest[i];
        if matches!(token, "&&" | "||" | ";" | "|") {
            break; // next shell command — this runner's scope is decided
        }
        let flag = token.split('=').next().unwrap_or(token);
        if select.contains(&flag) || joined_select(token, select) {
            return VerifyClass::Targeted;
        }
        if token.starts_with('-') {
            i += if value_flags.contains(&flag) { 2 } else { 1 };
            continue;
        }
        return VerifyClass::Targeted; // positional → filter / path
    }
    VerifyClass::Full
}

/// The Verify-Budget gate. Stateless; all memory lives in `Store` counters.
#[derive(Default)]
pub struct VerifyGate;

impl VerifyGate {
    pub const fn new() -> Self {
        Self
    }
}

impl Gate for VerifyGate {
    fn descriptor(&self) -> &'static GateDescriptor {
        &DESCRIPTOR
    }

    fn observe(&self, event: &Event, ctx: &mut dyn GateContext) -> Result<Vec<Finding>> {
        if event.kind != EventKind::Verify {
            return Ok(Vec::new());
        }
        let Some(command) = event.detail.get("command").and_then(|c| c.as_str()) else {
            return Ok(vec![Finding::coded(
                DESCRIPTOR.name,
                Severity::Warn,
                codes::COMMAND_MISSING,
                "verify event missing detail.command",
            )]);
        };
        if command.trim().is_empty() {
            return Ok(vec![Finding::coded(
                DESCRIPTOR.name,
                Severity::High,
                codes::COMMAND_EMPTY,
                "verify event has an empty command — no substantive check",
            )]);
        }
        let task = event
            .detail
            .get("task")
            .and_then(|t| t.as_str())
            .filter(|t| !t.trim().is_empty())
            .unwrap_or("default");
        let mut findings = Vec::new();

        match classify(command) {
            VerifyClass::Targeted => findings.push(Finding::coded(
                DESCRIPTOR.name,
                Severity::Info,
                codes::TARGETED,
                "targeted verification",
            )),
            VerifyClass::Full => {
                let key = format!("verify.full.{task}");
                ctx.store().counter_hit(&key, event.ts_ms)?;
                let count = ctx
                    .store()
                    .counter_count(&key, event.ts_ms.saturating_sub(FULL_WINDOW_MS))?;
                if count == 1 {
                    findings.push(Finding::coded(
                        DESCRIPTOR.name,
                        Severity::Info,
                        codes::FULL_FIRST,
                        "first full regression recorded",
                    ));
                } else {
                    findings.push(Finding::coded(
                        DESCRIPTOR.name,
                        Severity::Warn,
                        codes::FULL_REPEATED,
                        format!(
                            "repeated full regression #{count} for task {task} — reuse evidence or justify"
                        ),
                    ));
                }
            }
        }

        // HEAD-bound evidence is produced for targeted and full runs alike —
        // the outbound-boundary checker and close gate bind it by artifact
        // id plus digest. A half-declared or malformed binding is rejected
        // instead of being persisted as if it proved something.
        let head_claim = event.detail.get("head_sha").filter(|v| !v.is_null());
        let result_claim = event.detail.get("result").filter(|v| !v.is_null());
        match (head_claim, result_claim) {
            (None, None) => {}
            (Some(head_value), Some(result_value)) => {
                let Some(head_sha) = head_value.as_str() else {
                    findings.push(Finding::coded(
                        DESCRIPTOR.name,
                        Severity::High,
                        codes::HEAD_INVALID,
                        "verify evidence head_sha must be a hexadecimal string",
                    ));
                    return Ok(findings);
                };
                let Some(result) = result_value.as_str() else {
                    findings.push(Finding::coded(
                        DESCRIPTOR.name,
                        Severity::High,
                        codes::RESULT_INVALID,
                        "verify evidence result must be a non-empty string",
                    ));
                    return Ok(findings);
                };
                if !valid_head_sha(head_sha) {
                    findings.push(Finding::coded(
                        DESCRIPTOR.name,
                        Severity::High,
                        codes::HEAD_INVALID,
                        format!("verify evidence head_sha is not a 7–64 character hex object id: {head_sha}"),
                    ));
                } else if result.trim().is_empty() {
                    findings.push(Finding::coded(
                        DESCRIPTOR.name,
                        Severity::High,
                        codes::RESULT_INVALID,
                        "verify evidence result is empty",
                    ));
                } else {
                    let evidence = VerifyEvidence {
                        task: task.to_string(),
                        head_sha: head_sha.to_string(),
                        command: command.to_string(),
                        result: result.to_string(),
                        ts_ms: event.ts_ms,
                    };
                    let digest = evidence.digest();
                    let artifact = ctx.artifacts().write(
                        &format!(
                            "verify/{}-{}.json",
                            safe_component(task),
                            head_sha.to_ascii_lowercase()
                        ),
                        evidence.to_json().as_bytes(),
                    )?;
                    let sha8 = head_sha.get(..8).unwrap_or(head_sha);
                    let digest8 = digest.get(..16).unwrap_or(&digest);
                    ctx.emit(Record {
                        id: 0,
                        ts_ms: event.ts_ms,
                        gate: DESCRIPTOR.name.to_string(),
                        channel: None,
                        severity: Severity::Info,
                        summary: format!("evidence bound to HEAD {sha8} sha256 {digest8}"),
                        artifact: Some(artifact.clone()),
                        trace_id: None,
                    });
                    let mut finding = Finding::coded(
                        DESCRIPTOR.name,
                        Severity::Info,
                        codes::EVIDENCE_BOUND,
                        format!("verification evidence bound to HEAD {sha8}"),
                    );
                    finding.artifact = Some(artifact);
                    findings.push(finding);
                }
            }
            (Some(head_value), None) => {
                let valid = head_value.as_str().is_some_and(valid_head_sha);
                let (code, message) = if valid {
                    (
                        codes::HEAD_WITHOUT_RESULT,
                        "verify evidence declares head_sha without result".to_string(),
                    )
                } else {
                    (
                        codes::HEAD_INVALID,
                        "verify evidence head_sha is not a 7–64 character hex object id"
                            .to_string(),
                    )
                };
                findings.push(Finding::coded(
                    DESCRIPTOR.name,
                    Severity::High,
                    code,
                    message,
                ));
            }
            (None, Some(result_value)) => {
                let valid = result_value
                    .as_str()
                    .is_some_and(|result| !result.trim().is_empty());
                let (code, message) = if valid {
                    (
                        codes::RESULT_WITHOUT_HEAD,
                        "verify evidence declares result without head_sha".to_string(),
                    )
                } else {
                    (
                        codes::RESULT_INVALID,
                        "verify evidence result must be a non-empty string".to_string(),
                    )
                };
                findings.push(Finding::coded(
                    DESCRIPTOR.name,
                    Severity::High,
                    code,
                    message,
                ));
            }
        }
        Ok(findings)
    }
}

/// A git object id: 7–64 hexadecimal characters, the range spanning an
/// abbreviated to a full SHA-256 commit id.
fn valid_head_sha(value: &str) -> bool {
    let value = value.trim();
    (7..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Keep an artifact name inside its `verify/` namespace. Hosts own the
/// task vocabulary, so path separators and control characters are folded
/// to `_` instead of escaping or nesting the sink path.
fn safe_component(value: &str) -> String {
    let sanitized: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "default".to_string()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aor::mem::{MemArtifacts, MemStore, TestContext};
    use aor::ArtifactSink;
    use serde_json::json;

    fn ev(detail: serde_json::Value, ts_ms: u64) -> Event {
        Event {
            kind: EventKind::Verify,
            detail,
            ts_ms,
        }
    }

    #[test]
    fn suite_wide_commands_classify_full() {
        for c in [
            "cargo test",
            "cargo test --workspace --all-features",
            "cargo test --features foo",
            "cargo nextest run",
            "cargo nextest run --release",
            "cd crates && cargo test",
            "pytest",
            "pytest -xvs",
            "pytest -n auto",
            "pytest --maxfail 2 -q",
            "flutter test",
            "flutter test --coverage",
            "npm test",
            "npm run test",
        ] {
            assert_eq!(classify(c), VerifyClass::Full, "{c}");
        }
    }

    #[test]
    fn filtered_commands_classify_targeted() {
        for c in [
            "cargo test my_test",
            "cargo test -p aor-verify",
            "cargo test --package=aor-verify",
            "cargo test --test integration",
            "cargo test -- it_filters",
            "cargo nextest run --filter-expr 'test(foo)'",
            "cargo build",
            "echo cargo test",
            "pytest tests/test_foo.py",
            "pytest -k login",
            "pytest -klogin",
            "pytest --deselect tests/x.py",
            "pytest --lf",
            "flutter test test/widget_test.dart",
            "flutter test --plain-name login",
            "npm test -- --watch",
            "npm run test:e2e",
            "npm run build",
            "make test",
            "",
        ] {
            assert_eq!(classify(c), VerifyClass::Targeted, "{c}");
        }
    }

    #[test]
    fn non_verify_events_are_ignored() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let e = Event {
            kind: EventKind::ToolCall,
            detail: json!({ "command": "cargo test" }),
            ts_ms: 1,
        };
        assert!(gate.observe(&e, &mut ctx).unwrap().is_empty());
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn missing_command_warns() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        for detail in [json!({ "task": "t1" }), json!({ "command": 7 })] {
            let f = gate.observe(&ev(detail, 1), &mut ctx).unwrap();
            assert_eq!(f.len(), 1);
            assert_eq!(f[0].severity, Severity::Warn);
            assert_eq!(f[0].code.as_deref(), Some(codes::COMMAND_MISSING));
            assert!(f[0].message.contains("command"));
        }
    }

    #[test]
    fn empty_command_is_a_high_rejection() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        for command in ["", "   "] {
            let f = gate
                .observe(
                    &ev(
                        json!({
                            "command": command,
                            "head_sha": "abcdef1",
                            "result": "pass",
                        }),
                        1,
                    ),
                    &mut ctx,
                )
                .unwrap();
            assert_eq!(f.len(), 1);
            assert_eq!(f[0].severity, Severity::High);
            assert_eq!(f[0].code.as_deref(), Some(codes::COMMAND_EMPTY));
            assert!(aor::Verdict::of(&f).refused());
        }
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn targeted_verification_is_info_without_record() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let f = gate
            .observe(
                &ev(json!({ "command": "cargo test -p aor-verify" }), 1),
                &mut ctx,
            )
            .unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].code.as_deref(), Some(codes::TARGETED));
        assert_eq!(f[0].message, "targeted verification");
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn first_full_regression_is_info() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let f = gate
            .observe(
                &ev(json!({ "command": "cargo test", "task": "t1" }), 1_000),
                &mut ctx,
            )
            .unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].code.as_deref(), Some(codes::FULL_FIRST));
        assert_eq!(f[0].message, "first full regression recorded");
    }

    #[test]
    fn repeated_full_regression_warns() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let t0 = 1_000_000;
        let detail = json!({ "command": "cargo test", "task": "t1" });

        gate.observe(&ev(detail.clone(), t0), &mut ctx).unwrap();

        let f = gate
            .observe(&ev(detail.clone(), t0 + 60_000), &mut ctx)
            .unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Warn);
        assert_eq!(f[0].code.as_deref(), Some(codes::FULL_REPEATED));
        assert!(f[0].message.contains("repeated full regression #2"));
        assert!(f[0].message.contains("t1"));

        let f = gate.observe(&ev(detail, t0 + 120_000), &mut ctx).unwrap();
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(f[0].message.contains("#3"));
    }

    #[test]
    fn full_counters_are_scoped_by_task() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        for task in ["a", "b"] {
            let f = gate
                .observe(
                    &ev(json!({ "command": "cargo test", "task": task }), 1_000),
                    &mut ctx,
                )
                .unwrap();
            assert_eq!(f[0].severity, Severity::Info, "task {task}");
            assert_eq!(f[0].message, "first full regression recorded");
        }
    }

    #[test]
    fn evidence_binds_head_and_emits_record() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let e = ev(
            json!({
                "command": "cargo test",
                "task": "t1",
                "head_sha": "abcdef1234567890",
                "result": "pass",
            }),
            42,
        );
        let f = gate.observe(&e, &mut ctx).unwrap();
        assert_eq!(f.len(), 2); // first-full Info + evidence-bound Info
        assert!(f
            .iter()
            .any(|f| f.code.as_deref() == Some(codes::EVIDENCE_BOUND)
                && f.severity == Severity::Info));

        assert_eq!(ctx.emitted.len(), 1);
        let rec = &ctx.emitted[0];
        assert_eq!(rec.gate, "verify");
        assert!(rec.summary.contains("abcdef12"));

        let id = rec.artifact.clone().expect("artifact id");
        assert_eq!(id, "verify/t1-abcdef1234567890.json");
        let bytes = ctx.artifacts.read(&id).unwrap();
        let parsed: VerifyEvidence = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.task, "t1");
        assert_eq!(parsed.head_sha, "abcdef1234567890");
        assert_eq!(parsed.command, "cargo test");
        assert_eq!(parsed.result, "pass");
        assert_eq!(parsed.ts_ms, 42);
        // The digest a close request declares covers exactly these bytes.
        assert_eq!(aor::sha256_hex(&bytes), parsed.digest());
    }

    #[test]
    fn evidence_is_written_for_targeted_runs_too() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let e = ev(
            json!({
                "command": "cargo test -p aor-verify",
                "head_sha": "deadbeef00",
                "result": "fail",
            }),
            7,
        );
        let f = gate.observe(&e, &mut ctx).unwrap();
        assert_eq!(f[0].message, "targeted verification");
        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(
            ctx.emitted[0].artifact.as_deref(),
            Some("verify/default-deadbeef00.json")
        );
    }

    #[test]
    fn evidence_needs_both_head_sha_and_result() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        for (detail, code) in [
            (
                json!({ "command": "cargo test", "head_sha": "abcdef1234567890" }),
                codes::HEAD_WITHOUT_RESULT,
            ),
            (
                json!({ "command": "cargo test", "result": "pass" }),
                codes::RESULT_WITHOUT_HEAD,
            ),
        ] {
            let f = gate.observe(&ev(detail, 1), &mut ctx).unwrap();
            let rejection = f
                .iter()
                .find(|f| f.severity == Severity::High)
                .expect("half binding rejected");
            assert_eq!(rejection.code.as_deref(), Some(code));
            assert!(aor::Verdict::of(&f).refused());
        }
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn malformed_head_and_empty_result_are_rejected_without_evidence() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        for (detail, code) in [
            (
                json!({ "command": "cargo test", "head_sha": "not-a-sha", "result": "pass" }),
                codes::HEAD_INVALID,
            ),
            (
                json!({ "command": "cargo test", "head_sha": "abcdef1", "result": " " }),
                codes::RESULT_INVALID,
            ),
            (
                json!({ "command": "cargo test", "head_sha": 7, "result": "pass" }),
                codes::HEAD_INVALID,
            ),
            (
                json!({ "command": "cargo test", "head_sha": "abcdef1", "result": 7 }),
                codes::RESULT_INVALID,
            ),
        ] {
            let f = gate.observe(&ev(detail, 1), &mut ctx).unwrap();
            let rejection = f
                .iter()
                .find(|f| f.severity == Severity::High)
                .unwrap_or_else(|| panic!("expected rejection for {code}"));
            assert_eq!(rejection.code.as_deref(), Some(code));
            assert!(aor::Verdict::of(&f).refused());
        }
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn artifact_names_are_confined_to_the_verify_namespace() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let e = ev(
            json!({
                "command": "cargo test",
                "task": "../../escape",
                "head_sha": "ABCDEF1",
                "result": "pass",
            }),
            1,
        );
        gate.observe(&e, &mut ctx).unwrap();
        let artifact = ctx.emitted[0].artifact.as_deref().unwrap();
        assert_eq!(artifact, "verify/.._.._escape-abcdef1.json");
        assert!(ctx.artifacts.read(artifact).is_ok());
    }

    #[test]
    fn non_passing_result_still_binds_but_carries_its_verbatim_outcome() {
        let gate = VerifyGate::new();
        let mut ctx = TestContext::new(MemStore::new(), MemArtifacts::new());
        let e = ev(
            json!({
                "command": "cargo test",
                "task": "t1",
                "head_sha": "abcdef1",
                "result": "host-specific-outcome",
            }),
            1,
        );
        gate.observe(&e, &mut ctx).unwrap();
        let artifact = ctx.emitted[0].artifact.as_deref().unwrap();
        let parsed: VerifyEvidence =
            serde_json::from_slice(&ctx.artifacts.read(artifact).unwrap()).unwrap();
        assert_eq!(parsed.result, "host-specific-outcome");
        assert!(!parsed.is_passing());
    }
}
