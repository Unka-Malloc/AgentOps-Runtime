use aor::sha256_hex;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "aor-integration-modes-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create a new fixture directory");
        Self { root }
    }

    fn invoke(&self, args: &[&str], input: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aor"))
            .arg("--data-dir")
            .arg(&self.root)
            .args(args)
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fixture aor");
        let written = {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin.write_all(input.as_bytes())
        };
        let output = child.wait_with_output().expect("wait for fixture aor");
        written.expect("write synthetic input");
        output
    }

    fn serve(&self, input: &str) -> Vec<Value> {
        let output = self.invoke(&["serve"], input);
        assert!(
            output.status.success(),
            "serve failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("UTF-8 stdout")
            .lines()
            .map(|line| serde_json::from_str(line).expect("NDJSON reply"))
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).expect("remove self-created fixture directory");
    }
}

#[test]
fn missing_or_relative_data_roots_never_use_the_working_directory() {
    let fixture = Fixture::new();
    for arg in ["records", "update", "verify-chain"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aor"));
        cmd.current_dir(&fixture.root)
            .arg(arg)
            .env_remove("HOME")
            .env_remove("USERPROFILE");
        assert!(!cmd.output().unwrap().status.success());
        for value in ["", ".", "relative"] {
            let output = Command::new(env!("CARGO_BIN_EXE_aor"))
                .current_dir(&fixture.root)
                .args([arg, "--data-dir", value])
                .env("HOME", &fixture.root)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("--data-dir"));
            let output = cmd
                .env("HOME", value)
                .env("USERPROFILE", value)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("HOME"));
        }
    }
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 0);
    let fallback = fixture.root.join("account");
    assert!(Command::new(env!("CARGO_BIN_EXE_aor"))
        .arg("records")
        .current_dir(&fixture.root)
        .env("HOME", "")
        .env("USERPROFILE", &fallback)
        .output()
        .unwrap()
        .status
        .success());
    assert!(fallback.join(".agentops/agentops.db").exists());
}

#[cfg(unix)]
#[test]
fn relative_updater_requires_an_account_and_runs_as_one_path() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let account = fixture.root.join("account");
    fs::create_dir(&account).unwrap();
    let name = "update tool; echo shell";
    let script = account.join(name);
    fs::write(&script, "#!/bin/sh\nprintf ok > ran\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        fixture.root.join("config.json"),
        json!({"auto_update":{"demo": name}}).to_string(),
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_aor"));
    cmd.args(["update", "--data-dir"])
        .arg(&fixture.root)
        .current_dir(&fixture.root)
        .env_remove("HOME")
        .env_remove("USERPROFILE");
    assert!(!cmd.output().unwrap().status.success());
    assert!(!fixture.root.join("ran").exists());
    let output = cmd.env("HOME", account).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(fixture.root.join("ran")).unwrap(), b"ok");
}

#[test]
fn missing_explicit_config_or_bad_storage_does_not_open_a_default_database() {
    let fixture = Fixture::new();
    for args in [
        &["records", "--config", "missing.json"][..],
        &["update", "--config", ""],
        &["verify-chain", "--config"],
        &["records", "--data-dir", "."],
    ] {
        assert!(!fixture.invoke(args, "").status.success());
    }
    for contents in [
        "{",
        r#"{"storage":{"database":""}}"#,
        r#"{"storage":{"database":null}}"#,
        r#"{"storage":{"database":42}}"#,
    ] {
        fs::write(fixture.root.join("config.json"), contents).unwrap();
        assert!(!fixture.invoke(&["records"], "").status.success());
    }
    assert!(!fixture.root.join("agentops.db").exists());
}

#[test]
fn sidecar_and_cli_share_configured_database_and_data_root_artifacts() {
    let fixture = Fixture::new();
    fs::write(
        fixture.root.join("config.json"),
        json!({"storage":{"database":"nested/ledger.db"}}).to_string(),
    )
    .unwrap();
    let event = json!({"id":1,"method":"observe","params":{"kind":"verify","detail":{
        "task":"shared","head_sha":"0123456789abcdef","command":"cargo test","result":"pass"
    }}});
    let replies = fixture.serve(&format!("{event}\n"));
    assert_eq!(result(&replies[0], json!(1))["verdict"], "allow");
    assert!(fixture.root.join("nested/ledger.db").is_file());
    assert!(fixture
        .root
        .join("artifacts/verify/shared-0123456789abcdef.json")
        .is_file());
    let records = fixture.invoke(&["records", "--gate", "verify"], "");
    assert!(records.status.success());
    assert!(String::from_utf8_lossy(&records.stdout).contains("shared-0123456789abcdef.json"));
    assert!(!fixture.root.join("agentops.db").exists());
}

#[cfg(unix)]
#[test]
fn explicit_config_controls_both_updater_and_observation_chain() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let root = fixture.root.join("data");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("config.json"), "invalid").unwrap();
    let script = fixture.root.join("update tool");
    fs::write(&script, "#!/bin/sh\nprintf ok > ran\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let database = fixture.root.join("store/ledger.db");
    let config = fixture.root.join("launch.json");
    fs::write(
        &config,
        json!({
            "storage":{"database":database},
            "auto_update":{"demo":script,"disabled":false}
        })
        .to_string(),
    )
    .unwrap();
    let invoke = |cmd: &str| {
        Command::new(env!("CARGO_BIN_EXE_aor"))
            .current_dir(&fixture.root)
            .env_remove("HOME")
            .env_remove("USERPROFILE")
            .arg("--config")
            .arg(&config)
            .arg(cmd)
            .arg("--data-dir")
            .arg(&root)
            .output()
            .unwrap()
    };
    let update = invoke("update");
    assert!(
        update.status.success(),
        "{}",
        String::from_utf8_lossy(&update.stderr)
    );
    assert_eq!(fs::read(fixture.root.join("ran")).unwrap(), b"ok");
    assert!(database.is_file());
    let chain = invoke("verify-chain");
    assert!(chain.status.success());
    let report = String::from_utf8(chain.stdout).unwrap();
    assert!(
        report.contains("broken_at=none") && !report.contains("checked=0 "),
        "{report}"
    );
    assert!(!root.join("agentops.db").exists());
}

fn result(reply: &Value, id: Value) -> &Value {
    assert_eq!(reply.as_object().expect("reply object").len(), 2);
    assert_eq!(reply.get("id"), Some(&id));
    assert!(reply.get("error").is_none());
    let result = reply.get("result").expect("result field");
    assert!(result.is_object());
    result
}

fn error(reply: &Value, id: Value) -> &str {
    assert_eq!(reply.as_object().expect("reply object").len(), 2);
    assert_eq!(reply.get("id"), Some(&id));
    assert!(reply.get("result").is_none());
    reply["error"].as_str().expect("error string")
}

fn check_verdict(kind: &str, detail: &str, code: i32, verdict: &str) -> String {
    let fixture = Fixture::new();
    let output = fixture.invoke(&["check", kind, detail], "");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    assert_eq!(
        output.status.code(),
        Some(code),
        "{kind} stdout: {stdout}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout
            .lines()
            .any(|line| line == format!("verdict: {verdict}")),
        "{kind}: {stdout}"
    );
    stdout
}

#[test]
fn cli_check_compact_warns() {
    check_verdict("compact", "{}", 10, "warn");
}

#[test]
fn cli_check_dispatch_warns_missing_contract() {
    check_verdict("dispatch", "{}", 10, "warn");
}

#[test]
fn cli_check_dispatch_refuses_exclusive_resource_conflict() {
    let detail = json!({
        "manifest": "[[resource]]\nname = \"synthetic-lock\"\nkind = \"port\"\nexclusive = true\n",
        "resources": ["synthetic-lock"],
        "active_leases": ["synthetic-lock"]
    })
    .to_string();
    let stdout = check_verdict("dispatch", &detail, 20, "refuse");
    assert!(stdout.contains("exclusive resource conflict: synthetic-lock"));
}

#[test]
fn cli_check_toolcall_allows() {
    check_verdict("toolcall", "{}", 0, "allow");
}

#[test]
fn cli_check_close_refuses_pseudo_completion_and_allows_bound_evidence() {
    let fixture = Fixture::new();

    // A close with no verification artifact is a pseudo-completion.
    let refused_detail = json!({"todo_id": "task-1"}).to_string();
    let refused = fixture.invoke(&["check", "close", &refused_detail], "");
    let refused_stdout = String::from_utf8(refused.stdout).expect("UTF-8 stdout");
    assert_eq!(refused.status.code(), Some(20), "{refused_stdout}");
    assert!(refused_stdout.contains("verdict: refuse"));
    assert!(refused_stdout.contains("close.verification_missing"));

    // A digest-bound VerificationEvidence artifact proves the close.
    let evidence = json!({
        "task": "task-1",
        "head_sha": "0123456789abcdef",
        "command": "cargo test",
        "result": "pass",
        "ts_ms": 1,
    });
    let bytes = serde_json::to_vec(&evidence).expect("serialize evidence");
    let artifact_dir = fixture.root.join("artifacts").join("verify");
    fs::create_dir_all(&artifact_dir).expect("create artifact dir");
    fs::write(artifact_dir.join("task-1-0123456789abcdef.json"), &bytes)
        .expect("write evidence artifact");
    let allowed_detail = json!({
        "todo_id": "task-1",
        "verify_artifact": "verify/task-1-0123456789abcdef.json",
        "verify_sha256": sha256_hex(&bytes),
        "head_sha": "0123456789abcdef",
    })
    .to_string();
    let allowed = fixture.invoke(&["check", "close", &allowed_detail], "");
    let allowed_stdout = String::from_utf8(allowed.stdout).expect("UTF-8 stdout");
    assert_eq!(allowed.status.code(), Some(0), "{allowed_stdout}");
    assert!(allowed_stdout.contains("verdict: allow"));
    assert!(allowed_stdout.contains("close.verified"));
}

#[test]
fn cli_unknown_event_is_an_error_not_a_verdict() {
    let fixture = Fixture::new();
    let output = fixture.invoke(&["check", "unknown-event", "{}"], "");
    assert!(!output.status.success());
    assert!(!matches!(output.status.code(), Some(0 | 10 | 20)));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown event kind"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("verdict:"));
}

#[test]
fn stdio_survives_bad_requests_and_persists_records_across_processes() {
    let fixture = Fixture::new();
    let requests = [
        json!({"id": 1, "method": "check", "params": {"kind": "compact", "detail": {}}}),
        json!({
            "id": "verify",
            "method": "observe",
            "params": {
                "kind": "verify",
                "detail": {
                    "command": "cargo test -p synthetic --lib",
                    "task": "synthetic-task",
                    "head_sha": "0123456789abcdef",
                    "result": "pass"
                }
            }
        }),
        json!({
            "id": {"scope": "verify"},
            "method": "records",
            "params": {"gate": "verify", "limit": 10}
        }),
        json!({"id": true, "method": "sweep"}),
        json!({"id": ["unknown"], "method": "unknown"}),
    ];
    let input = format!(
        "not-json\n{}\n",
        requests
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
    let replies = fixture.serve(&input);
    assert_eq!(replies.len(), 6);
    assert!(error(&replies[0], Value::Null).starts_with("bad request line:"));

    let checked = result(&replies[1], json!(1));
    assert_eq!(checked["verdict"], "warn");
    assert!(checked["findings"]
        .as_array()
        .expect("check findings")
        .iter()
        .any(|finding| finding["gate"] == "handoff" && finding["severity"] == "warn"));

    let observed = result(&replies[2], json!("verify"));
    assert_eq!(observed["verdict"], "allow");
    assert!(observed["findings"]
        .as_array()
        .expect("observe findings")
        .iter()
        .any(|finding| finding["gate"] == "verify"));

    let records = result(&replies[3], json!({"scope": "verify"}))["records"]
        .as_array()
        .expect("records array");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["gate"], "verify");
    assert!(records[0]["id"].as_i64().expect("durable record ID") > 0);
    assert_eq!(
        records[0]["artifact"],
        "verify/synthetic-task-0123456789abcdef.json"
    );
    let swept = result(&replies[4], json!(true));
    assert!(swept["findings"].is_array());
    assert!(swept.get("verdict").is_none());
    assert_eq!(error(&replies[5], json!(["unknown"])), "unknown method");

    let reopened = fixture.serve(
        "{\"id\":\"reopened\",\"method\":\"records\",\"params\":{\"gate\":\"verify\",\"limit\":10}}\n",
    );
    assert_eq!(reopened.len(), 1);
    assert_eq!(
        result(&reopened[0], json!("reopened"))["records"],
        json!(records)
    );
}

#[test]
fn stdio_exposes_structured_repairs_for_budget_and_lease_diagnostics() {
    let fixture = Fixture::new();
    let manifest = "[[resource]]\nname = \"synthetic-lock\"\nkind = \"port\"\nexclusive = true\n";
    let requests = [
        json!({
            "id": 1,
            "method": "observe",
            "params": {
                "kind": "compact",
                "detail": {"handoff": "x".repeat(70 * 1024)}
            }
        }),
        json!({
            "id": 2,
            "method": "check",
            "params": {
                "kind": "dispatch",
                "detail": {
                    "manifest": manifest,
                    "resources": [],
                    "active_leases": [{"name": "synthetic-lock", "expires_ms": 1}],
                    "now_ms": 1_000
                }
            }
        }),
        json!({
            "id": 3,
            "method": "records",
            "params": {"gate": "resource", "limit": 10}
        }),
    ];
    let input = requests
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let replies = fixture.serve(&format!("{input}\n"));
    assert_eq!(replies.len(), 3);

    let payload = result(&replies[0], json!(1));
    let budget = payload["findings"]
        .as_array()
        .expect("payload findings")
        .iter()
        .find(|finding| finding["code"] == "payload.budget_exceeded")
        .expect("payload budget finding");
    assert_eq!(budget["repairs"][0]["action"], "payload.split_task");
    assert_eq!(budget["repairs"][0]["params"]["budget_bytes"], 64 * 1024);

    let resource = result(&replies[1], json!(2));
    assert_eq!(resource["verdict"], "refuse");
    let expired = resource["findings"]
        .as_array()
        .expect("resource findings")
        .iter()
        .find(|finding| finding["code"] == "resource.lease_expired")
        .expect("expired lease finding");
    assert_eq!(expired["severity"], "high");
    assert_eq!(expired["repairs"][0]["action"], "resource.renew_lease");
    assert_eq!(
        expired["repairs"][0]["params"]["resource"],
        "synthetic-lock"
    );
    assert_eq!(expired["repairs"][0]["params"]["overdue_ms"], 999);

    let records = result(&replies[2], json!(3))["records"]
        .as_array()
        .expect("resource records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["gate"], "resource");
    assert_eq!(
        records[0]["summary"],
        "resource lease expired: synthetic-lock (999ms overdue)"
    );
}

#[test]
fn cli_trace_ledger_and_worktree_cleanup_lifecycle() {
    let fixture = Fixture::new();
    let manifest = "[[resource]]\nname = \"synthetic-lock\"\nkind = \"port\"\nexclusive = true\n";
    let expired = json!({
        "trace_id": "trace-worktree-1",
        "manifest": manifest,
        "resources": [],
        "worktrees": [{
            "path": "/tmp/aor-fixture-wt",
            "branch": "aor/fixture-wt",
            "base_sha": "0123456789abcdef",
            "expires_ms": 1_000,
        }],
        "now_ms": 2_000
    })
    .to_string();
    let refused = fixture.invoke(&["check", "dispatch", &expired], "");
    let stdout = String::from_utf8(refused.stdout).expect("UTF-8 stdout");
    assert_eq!(refused.status.code(), Some(20), "{stdout}");
    assert!(stdout.contains("resource.worktree_cleanup_required"));
    assert!(stdout.contains("temporary worktree cleanup required: /tmp/aor-fixture-wt"));

    let ledger = fixture.invoke(&["records", "--trace", "trace-worktree-1"], "");
    assert!(ledger.status.success());
    let records: Vec<Value> = String::from_utf8(ledger.stdout)
        .expect("UTF-8 stdout")
        .lines()
        .map(|line| serde_json::from_str(line).expect("record line"))
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["trace_id"], "trace-worktree-1");
    assert_eq!(records[0]["gate"], "resource");
    assert_eq!(
        records[0]["summary"],
        "worktree cleanup required: /tmp/aor-fixture-wt (expired)"
    );

    let filtered = fixture.invoke(
        &[
            "records",
            "--trace",
            "trace-worktree-1",
            "--gate",
            "resource",
        ],
        "",
    );
    assert_eq!(
        String::from_utf8(filtered.stdout)
            .expect("UTF-8 stdout")
            .lines()
            .count(),
        1
    );
    let empty = fixture.invoke(
        &["records", "--trace", "trace-worktree-1", "--gate", "verify"],
        "",
    );
    assert!(empty.stdout.is_empty());

    let cleaned = json!({
        "trace_id": "trace-worktree-1",
        "manifest": manifest,
        "resources": [],
        "worktree_cleanup": [{
            "path": "/tmp/aor-fixture-wt",
            "branch": "aor/fixture-wt",
            "removed": true,
            "branch_deleted": true,
            "dirty": false,
        }],
        "now_ms": 2_001
    })
    .to_string();
    // `observe` isolates the worktree lifecycle from the dispatch contract
    // gate: the cleanup verification itself is Info, so no High finding.
    let allowed = fixture.invoke(&["observe", "dispatch", &cleaned], "");
    assert!(allowed.status.success());
    let allowed_stdout = String::from_utf8(allowed.stdout).expect("UTF-8 stdout");
    assert!(
        allowed_stdout.contains("resource.worktree_clean"),
        "{allowed_stdout}"
    );
    assert!(!allowed_stdout.contains("HIGH"), "{allowed_stdout}");
}

#[test]
fn cli_incomplete_worktree_cleanup_claim_is_residue() {
    let fixture = Fixture::new();
    let manifest = "[[resource]]\nname = \"synthetic-lock\"\nkind = \"port\"\nexclusive = true\n";
    let detail = json!({
        "trace_id": "trace-worktree-incomplete",
        "manifest": manifest,
        "resources": [],
        "worktrees": [{
            "path": "/tmp/aor-incomplete-wt",
            "branch": "aor/incomplete-wt",
            "base_sha": "0123456789abcdef",
            "expires_ms": 1_000,
        }],
        // Removed the directory but never proved the branch was deleted:
        // both `branch` and `branch_deleted` are absent.
        "worktree_cleanup": [{
            "path": "/tmp/aor-incomplete-wt",
            "removed": true,
            "dirty": false,
        }],
        "now_ms": 2_000
    })
    .to_string();
    let output = fixture.invoke(&["check", "dispatch", &detail], "");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    assert_eq!(output.status.code(), Some(20), "{stdout}");
    assert!(
        stdout.contains("resource.worktree_cleanup_required"),
        "{stdout}"
    );
    assert!(stdout.contains("resource.worktree_residue"), "{stdout}");
    assert!(!stdout.contains("[resource.worktree_clean]"), "{stdout}");
}

#[test]
fn stdio_records_can_filter_by_trace_id() {
    let fixture = Fixture::new();
    let manifest = "[[resource]]\nname = \"synthetic-lock\"\nkind = \"port\"\nexclusive = true\n";
    let input = format!(
        "{}\n{}\n",
        json!({
            "id": 1,
            "method": "observe",
            "params": {
                "kind": "dispatch",
                "detail": {
                    "traceId": "trace-stdio-1",
                    "manifest": manifest,
                    "resources": [],
                    "worktrees": [{
                        "path": "/tmp/aor-stdio-wt",
                        "expires_ms": 1,
                    }],
                    "now_ms": 1_000
                }
            }
        }),
        json!({
            "id": 2,
            "method": "records",
            "params": {"trace_id": "trace-stdio-1", "limit": 10}
        })
    );
    let replies = fixture.serve(&input);
    assert_eq!(replies.len(), 2);
    let records = result(&replies[1], json!(2))["records"]
        .as_array()
        .expect("trace records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["trace_id"], "trace-stdio-1");
    assert_eq!(records[0]["gate"], "resource");
}

mod sdk {
    include!("../examples/sdk.rs");

    #[test]
    fn example_runs() {
        main().expect("synthetic SDK example");
    }
}
