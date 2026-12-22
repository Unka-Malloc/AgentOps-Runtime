//! aor — AgentOps-Runtime CLI.
//!
//! Subcommands: registry | observe | check | serve | sweep | update |
//! verify-chain | records | memory | import. `check` answers a gate
//! verdict for one event (exit 0/10/20); `serve` keeps the runtime
//! resident behind NDJSON for non-Rust hosts; `update` runs the tool
//! updaters named by `auto_update` in config.json; `verify-chain`
//! re-checks the observation tamper-evidence chain.
//! Data home: `--data-dir` or `~/.agentops`. `--config` selects the launch JSON.

use aor::{Enforcement, Event, EventKind, MemoryEntry, ProfileState};
use aor_runtime::{gate_descriptors, render_findings, Runtime};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Default)]
struct Options {
    data_dir: Option<PathBuf>,
    config: Option<PathBuf>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Config {
    storage: Storage,
    auto_update: BTreeMap<String, serde_json::Value>,
}

#[derive(serde::Deserialize)]
#[serde(default)]
struct Storage {
    database: PathBuf,
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            database: "agentops.db".into(),
        }
    }
}

struct Launch {
    database: PathBuf,
    artifacts: PathBuf,
    config_path: PathBuf,
    auto_update: BTreeMap<String, serde_json::Value>,
}

impl Options {
    fn parse(args: &mut Vec<String>) -> aor::Result<Self> {
        let mut options = Self::default();
        let mut index = 0;
        while index < args.len() {
            let slot = match args[index].as_str() {
                "--data-dir" => &mut options.data_dir,
                "--config" => &mut options.config,
                "--gate" | "--trace" | "--limit" | "--kind" | "--title" | "--body" | "--tags"
                | "--source" => {
                    index += 2;
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            };
            let flag = args.remove(index);
            if slot.is_some() {
                return Err(aor::Error::msg(format!("duplicate {flag}")));
            }
            if !args
                .get(index)
                .is_some_and(|s| !s.trim().is_empty() && !s.starts_with("--"))
            {
                return Err(aor::Error::msg(format!("{flag} needs a path")));
            }
            *slot = Some(PathBuf::from(args.remove(index)));
        }
        if options
            .data_dir
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(aor::Error::msg("--data-dir must be an absolute path"));
        }
        Ok(options)
    }

    fn load(&self) -> aor::Result<Launch> {
        let root = self
            .data_dir
            .clone()
            .map_or_else(aor_store::data_home, Ok)?;
        let config_path = self
            .config
            .clone()
            .unwrap_or_else(|| root.join("config.json"));
        let config: Config = match std::fs::read(&config_path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| aor::Error::msg(format!("invalid {}: {e}", config_path.display())))?,
            Err(e) if self.config.is_none() && e.kind() == std::io::ErrorKind::NotFound => {
                Config::default()
            }
            Err(e) => {
                return Err(aor::Error::msg(format!(
                    "read {}: {e}",
                    config_path.display()
                )))
            }
        };
        let database = root.join(&config.storage.database);
        if !database.is_absolute()
            || config.storage.database.file_name().is_none()
            || config.storage.database.to_string_lossy().trim().is_empty()
        {
            return Err(aor::Error::msg("storage.database must name a file"));
        }
        Ok(Launch {
            database,
            artifacts: root.join("artifacts"),
            config_path,
            auto_update: config.auto_update,
        })
    }
}

impl Launch {
    fn open_runtime(&self) -> aor::Result<Runtime> {
        let store = aor_store::SqliteStore::open(&self.database)?;
        let artifacts = aor::fs::FsArtifacts::new(self.artifacts.clone());
        Ok(Runtime::new(Box::new(store), Box::new(artifacts)))
    }
}

/// Ledger projection: an optional gate filter over either the whole
/// record stream or one indexed trace. A trace query fetches the trace
/// first and applies the gate filter afterwards so the limit counts rows
/// the caller can actually see.
fn query_records(
    rt: &Runtime,
    gate: Option<&str>,
    trace_id: Option<&str>,
    limit: usize,
) -> aor::Result<Vec<aor::Record>> {
    let Some(trace_id) = trace_id else {
        return rt.store().records(gate, limit);
    };
    let cap = if gate.is_some() { usize::MAX } else { limit };
    let mut rows = rt.store().records_by_trace(trace_id, cap)?;
    if let Some(gate) = gate {
        rows.retain(|record| record.gate == gate);
    }
    rows.truncate(limit);
    Ok(rows)
}

/// NDJSON sidecar: one `aor serve` process keeps the store open and
/// answers one JSON request per stdin line — the same role `a4aa serve`
/// plays for agent runtimes, for hosts that are not Rust. Requests:
///   {"id":N,"method":"observe|check","params":{"kind":K,"detail":{}}}
///   {"id":N,"method":"sweep"}   {"id":N,"method":"records","params":{"limit":M}}
/// Replies: {"id":N,"result":{...}} or {"id":N,"error":"..."}.
fn serve(rt: Runtime) -> aor::Result<()> {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| aor::Error::msg(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        // A malformed line is a per-request error, never a fatal one:
        // the sidecar must survive bad input and keep serving.
        let req: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let reply =
                    serde_json::json!({"id": null, "error": format!("bad request line: {e}")});
                writeln!(out, "{reply}").map_err(|e| aor::Error::msg(e.to_string()))?;
                out.flush().map_err(|e| aor::Error::msg(e.to_string()))?;
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let method = req.get("method").and_then(serde_json::Value::as_str);
        let params = req
            .get("params")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let reply = |result: serde_json::Value| serde_json::json!({"id": id, "result": result});
        let answer = match method {
            Some("observe") | Some("check") => {
                let kind = params
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .and_then(event_kind);
                match kind {
                    Some(kind) => {
                        let detail = params
                            .get("detail")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null);
                        match rt.dispatch(&Event::new(kind, detail)) {
                            Ok(findings) => reply(serde_json::json!({
                                "findings": findings,
                                "verdict": aor::Verdict::of(&findings),
                            })),
                            Err(e) => serde_json::json!({"id": id, "error": e.to_string()}),
                        }
                    }
                    None => serde_json::json!({"id": id, "error": "unknown event kind"}),
                }
            }
            Some("sweep") => match rt.sweep() {
                Ok(findings) => reply(serde_json::json!({"findings": findings})),
                Err(e) => serde_json::json!({"id": id, "error": e.to_string()}),
            },
            Some("records") => {
                let limit = params
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(50) as usize;
                let gate = params.get("gate").and_then(serde_json::Value::as_str);
                let trace_id = aor::trace_id_from_detail(&params);
                match query_records(&rt, gate, trace_id.as_deref(), limit) {
                    Ok(rs) => reply(serde_json::json!({"records": rs})),
                    Err(e) => serde_json::json!({"id": id, "error": e.to_string()}),
                }
            }
            _ => serde_json::json!({"id": id, "error": "unknown method"}),
        };
        writeln!(out, "{answer}").map_err(|e| aor::Error::msg(e.to_string()))?;
        out.flush().map_err(|e| aor::Error::msg(e.to_string()))?;
    }
    Ok(())
}

/// `auto_update` in config.json maps a tool name to its updater script
/// (relative to $HOME, or absolute). A `false` value disables the entry.
/// The update logic stays in each tool's own script (locking, version
/// checks, restart steps); aor contributes the enable switch and
/// observed, recorded execution.
fn run_updates(launch: Launch) -> aor::Result<()> {
    let mut scripts = Vec::new();
    for (name, spec) in &launch.auto_update {
        let Some(path) = spec.as_str() else {
            continue;
        };
        let mut script = PathBuf::from(path);
        if !script.is_absolute() {
            script = aor_store::account_home()?.join(script);
        }
        scripts.push((name, script));
    }
    let rt = launch.open_runtime()?;
    if scripts.is_empty() {
        println!(
            "no auto_update tools enabled in {}",
            launch.config_path.display()
        );
        return Ok(());
    }
    for (name, script) in scripts {
        let detail = serde_json::json!({"tool": name, "script": script});
        let findings = rt.dispatch(&Event::new(EventKind::ToolCall, detail))?;
        let out = render_findings(&findings);
        if !out.is_empty() {
            println!("{out}");
        }
        // aor is the executor on this channel: a Refuse verdict skips
        // the script — the run is recorded, not silently overridden.
        if aor::Verdict::of(&findings).refused() {
            rt.store().append_observation(
                "auto-update",
                &serde_json::json!({"tool": name, "skipped": "refused"}),
                aor::now_ms(),
            )?;
            println!("update {name}: refused");
            continue;
        }
        let status = std::process::Command::new(&script)
            .status()
            .map_err(|e| aor::Error::msg(format!("launch {name}: {e}")))?;
        let code = status.code().unwrap_or(-1);
        rt.store().append_observation(
            "auto-update",
            &serde_json::json!({"tool": name, "exit": code}),
            aor::now_ms(),
        )?;
        println!("update {name}: exit {code}");
    }
    Ok(())
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn usage() -> ! {
    eprintln!("aor [--data-dir <absolute-dir>] [--config <file>] <command> [args]");
    eprintln!(
        "usage:\n  aor registry\n  aor observe <dispatch|compact|verify|close|toolcall> '<json>'\n  aor check <dispatch|compact|verify|close|toolcall> '<json>'\n        exit 0 allow, 10 warn, 20 refuse — the outbound-boundary entry\n  aor serve                         NDJSON sidecar: {{id, method, params}} per line — observe/check/sweep/records\n  aor sweep\n  aor update                        run auto_update tools enabled in config.json\n  aor verify-chain                  re-check the observation tamper-evidence chain\n  aor records [--gate G] [--trace ID] [--limit N]\n  aor memory list [--kind K] [--limit N]\n  aor memory add --kind K --title T --body B [--tags a,b] [--source S]\n  aor import sqlite <db> <table> <kind>\n  aor import vault <dir>\n  aor import inbox <file>"
    );
    std::process::exit(2)
}

fn event_kind(s: &str) -> Option<EventKind> {
    match s {
        "dispatch" => Some(EventKind::Dispatch),
        "compact" => Some(EventKind::Compact),
        "verify" => Some(EventKind::Verify),
        "close" => Some(EventKind::Close),
        "toolcall" => Some(EventKind::ToolCall),
        _ => None,
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> aor::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let options = Options::parse(&mut args)?;
    let open_runtime = || options.load()?.open_runtime();
    match args.first().map(String::as_str) {
        Some("registry") => {
            for d in gate_descriptors() {
                let profiles = d
                    .profiles
                    .iter()
                    .map(|p| {
                        let channel = match p.enforcement {
                            Enforcement::ManagedDispatch => "managed-dispatch",
                            Enforcement::HookObserve => "hook-observe",
                            Enforcement::OutboundBoundary => "outbound-boundary",
                        };
                        let state = match p.state {
                            ProfileState::Implemented => "ok",
                            ProfileState::Incomplete => "incomplete",
                        };
                        format!("{channel}:{state}")
                    })
                    .collect::<Vec<_>>()
                    .join("  ");
                println!("{:<9} {:<55} {}", d.name, profiles, d.summary);
            }
        }
        Some("observe") => {
            let kind = args.get(1).and_then(|s| event_kind(s));
            let detail = args
                .get(2)
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(serde_json::Value::Null);
            let kind = kind.ok_or_else(|| aor::Error::msg("unknown event kind"))?;
            let rt = open_runtime()?;
            let findings = rt.dispatch(&Event::new(kind, detail))?;
            let out = render_findings(&findings);
            if !out.is_empty() {
                println!("{out}");
            }
        }
        Some("check") => {
            let kind = args.get(1).and_then(|s| event_kind(s));
            let detail = args
                .get(2)
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(serde_json::Value::Null);
            let kind = kind.ok_or_else(|| aor::Error::msg("unknown event kind"))?;
            let rt = open_runtime()?;
            let findings = rt.dispatch(&Event::new(kind, detail))?;
            let out = render_findings(&findings);
            if !out.is_empty() {
                println!("{out}");
            }
            match aor::Verdict::of(&findings) {
                aor::Verdict::Allow => println!("verdict: allow"),
                aor::Verdict::Warn => {
                    println!("verdict: warn");
                    std::process::exit(10);
                }
                aor::Verdict::Refuse => {
                    println!("verdict: refuse");
                    std::process::exit(20);
                }
            }
        }
        Some("serve") => serve(open_runtime()?)?,
        Some("update") => run_updates(options.load()?)?,
        Some("verify-chain") => {
            let store = aor_store::SqliteStore::open(options.load()?.database)?;
            let report = store.verify_chain()?;
            println!(
                "checked={} legacy={} broken_at={}",
                report.checked,
                report.legacy,
                report
                    .broken_at
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "none".into())
            );
            if report.broken_at.is_some() {
                std::process::exit(20);
            }
        }
        Some("sweep") => {
            let rt = open_runtime()?;
            let findings = rt.sweep()?;
            let out = render_findings(&findings);
            println!("{}", if out.is_empty() { "clean".into() } else { out });
        }
        Some("records") => {
            let rt = open_runtime()?;
            let limit = flag_value(&args, "--limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(50);
            let gate = flag_value(&args, "--gate");
            let trace_id = flag_value(&args, "--trace");
            for r in query_records(&rt, gate.as_deref(), trace_id.as_deref(), limit)? {
                println!("{}", serde_json::to_string(&r).unwrap_or_default());
            }
        }
        Some("memory") => match args.get(1).map(String::as_str) {
            Some("list") => {
                let rt = open_runtime()?;
                let limit = flag_value(&args, "--limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(50);
                let kind = flag_value(&args, "--kind");
                for m in rt.store().memory(kind.as_deref(), limit)? {
                    println!("{} [{}] {}", m.id, m.kind, m.title);
                }
            }
            Some("add") => {
                let rt = open_runtime()?;
                let need = |n: &str| -> aor::Result<String> {
                    flag_value(&args, n).ok_or_else(|| aor::Error::msg(format!("missing {n}")))
                };
                let now = aor::now_ms();
                let id = rt.store().append_memory(&MemoryEntry {
                    id: 0,
                    kind: need("--kind")?,
                    title: need("--title")?,
                    body: need("--body")?,
                    tags: flag_value(&args, "--tags")
                        .map(|t| t.split(',').map(String::from).collect())
                        .unwrap_or_default(),
                    source: flag_value(&args, "--source"),
                    created_ms: now,
                    updated_ms: now,
                })?;
                println!("memory id={id}");
            }
            _ => usage(),
        },
        Some("import") => {
            let rt = open_runtime()?;
            let report = match args.get(1).map(String::as_str) {
                Some("sqlite") => {
                    let db = args.get(2).ok_or_else(|| aor::Error::msg("missing db"))?;
                    let table = args
                        .get(3)
                        .ok_or_else(|| aor::Error::msg("missing table"))?;
                    let kind = args.get(4).ok_or_else(|| aor::Error::msg("missing kind"))?;
                    aor_migrate::import_sqlite_table(
                        std::path::Path::new(db),
                        table,
                        kind,
                        rt.store(),
                    )?
                }
                Some("vault") => {
                    let dir = args.get(2).ok_or_else(|| aor::Error::msg("missing dir"))?;
                    aor_migrate::import_vault(std::path::Path::new(dir), rt.store())?
                }
                Some("inbox") => {
                    let f = args.get(2).ok_or_else(|| aor::Error::msg("missing file"))?;
                    aor_migrate::import_jsonl_inbox(std::path::Path::new(f), rt.store())?
                }
                _ => usage(),
            };
            println!(
                "{}: imported={} skipped={}",
                report.source, report.imported, report.skipped
            );
            for n in &report.notes {
                println!("  note: {n}");
            }
        }
        _ => usage(),
    }
    Ok(())
}
