//! aor-resource — Resource-Registry gate for AgentOps-Runtime.
//!
//! Resource-Registry: manifest-declared shared/exclusive resources with
//! dispatch-time intersection checks and exclusive-lease renewal
//! diagnostics. A `resources.toml` manifest names each resource, its
//! `kind` (`"path"`, `"port"`, `"device"`, `"index"`, ...) and whether it
//! is `exclusive`. At `EventKind::Dispatch` the gate intersects the
//! dispatch's required resources with the leases already held: an
//! exclusive resource present in both lists is a conflict. Findings are
//! advisory — whether a conflict blocks the dispatch is the host
//! channel's decision.
//!
//! ## Manifest shape (`resources.toml`)
//!
//! ```toml
//! [[resource]]
//! name = "db-port"
//! kind = "port"
//! exclusive = true
//!
//! [[resource]]
//! name = "docs"
//! kind = "path"
//! paths = ["docs/", "README.md"]
//! ```
//!
//! The TOML key is `resource` — a singular array-of-tables — which
//! deserializes into [`Manifest::resources`].
//!
//! ## Event `detail` fields read (observe, `EventKind::Dispatch`)
//!
//! - `resources` — array: resource names this dispatch requires. Each
//!   entry is a string or an object carrying a `name`. Missing or
//!   non-array → treated as empty.
//! - `active_leases` — array: leases currently held. Each entry is a
//!   string (name only) or an object:
//!
//!   ```json
//!   {
//!     "name": "db-port",
//!     "acquired_ms": 1700000000000,
//!     "expires_ms": 1700000060000,
//!     "renewals": 2
//!   }
//!   ```
//!
//!   A missing or non-array value is treated as empty. Object entries
//!   without `expires_ms` still participate in conflict checks but carry
//!   no known deadline, so they get no renewal diagnostic.
//! - `worktrees` — array: temporary sandbox leases the host opened. Each
//!   entry is a path string or an object:
//!
//!   ```json
//!   {
//!     "path": "/tmp/aor/wt-task-1",
//!     "branch": "aor/task-1",
//!     "base_sha": "0123456789abcdef",
//!     "expires_ms": 1700000060000,
//!     "state": "active"
//!   }
//!   ```
//!
//!   A sandbox whose `state` is `failed`, `aborted`, `cancelled`,
//!   `timed_out` or `expired`, or whose `expires_ms` is at or before the
//!   evaluation clock, must be torn down. The gate emits the exact
//!   `resource.cleanup_worktree` plan — force-remove the path, delete the
//!   temporary branch when one exists, and roll back to `base_sha` — so
//!   the host can clean up deterministically instead of guessing.
//! - `worktree_cleanup` — array: host assertions that sandboxes were
//!   cleaned. Each entry is an object with `path`, optional `branch`, and
//!   the positive claims `removed`, `branch_deleted`, `dirty`. A claim is
//!   only clean when the directory is removed, no dirty worktree remains,
//!   and `branch_deleted` is positively claimed; a missing claim is
//!   unproven and reported as residue. A claim may omit `branch`, but
//!   when it names one it must match the lease branch it resolves.
//! - `now_ms` — optional number: evaluation clock for renewal diagnostics.
//!   Defaults to `event.ts_ms`.
//! - `renew_lead_ms` — optional number: how early a lease counts as
//!   expiring. Defaults to [`DEFAULT_RENEW_LEAD_MS`].
//! - `manifest` — string: inline `resources.toml` text. Wins over
//!   `manifest_path` when both are present. Parse failure → `Warn`.
//! - `manifest_path` — string: path to a `resources.toml` file read via
//!   `std::fs`. Read or parse failure → `Warn`.
//!
//! ## Outputs (observe)
//!
//! - `exclusive resource conflict: <names>` — `High`,
//!   [`codes::EXCLUSIVE_CONFLICT`]; names exclusive in the manifest and
//!   present in both `resources` and `active_leases`.
//! - `temporary worktree cleanup required: <path> (...)` — `High`,
//!   [`codes::WORKTREE_CLEANUP_REQUIRED`]; a failed or expired sandbox.
//!   The repair carries the whole teardown plan (path, branch,
//!   `rollback_to`, force and branch-deletion switches).
//! - `temporary worktree cleanup incomplete: <path> (residue: ...)` —
//!   `High`, [`codes::WORKTREE_RESIDUE`]; a cleanup assertion that does
//!   not prove the directory, branch and dirty state are gone.
//! - `temporary worktree cleanup verified: <path>` — `Info`,
//!   [`codes::WORKTREE_CLEAN`]; a cleanup assertion that proves no
//!   residue.
//! - `exclusive resource lease expired: <name> (expired <n>ms ago)` —
//!   `High`, [`codes::LEASE_EXPIRED`]; an exclusive held lease whose
//!   `expires_ms` is at or before the evaluation clock. Repairs name the
//!   resource and deadlines so a host can renew or release it.
//! - `exclusive resource lease expiring: <name> (<n>ms left)` — `Warn`,
//!   [`codes::LEASE_EXPIRING`]; an exclusive held lease expiring inside
//!   the renewal lead window. The finding carries a `resource.renew_lease`
//!   repair with the exact deadline.
//! - `resource check clean` — `Info`, [`codes::CLEAN`]; manifest loaded,
//!   no conflicts or lease diagnostics.
//! - `no resource manifest supplied for conflict check` — `Warn`,
//!   [`codes::MANIFEST_MISSING`]; neither `manifest` nor `manifest_path`
//!   is a string.
//! - manifest read/parse failures — `Warn`, [`codes::MANIFEST_UNREADABLE`]
//!   or [`codes::MANIFEST_INVALID`], carrying the error.
//!
//! Worktree diagnostics come first (leases in `worktrees` order, then
//! cleanup assertions in `worktree_cleanup` order, deduplicated by path),
//! followed by lease diagnostics in `active_leases` order. Both High
//! diagnostics emit a durable `Record`; the conflict/clean finding comes
//! last. Non-`Dispatch` kinds are ignored. `sweep` is a no-op: resource
//! state arrives on dispatch events, not in the store.

use aor::{
    Enforcement, Event, EventKind, Finding, Gate, GateContext, GateDescriptor, Profile,
    ProfileState, Record, Repair, Severity,
};
use serde::Deserialize;
use serde_json::{json, Value};

/// Stable machine-readable codes carried by resource findings.
pub mod codes {
    pub const CLEAN: &str = "resource.clean";
    pub const EXCLUSIVE_CONFLICT: &str = "resource.exclusive_conflict";
    pub const MANIFEST_MISSING: &str = "resource.manifest_missing";
    pub const MANIFEST_INVALID: &str = "resource.manifest_invalid";
    pub const MANIFEST_UNREADABLE: &str = "resource.manifest_unreadable";
    pub const LEASE_EXPIRED: &str = "resource.lease_expired";
    pub const LEASE_EXPIRING: &str = "resource.lease_expiring";
    pub const WORKTREE_CLEANUP_REQUIRED: &str = "resource.worktree_cleanup_required";
    pub const WORKTREE_RESIDUE: &str = "resource.worktree_residue";
    pub const WORKTREE_CLEAN: &str = "resource.worktree_clean";
}

/// How early a still-held exclusive lease is reported as expiring when
/// the event does not declare `renew_lead_ms`.
pub const DEFAULT_RENEW_LEAD_MS: u64 = 30_000;

/// One manifest-declared resource.
#[derive(Clone, Debug, Deserialize)]
pub struct Resource {
    /// Stable resource name referenced by dispatch detail fields.
    pub name: String,
    /// Resource class: `"path"`, `"port"`, `"device"`, `"index"`, ...
    /// Free-form; the gate does not interpret it.
    pub kind: String,
    /// Exclusive resources may not be held twice — overlapping required
    /// and active sets conflict. Shared (`false`) resources may overlap.
    #[serde(default)]
    pub exclusive: bool,
    /// Paths this resource covers (meaningful for `kind = "path"`).
    #[serde(default)]
    pub paths: Vec<String>,
}

/// A `resources.toml` manifest: the `[[resource]]` array-of-tables.
#[derive(Clone, Debug, Deserialize)]
pub struct Manifest {
    #[serde(rename = "resource")]
    pub resources: Vec<Resource>,
}

impl Manifest {
    /// Parse a `resources.toml` document.
    pub fn parse(toml_str: &str) -> aor::Result<Manifest> {
        toml::from_str(toml_str)
            .map_err(|e| aor::Error::msg(format!("invalid resource manifest: {e}")))
    }

    /// Look up a resource by name.
    pub fn find(&self, name: &str) -> Option<&Resource> {
        self.resources.iter().find(|r| r.name == name)
    }
}

/// Names exclusive in `m` and present in both `required` and `active`.
/// Order follows `required`; duplicates are reported once.
pub fn conflicts(required: &[String], active: &[String], m: &Manifest) -> Vec<String> {
    let mut reported = std::collections::HashSet::new();
    let mut out = Vec::new();
    for name in required {
        if !active.contains(name) {
            continue;
        }
        if !m.find(name).is_some_and(|r| r.exclusive) {
            continue;
        }
        if reported.insert(name.as_str()) {
            out.push(name.clone());
        }
    }
    out
}

/// One lease as reported on a dispatch event. The string form carries a
/// name only; the object form may carry the deadline used for renewal
/// diagnostics.
#[derive(Clone, Debug, PartialEq)]
pub struct Lease {
    pub name: String,
    /// When the lease was acquired, if the host reports it.
    pub acquired_ms: Option<u64>,
    /// Absolute epoch-ms deadline. `None` means the deadline is unknown.
    pub expires_ms: Option<u64>,
    /// How many times the lease has been renewed, if the host reports it.
    pub renewals: u64,
}

impl Lease {
    /// Name-only lease, the string form.
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            acquired_ms: None,
            expires_ms: None,
            renewals: 0,
        }
    }

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::String(name) => {
                let name = name.trim();
                (!name.is_empty()).then(|| Self::named(name))
            }
            Value::Object(map) => {
                let name = map
                    .get("name")
                    .or_else(|| map.get("resource"))
                    .and_then(Value::as_str)
                    .map(str::trim)?;
                (!name.is_empty()).then(|| Self {
                    name: name.to_string(),
                    acquired_ms: map.get("acquired_ms").and_then(Value::as_u64),
                    expires_ms: map.get("expires_ms").and_then(Value::as_u64),
                    renewals: map.get("renewals").and_then(Value::as_u64).unwrap_or(0),
                })
            }
            _ => None,
        }
    }
}

/// Parse a detail field that lists resources or leases. Entries are the
/// string form or an object with `name`/`resource`; anything else yields
/// nothing.
pub fn leases(value: &Value) -> Vec<Lease> {
    value
        .as_array()
        .map(|a| a.iter().filter_map(Lease::from_value).collect())
        .unwrap_or_default()
}

/// A temporary worktree sandbox reported as a cleanup lease on a dispatch
/// event. The gate never touches the filesystem: it decides when a
/// sandbox must be torn down and names the exact rollback plan the host
/// executes.
#[derive(Clone, Debug, PartialEq)]
pub struct WorktreeLease {
    /// Directory the sandbox occupies.
    pub path: String,
    /// Temporary branch checked out in the sandbox, when the host uses one.
    pub branch: Option<String>,
    /// Commit the sandbox was created from — the rollback target.
    pub base_sha: Option<String>,
    /// Absolute epoch-ms deadline for the sandbox.
    pub expires_ms: Option<u64>,
    /// Normalized lowercase host state (`active`, `failed`, `cancelled`, ...).
    pub state: String,
}

impl WorktreeLease {
    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::String(path) => {
                let path = path.trim();
                (!path.is_empty()).then(|| Self {
                    path: path.to_string(),
                    branch: None,
                    base_sha: None,
                    expires_ms: None,
                    state: "active".to_string(),
                })
            }
            Value::Object(map) => {
                let path = map
                    .get("path")
                    .or_else(|| map.get("worktree"))
                    .or_else(|| map.get("name"))
                    .and_then(Value::as_str)?
                    .trim();
                if path.is_empty() {
                    return None;
                }
                let branch = map
                    .get("branch")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|branch| !branch.is_empty())
                    .map(str::to_string);
                let base_sha = map
                    .get("base_sha")
                    .or_else(|| map.get("base"))
                    .or_else(|| map.get("commit"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|sha| !sha.is_empty())
                    .map(str::to_string);
                let state = map
                    .get("state")
                    .or_else(|| map.get("status"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|state| !state.is_empty())
                    .map(|state| state.to_ascii_lowercase())
                    .unwrap_or_else(|| "active".to_string());
                Some(Self {
                    path: path.to_string(),
                    branch,
                    base_sha,
                    expires_ms: map.get("expires_ms").and_then(Value::as_u64),
                    state,
                })
            }
            _ => None,
        }
    }

    /// Why this sandbox must be torn down now, if it must. A failed /
    /// aborted sandbox needs cleanup immediately, even before its
    /// deadline; otherwise the deadline decides.
    fn cleanup_trigger(&self, now_ms: u64) -> Option<CleanupTrigger> {
        if matches!(
            self.state.as_str(),
            "failed" | "aborted" | "cancelled" | "canceled" | "timed_out" | "timeout" | "expired"
        ) {
            return Some(CleanupTrigger::State(self.state.clone()));
        }
        self.expires_ms
            .filter(|expires_ms| *expires_ms <= now_ms)
            .map(|expires_ms| CleanupTrigger::Expired {
                overdue_ms: now_ms - expires_ms,
            })
    }
}

/// Why a temporary sandbox crossed into cleanup.
enum CleanupTrigger {
    Expired { overdue_ms: u64 },
    State(String),
}

impl CleanupTrigger {
    fn reason(&self) -> &str {
        match self {
            CleanupTrigger::Expired { .. } => "expired",
            CleanupTrigger::State(state) => state,
        }
    }

    fn message(&self) -> String {
        match self {
            CleanupTrigger::Expired { overdue_ms } => format!("expired {overdue_ms}ms ago"),
            CleanupTrigger::State(state) => format!("state {state}"),
        }
    }
}

/// Parse the `worktrees` detail array. Entries are path strings or the
/// object form documented on [`WorktreeLease`]; anything else is ignored.
pub fn worktrees(value: &Value) -> Vec<WorktreeLease> {
    value
        .as_array()
        .map(|a| a.iter().filter_map(WorktreeLease::from_value).collect())
        .unwrap_or_default()
}

/// A host assertion that one temporary worktree sandbox was cleaned up.
/// Every claim is positive: a field the host does not report cannot prove
/// cleanup and therefore counts as residue.
#[derive(Clone, Debug, PartialEq)]
pub struct WorktreeCleanup {
    pub path: String,
    pub branch: Option<String>,
    /// The sandbox directory is gone.
    pub removed: bool,
    /// The temporary branch is gone. The host must claim this even when the
    /// sandbox had no named branch; an omitted claim is unproven.
    pub branch_deleted: bool,
    /// Uncommitted work was still present when cleanup ran.
    pub dirty: bool,
}

impl WorktreeCleanup {
    fn from_value(value: &Value) -> Option<Self> {
        let map = value.as_object()?;
        let path = map
            .get("path")
            .or_else(|| map.get("worktree"))
            .and_then(Value::as_str)?
            .trim();
        if path.is_empty() {
            return None;
        }
        let branch = map
            .get("branch")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|branch| !branch.is_empty())
            .map(str::to_string);
        Some(Self {
            path: path.to_string(),
            branch,
            removed: map.get("removed").and_then(Value::as_bool).unwrap_or(false),
            branch_deleted: map
                .get("branch_deleted")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            dirty: map.get("dirty").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    /// A cleanup claim only passes when the directory is removed, no dirty
    /// worktree remains, and branch deletion is positively claimed. Omitting
    /// `branch_deleted` leaves the branch status unproven, never clean.
    pub fn is_clean(&self) -> bool {
        self.removed && !self.dirty && self.branch_deleted
    }

    /// Whether this claim proves the named lease's sandbox is gone. A claim
    /// that omits `branch` can still prove deletion through
    /// `branch_deleted`; a claim that names a different branch proves the
    /// wrong branch and does not resolve the lease.
    fn proves_cleanup_for(&self, lease: &WorktreeLease) -> bool {
        self.is_clean()
            && match (lease.branch.as_deref(), self.branch.as_deref()) {
                (Some(lease_branch), Some(claim_branch)) => lease_branch == claim_branch,
                _ => true,
            }
    }

    /// The named residue that keeps this claim from proving cleanup.
    pub fn residue(&self) -> Vec<&'static str> {
        self.residue_for(None)
    }

    /// Residue relative to the lease at the same path, when there is one, so
    /// a claim that omits or contradicts the lease branch is still residue.
    fn residue_for(&self, lease: Option<&WorktreeLease>) -> Vec<&'static str> {
        let mut residue = Vec::new();
        if !self.removed {
            residue.push("directory");
        }
        let branch_unproven = !self.branch_deleted
            || matches!(
                (
                    lease.and_then(|lease| lease.branch.as_deref()),
                    self.branch.as_deref(),
                ),
                (Some(lease_branch), Some(claim_branch)) if lease_branch != claim_branch
            );
        if branch_unproven {
            residue.push("branch");
        }
        if self.dirty {
            residue.push("dirty-worktree");
        }
        residue
    }
}

/// Parse the `worktree_cleanup` detail array.
pub fn worktree_cleanups(value: &Value) -> Vec<WorktreeCleanup> {
    value
        .as_array()
        .map(|a| a.iter().filter_map(WorktreeCleanup::from_value).collect())
        .unwrap_or_default()
}

/// The deterministic teardown plan for one sandbox. `base_sha` is the
/// rollback target when the lease knows it; `delete_branch` is only set
/// when the sandbox had a temporary branch.
fn cleanup_repair(
    path: &str,
    branch: Option<&str>,
    base_sha: Option<&str>,
    reason: &str,
) -> Repair {
    Repair::new(
        "resource.cleanup_worktree",
        "force-remove the temporary worktree, delete its branch and roll back to the base commit",
    )
    .with_params(json!({
        "path": path,
        "branch": branch,
        "rollback_to": base_sha,
        "force": true,
        "delete_branch": branch.is_some(),
        "reason": reason,
    }))
}

/// The follow-up assertion the host reports after applying the plan.
fn verify_cleanup_repair(path: &str, branch: Option<&str>) -> Repair {
    Repair::new(
        "resource.verify_worktree_cleanup",
        "report the removed directory and branch as worktree_cleanup evidence",
    )
    .with_params(json!({
        "path": path,
        "branch": branch,
        "requires": ["removed", "branch_deleted", "dirty"],
    }))
}

/// One worktree diagnostic plus the durable record summary it emits. A
/// clean verification is Info and needs no durable record.
struct WorktreeDiagnostic {
    finding: Finding,
    record_summary: Option<String>,
}

/// Cleanup diagnostics for temporary sandboxes: first every lease that
/// must be torn down, then every host cleanup assertion. Both lists are
/// deduplicated by path so a host that repeats an entry gets one finding.
fn worktree_diagnostics(
    leases: &[WorktreeLease],
    cleanups: &[WorktreeCleanup],
    now_ms: u64,
) -> Vec<WorktreeDiagnostic> {
    // A clean assertion resolves a stale lease in the same event: after a
    // retry the host may re-report the lease it already tore down, and the
    // gate must converge on the evidence, not re-demand cleanup forever.
    // The claim must also prove every lease at that path is gone, so an
    // incomplete or contradictory claim cannot mask a branch lease.
    let clean_paths: std::collections::HashSet<&str> = cleanups
        .iter()
        .filter(|cleanup| {
            cleanup.is_clean()
                && leases
                    .iter()
                    .filter(|lease| lease.path == cleanup.path)
                    .all(|lease| cleanup.proves_cleanup_for(lease))
        })
        .map(|cleanup| cleanup.path.as_str())
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for lease in leases {
        if clean_paths.contains(lease.path.as_str()) {
            continue;
        }
        let Some(trigger) = lease.cleanup_trigger(now_ms) else {
            continue;
        };
        if !seen.insert(lease.path.as_str()) {
            continue;
        }
        let reason = trigger.reason().to_string();
        out.push(WorktreeDiagnostic {
            finding: Finding::coded(
                "resource",
                Severity::High,
                codes::WORKTREE_CLEANUP_REQUIRED,
                format!(
                    "temporary worktree cleanup required: {} ({})",
                    lease.path,
                    trigger.message()
                ),
            )
            .with_repairs([
                cleanup_repair(
                    &lease.path,
                    lease.branch.as_deref(),
                    lease.base_sha.as_deref(),
                    &reason,
                ),
                verify_cleanup_repair(&lease.path, lease.branch.as_deref()),
            ]),
            record_summary: Some(format!(
                "worktree cleanup required: {} ({reason})",
                lease.path
            )),
        });
    }

    let mut seen = std::collections::HashSet::new();
    for cleanup in cleanups {
        if !seen.insert(cleanup.path.as_str()) {
            continue;
        }
        let lease = leases.iter().find(|lease| lease.path == cleanup.path);
        let residue = cleanup.residue_for(lease);
        if residue.is_empty() {
            out.push(WorktreeDiagnostic {
                finding: Finding::coded(
                    "resource",
                    Severity::Info,
                    codes::WORKTREE_CLEAN,
                    format!("temporary worktree cleanup verified: {}", cleanup.path),
                ),
                record_summary: None,
            });
            continue;
        }
        let residue = residue.join(", ");
        let branch = lease
            .and_then(|lease| lease.branch.as_deref())
            .or(cleanup.branch.as_deref());
        out.push(WorktreeDiagnostic {
            finding: Finding::coded(
                "resource",
                Severity::High,
                codes::WORKTREE_RESIDUE,
                format!(
                    "temporary worktree cleanup incomplete: {} (residue: {residue})",
                    cleanup.path
                ),
            )
            .with_repairs([
                cleanup_repair(&cleanup.path, branch, None, "residue"),
                verify_cleanup_repair(&cleanup.path, branch),
            ]),
            record_summary: Some(format!("worktree residue: {} ({residue})", cleanup.path)),
        });
    }
    out
}

/// One renewal diagnostic plus the durable record summary it emits.
struct LeaseDiagnostic {
    finding: Finding,
    record_summary: String,
}

/// How the evaluation clock and lead window are derived from the event.
fn clock(event: &Event) -> (u64, u64) {
    let now_ms = event
        .detail
        .get("now_ms")
        .and_then(Value::as_u64)
        .unwrap_or(event.ts_ms);
    let lead_ms = event
        .detail
        .get("renew_lead_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_RENEW_LEAD_MS);
    (now_ms, lead_ms)
}

/// Renewal diagnostics for held exclusive leases, in input order and one
/// per name. Shared or undeclared resources and leases without a known
/// deadline are not diagnosed.
fn lease_diagnostics(
    held: &[Lease],
    m: &Manifest,
    now_ms: u64,
    lead_ms: u64,
) -> Vec<LeaseDiagnostic> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for lease in held {
        if !m.find(&lease.name).is_some_and(|r| r.exclusive) {
            continue;
        }
        let Some(expires_ms) = lease.expires_ms else {
            continue;
        };
        // A later entry may carry the deadline an earlier name-only entry
        // lacks, so dedupe only entries that actually produce a diagnostic.
        if !seen.insert(lease.name.as_str()) {
            continue;
        }
        if expires_ms <= now_ms {
            let overdue_ms = now_ms - expires_ms;
            let finding = Finding::coded(
                "resource",
                Severity::High,
                codes::LEASE_EXPIRED,
                format!(
                    "exclusive resource lease expired: {} (expired {overdue_ms}ms ago)",
                    lease.name
                ),
            )
            .with_repairs([
                Repair::new(
                    "resource.renew_lease",
                    "renew the exclusive lease before dispatching",
                )
                .with_params(json!({
                    "resource": lease.name,
                    "expires_ms": expires_ms,
                    "now_ms": now_ms,
                    "overdue_ms": overdue_ms,
                })),
                Repair::new(
                    "resource.release_lease",
                    "release the expired lease so it stops blocking other work",
                )
                .with_params(json!({
                    "resource": lease.name,
                    "expires_ms": expires_ms,
                    "now_ms": now_ms,
                })),
            ]);
            out.push(LeaseDiagnostic {
                record_summary: format!(
                    "resource lease expired: {} ({overdue_ms}ms overdue)",
                    lease.name
                ),
                finding,
            });
        } else {
            let remaining_ms = expires_ms - now_ms;
            if remaining_ms > lead_ms {
                continue;
            }
            let finding = Finding::coded(
                "resource",
                Severity::Warn,
                codes::LEASE_EXPIRING,
                format!(
                    "exclusive resource lease expiring: {} ({remaining_ms}ms left)",
                    lease.name
                ),
            )
            .with_repair(
                Repair::new(
                    "resource.renew_lease",
                    "renew the exclusive lease before its deadline",
                )
                .with_params(json!({
                    "resource": lease.name,
                    "expires_ms": expires_ms,
                    "now_ms": now_ms,
                    "remaining_ms": remaining_ms,
                    "lead_ms": lead_ms,
                })),
            );
            out.push(LeaseDiagnostic {
                record_summary: format!(
                    "resource lease expiring: {} ({remaining_ms}ms left)",
                    lease.name
                ),
                finding,
            });
        }
    }
    out
}

/// Resource-Registry gate. Stateless; the manifest arrives per event.
pub struct ResourceGate;

impl ResourceGate {
    fn warn(code: &str, message: impl Into<String>) -> aor::Result<Vec<Finding>> {
        Ok(vec![Finding::coded(
            "resource",
            Severity::Warn,
            code,
            message,
        )])
    }
}

impl Gate for ResourceGate {
    fn descriptor(&self) -> &'static GateDescriptor {
        &DESCRIPTOR
    }

    fn observe(&self, event: &Event, ctx: &mut dyn GateContext) -> aor::Result<Vec<Finding>> {
        if event.kind != EventKind::Dispatch {
            return Ok(Vec::new());
        }

        let manifest = if let Some(inline) = event.detail.get("manifest").and_then(|v| v.as_str()) {
            match Manifest::parse(inline) {
                Ok(m) => m,
                Err(e) => return Self::warn(codes::MANIFEST_INVALID, e.to_string()),
            }
        } else if let Some(path) = event.detail.get("manifest_path").and_then(|v| v.as_str()) {
            match std::fs::read_to_string(path) {
                Ok(text) => match Manifest::parse(&text) {
                    Ok(m) => m,
                    Err(e) => return Self::warn(codes::MANIFEST_INVALID, e.to_string()),
                },
                Err(e) => {
                    return Self::warn(
                        codes::MANIFEST_UNREADABLE,
                        format!("failed to read resource manifest {path}: {e}"),
                    );
                }
            }
        } else {
            return Self::warn(
                codes::MANIFEST_MISSING,
                "no resource manifest supplied for conflict check",
            );
        };

        let required: Vec<String> = leases(&event.detail["resources"])
            .into_iter()
            .map(|lease| lease.name)
            .collect();
        let held = leases(&event.detail["active_leases"]);
        let active: Vec<String> = held.iter().map(|lease| lease.name.clone()).collect();
        let worktree_leases = worktrees(&event.detail["worktrees"]);
        let worktree_cleanups = worktree_cleanups(&event.detail["worktree_cleanup"]);
        let (now_ms, lead_ms) = clock(event);

        let mut findings = Vec::new();
        for diagnostic in worktree_diagnostics(&worktree_leases, &worktree_cleanups, now_ms) {
            if let Some(summary) = diagnostic.record_summary {
                ctx.emit(Record {
                    id: 0,
                    ts_ms: now_ms,
                    gate: DESCRIPTOR.name.to_string(),
                    channel: None,
                    severity: diagnostic.finding.severity,
                    summary,
                    artifact: None,
                    trace_id: None,
                });
            }
            findings.push(diagnostic.finding);
        }
        for diagnostic in lease_diagnostics(&held, &manifest, now_ms, lead_ms) {
            ctx.emit(Record {
                id: 0,
                ts_ms: now_ms,
                gate: DESCRIPTOR.name.to_string(),
                channel: None,
                severity: diagnostic.finding.severity,
                summary: diagnostic.record_summary,
                artifact: None,
                trace_id: None,
            });
            findings.push(diagnostic.finding);
        }

        let names = conflicts(&required, &active, &manifest);
        if names.is_empty() {
            findings.push(Finding::coded(
                "resource",
                Severity::Info,
                codes::CLEAN,
                "resource check clean",
            ));
        } else {
            findings.push(Finding::coded(
                "resource",
                Severity::High,
                codes::EXCLUSIVE_CONFLICT,
                format!("exclusive resource conflict: {}", names.join(", ")),
            ));
        }
        Ok(findings)
    }
}

/// Declared coverage. Both channels run the same advisory intersection
/// check; strength is the host adapter's decision.
const PROFILES: &[Profile] = &[
    Profile::new(Enforcement::ManagedDispatch, ProfileState::Implemented),
    Profile::new(Enforcement::HookObserve, ProfileState::Implemented),
    Profile::new(Enforcement::OutboundBoundary, ProfileState::Implemented),
];

pub const DESCRIPTOR: GateDescriptor = GateDescriptor {
    name: "resource",
    summary: "Resource-Registry: manifest-declared shared/exclusive resources with dispatch-time intersection checks.",
    profiles: PROFILES,
};

pub const fn descriptor() -> &'static GateDescriptor {
    &DESCRIPTOR
}

#[cfg(test)]
mod tests {
    use super::*;
    use aor::mem::{MemArtifacts, MemStore, TestContext};

    const MANIFEST: &str = r#"
[[resource]]
name = "db-port"
kind = "port"
exclusive = true

[[resource]]
name = "docs"
kind = "path"
paths = ["docs/", "README.md"]

[[resource]]
name = "gpu0"
kind = "device"
exclusive = true
"#;

    fn make_ctx() -> TestContext {
        TestContext::new(MemStore::new(), MemArtifacts::new())
    }

    fn dispatch(detail: serde_json::Value) -> Event {
        Event::new(EventKind::Dispatch, detail)
    }

    #[test]
    fn manifest_parse_roundtrip() {
        let m = Manifest::parse(MANIFEST).unwrap();
        assert_eq!(m.resources.len(), 3);

        let db = m.find("db-port").unwrap();
        assert_eq!(db.kind, "port");
        assert!(db.exclusive);
        assert!(db.paths.is_empty());

        let docs = m.find("docs").unwrap();
        assert_eq!(docs.kind, "path");
        assert!(!docs.exclusive);
        assert_eq!(docs.paths, vec!["docs/", "README.md"]);

        assert!(m.find("nope").is_none());
    }

    #[test]
    fn manifest_parse_rejects_garbage() {
        assert!(Manifest::parse("[[[nope").is_err());
    }

    #[test]
    fn conflicts_finds_exclusive_overlap() {
        let m = Manifest::parse(MANIFEST).unwrap();
        let required = vec!["db-port".to_string(), "docs".to_string()];
        let active = vec!["db-port".to_string(), "docs".to_string()];
        assert_eq!(conflicts(&required, &active, &m), vec!["db-port"]);
    }

    #[test]
    fn conflicts_ignores_unknown_and_unheld_names() {
        let m = Manifest::parse(MANIFEST).unwrap();
        // "nope" is in both lists but not exclusive (not even declared).
        let required = vec!["nope".to_string(), "gpu0".to_string()];
        let active = vec!["nope".to_string()];
        assert!(conflicts(&required, &active, &m).is_empty());
    }

    #[test]
    fn dispatch_exclusive_conflict_is_high() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "resources": ["db-port"],
            "active_leases": ["db-port", "gpu0"],
            "manifest": MANIFEST,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].gate, "resource");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].code.as_deref(), Some(codes::EXCLUSIVE_CONFLICT));
        assert_eq!(findings[0].message, "exclusive resource conflict: db-port");
    }

    #[test]
    fn dispatch_shared_overlap_is_clean() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "resources": ["docs"],
            "active_leases": ["docs"],
            "manifest": MANIFEST,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].code.as_deref(), Some(codes::CLEAN));
        assert_eq!(findings[0].message, "resource check clean");
    }

    #[test]
    fn dispatch_without_manifest_warns() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "resources": ["db-port"],
            "active_leases": ["db-port"],
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[0].code.as_deref(), Some(codes::MANIFEST_MISSING));
        assert_eq!(
            findings[0].message,
            "no resource manifest supplied for conflict check"
        );
    }

    #[test]
    fn dispatch_manifest_path_conflict() {
        let mut ctx = make_ctx();
        let path = std::env::temp_dir().join(format!(
            "aor-resource-test-{}-{}.toml",
            std::process::id(),
            aor::now_ms()
        ));
        std::fs::write(&path, MANIFEST).unwrap();

        let ev = dispatch(serde_json::json!({
            "resources": ["gpu0"],
            "active_leases": ["gpu0"],
            "manifest_path": path.to_str().unwrap(),
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].message, "exclusive resource conflict: gpu0");
    }

    #[test]
    fn dispatch_manifest_path_read_failure_warns() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "resources": ["gpu0"],
            "manifest_path": "/nonexistent/aor-resource-test.toml",
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(
            findings[0].code.as_deref(),
            Some(codes::MANIFEST_UNREADABLE)
        );
        assert!(findings[0]
            .message
            .contains("failed to read resource manifest"));
    }

    #[test]
    fn dispatch_invalid_inline_manifest_warns() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "resources": ["gpu0"],
            "manifest": "[[[garbage",
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[0].code.as_deref(), Some(codes::MANIFEST_INVALID));
        assert!(findings[0].message.contains("invalid resource manifest"));
    }

    #[test]
    fn observe_ignores_non_dispatch() {
        let mut ctx = make_ctx();
        let ev = Event::new(EventKind::Close, serde_json::json!({}));
        assert!(ResourceGate.observe(&ev, &mut ctx).unwrap().is_empty());
    }

    #[test]
    fn leases_parse_string_and_object_forms() {
        let parsed = leases(&serde_json::json!([
            "db-port",
            {"name": "gpu0", "expires_ms": 42, "acquired_ms": 1, "renewals": 3},
            {"resource": "docs"},
            {"name": ""},
            {"expires_ms": 99},
            7,
        ]));
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], Lease::named("db-port"));
        assert_eq!(parsed[1].name, "gpu0");
        assert_eq!(parsed[1].expires_ms, Some(42));
        assert_eq!(parsed[1].acquired_ms, Some(1));
        assert_eq!(parsed[1].renewals, 3);
        assert_eq!(parsed[2], Lease::named("docs"));
        assert!(leases(&serde_json::json!({"name": "not-an-array"})).is_empty());
    }

    #[test]
    fn expired_lease_at_exact_deadline_is_high_with_repairs() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [{"name": "db-port", "expires_ms": 1_000}],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();

        assert_eq!(findings.len(), 2);
        let expired = &findings[0];
        assert_eq!(expired.severity, Severity::High);
        assert_eq!(expired.code.as_deref(), Some(codes::LEASE_EXPIRED));
        assert_eq!(
            expired.message,
            "exclusive resource lease expired: db-port (expired 0ms ago)"
        );
        assert_eq!(findings[1].code.as_deref(), Some(codes::CLEAN));

        assert_eq!(expired.repairs.len(), 2);
        let renew = &expired.repairs[0];
        assert_eq!(renew.action, "resource.renew_lease");
        assert_eq!(renew.params["resource"], "db-port");
        assert_eq!(renew.params["expires_ms"], 1_000);
        assert_eq!(renew.params["now_ms"], 1_000);
        assert_eq!(renew.params["overdue_ms"], 0);
        assert_eq!(expired.repairs[1].action, "resource.release_lease");

        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(ctx.emitted[0].gate, "resource");
        assert_eq!(ctx.emitted[0].severity, Severity::High);
        assert_eq!(
            ctx.emitted[0].summary,
            "resource lease expired: db-port (0ms overdue)"
        );
    }

    #[test]
    fn lease_expiring_at_lead_boundary_is_warn() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [{"name": "gpu0", "expires_ms": 31_000}],
            "now_ms": 1_000,
            "renew_lead_ms": 30_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 2);
        let expiring = &findings[0];
        assert_eq!(expiring.severity, Severity::Warn);
        assert_eq!(expiring.code.as_deref(), Some(codes::LEASE_EXPIRING));
        assert_eq!(
            expiring.message,
            "exclusive resource lease expiring: gpu0 (30000ms left)"
        );
        assert_eq!(expiring.repairs.len(), 1);
        assert_eq!(expiring.repairs[0].action, "resource.renew_lease");
        assert_eq!(expiring.repairs[0].params["remaining_ms"], 30_000);
        assert_eq!(expiring.repairs[0].params["lead_ms"], 30_000);
        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(ctx.emitted[0].severity, Severity::Warn);
    }

    #[test]
    fn lease_beyond_lead_boundary_is_silent() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [{"name": "gpu0", "expires_ms": 31_001}],
            "now_ms": 1_000,
            "renew_lead_ms": 30_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code.as_deref(), Some(codes::CLEAN));
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn lease_one_ms_before_deadline_is_expiring() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [{"name": "gpu0", "expires_ms": 1_001}],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings[0].code.as_deref(), Some(codes::LEASE_EXPIRING));
        assert_eq!(findings[0].repairs[0].params["remaining_ms"], 1);
    }

    #[test]
    fn shared_and_unknown_leases_get_no_renewal_diagnostic() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [
                {"name": "docs", "expires_ms": 1},
                {"name": "ghost", "expires_ms": 1},
            ],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code.as_deref(), Some(codes::CLEAN));
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn object_lease_without_deadline_still_conflicts() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": ["db-port"],
            "active_leases": [{"name": "db-port"}],
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].code.as_deref(), Some(codes::EXCLUSIVE_CONFLICT));
        assert_eq!(findings[0].message, "exclusive resource conflict: db-port");
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn duplicate_lease_names_produce_one_diagnostic() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [
                {"name": "gpu0", "expires_ms": 1},
                {"name": "gpu0", "expires_ms": 1},
            ],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].code.as_deref(), Some(codes::LEASE_EXPIRED));
        assert_eq!(ctx.emitted.len(), 1);
    }

    #[test]
    fn duplicated_name_uses_the_entry_with_a_deadline() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [
                "gpu0",
                {"name": "gpu0", "expires_ms": 1},
            ],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].code.as_deref(), Some(codes::LEASE_EXPIRED));
        assert_eq!(ctx.emitted.len(), 1);
    }

    #[test]
    fn serialized_lease_finding_exposes_repair_payload() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "active_leases": [{"name": "gpu0", "expires_ms": 1}],
            "now_ms": 2_000,
        }));
        let finding = ResourceGate.observe(&ev, &mut ctx).unwrap().remove(0);
        let value = serde_json::to_value(finding).unwrap();
        assert_eq!(value["code"], codes::LEASE_EXPIRED);
        assert_eq!(value["repairs"][0]["action"], "resource.renew_lease");
        assert_eq!(value["repairs"][0]["params"]["overdue_ms"], 1_999);
    }

    #[test]
    fn worktree_entries_parse_path_and_object_forms() {
        let parsed = worktrees(&serde_json::json!([
            "/tmp/aor/wt-a",
            {
                "path": "/tmp/aor/wt-b",
                "branch": "aor/b",
                "base_sha": "abc123",
                "expires_ms": 42,
                "state": "FAILED",
            },
            {"worktree": "/tmp/aor/wt-c", "base": "def456"},
            {"path": "   "},
            {"branch": "no-path"},
            7,
        ]));
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].path, "/tmp/aor/wt-a");
        assert_eq!(parsed[0].state, "active");
        assert!(parsed[0].branch.is_none());
        assert_eq!(parsed[1].path, "/tmp/aor/wt-b");
        assert_eq!(parsed[1].branch.as_deref(), Some("aor/b"));
        assert_eq!(parsed[1].base_sha.as_deref(), Some("abc123"));
        assert_eq!(parsed[1].expires_ms, Some(42));
        assert_eq!(parsed[1].state, "failed");
        assert_eq!(parsed[2].path, "/tmp/aor/wt-c");
        assert_eq!(parsed[2].base_sha.as_deref(), Some("def456"));

        let claims = worktree_cleanups(&serde_json::json!([
            {
                "path": "/tmp/aor/wt-a",
                "branch": "aor/a",
                "removed": true,
                "branch_deleted": true,
                "dirty": false,
            },
            {"path": "/tmp/aor/wt-b", "branch": "aor/b", "removed": true},
            {"branch": "no-path"},
        ]));
        assert_eq!(claims.len(), 2);
        assert!(claims[0].is_clean());
        assert!(!claims[1].is_clean());
        assert_eq!(claims[1].residue(), vec!["branch"]);
        assert!(worktrees(&serde_json::json!({"path": "not-an-array"})).is_empty());
    }

    #[test]
    fn live_worktree_lease_is_silent_until_its_deadline() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktrees": [{
                "path": "/tmp/aor/wt-live",
                "branch": "aor/live",
                "expires_ms": 2_000,
            }],
            "now_ms": 1_999,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code.as_deref(), Some(codes::CLEAN));
        assert!(ctx.emitted.is_empty());
    }

    #[test]
    fn expired_worktree_emits_deterministic_cleanup_repairs() {
        let path = "/tmp/aor/wt-expired";
        let detail = serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktrees": [{
                "path": path,
                "branch": "aor/expired",
                "base_sha": "0123456789abcdef",
                "expires_ms": 1_000,
            }],
            "now_ms": 1_250,
        });

        let mut first_ctx = make_ctx();
        let first = ResourceGate
            .observe(&dispatch(detail.clone()), &mut first_ctx)
            .unwrap();
        assert_eq!(first.len(), 2);
        let cleanup = &first[0];
        assert_eq!(cleanup.severity, Severity::High);
        assert_eq!(
            cleanup.code.as_deref(),
            Some(codes::WORKTREE_CLEANUP_REQUIRED)
        );
        assert_eq!(
            cleanup.message,
            "temporary worktree cleanup required: /tmp/aor/wt-expired (expired 250ms ago)"
        );
        assert_eq!(cleanup.repairs.len(), 2);
        let plan = &cleanup.repairs[0];
        assert_eq!(plan.action, "resource.cleanup_worktree");
        assert_eq!(plan.params["path"], path);
        assert_eq!(plan.params["branch"], "aor/expired");
        assert_eq!(plan.params["rollback_to"], "0123456789abcdef");
        assert_eq!(plan.params["force"], true);
        assert_eq!(plan.params["delete_branch"], true);
        assert_eq!(plan.params["reason"], "expired");
        assert_eq!(
            cleanup.repairs[1].action,
            "resource.verify_worktree_cleanup"
        );
        assert_eq!(cleanup.repairs[1].params["requires"][0], "removed");
        assert_eq!(first[1].code.as_deref(), Some(codes::CLEAN));

        assert_eq!(first_ctx.emitted.len(), 1);
        assert_eq!(
            first_ctx.emitted[0].summary,
            "worktree cleanup required: /tmp/aor/wt-expired (expired)"
        );

        // The plan is deterministic: the same event yields the same
        // findings and parameters, so a retrying host converges.
        let mut second_ctx = make_ctx();
        let second = ResourceGate
            .observe(&dispatch(detail), &mut second_ctx)
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(first_ctx.emitted[0], second_ctx.emitted[0]);
    }

    #[test]
    fn failed_worktree_requires_cleanup_before_its_deadline() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktrees": [{
                "path": "/tmp/aor/wt-failed",
                "branch": "aor/failed",
                "base_sha": "abc123",
                "expires_ms": 9_999,
                "state": "failed",
            }],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(
            findings[0].code.as_deref(),
            Some(codes::WORKTREE_CLEANUP_REQUIRED)
        );
        assert_eq!(
            findings[0].message,
            "temporary worktree cleanup required: /tmp/aor/wt-failed (state failed)"
        );
        assert_eq!(findings[0].repairs[0].params["reason"], "failed");
        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(
            ctx.emitted[0].summary,
            "worktree cleanup required: /tmp/aor/wt-failed (failed)"
        );
    }

    #[test]
    fn worktree_cleanup_residue_is_high_with_a_repair_plan() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktree_cleanup": [{
                "path": "/tmp/aor/wt-residue",
                "branch": "aor/residue",
                "removed": false,
                "branch_deleted": false,
                "dirty": true,
            }],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 2);
        let residue = &findings[0];
        assert_eq!(residue.severity, Severity::High);
        assert_eq!(residue.code.as_deref(), Some(codes::WORKTREE_RESIDUE));
        assert_eq!(
            residue.message,
            "temporary worktree cleanup incomplete: /tmp/aor/wt-residue (residue: directory, branch, dirty-worktree)"
        );
        assert_eq!(residue.repairs[0].action, "resource.cleanup_worktree");
        assert_eq!(residue.repairs[0].params["path"], "/tmp/aor/wt-residue");
        assert_eq!(residue.repairs[0].params["force"], true);
        assert_eq!(residue.repairs[0].params["delete_branch"], true);
        assert_eq!(ctx.emitted.len(), 1);
        assert_eq!(
            ctx.emitted[0].summary,
            "worktree residue: /tmp/aor/wt-residue (directory, branch, dirty-worktree)"
        );
    }

    #[test]
    fn clean_claim_resolves_an_expired_lease_in_the_same_event() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktrees": [{
                "path": "/tmp/aor/wt-already-clean",
                "branch": "aor/already-clean",
                "expires_ms": 1,
            }],
            "worktree_cleanup": [{
                "path": "/tmp/aor/wt-already-clean",
                "branch": "aor/already-clean",
                "removed": true,
                "branch_deleted": true,
                "dirty": false,
            }],
            "now_ms": 2_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].code.as_deref(), Some(codes::WORKTREE_CLEAN));
        assert_eq!(findings[1].code.as_deref(), Some(codes::CLEAN));
        assert!(ctx.emitted.is_empty());
        assert!(!findings.iter().any(|f| f.severity == Severity::High));
    }

    #[test]
    fn worktree_cleanup_without_branch_deletion_claim_is_residue() {
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktree_cleanup": [{
                "path": "/tmp/aor/wt-detached",
                "removed": true,
                "dirty": false,
            }],
            "now_ms": 1_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].code.as_deref(), Some(codes::WORKTREE_RESIDUE));
        assert_eq!(
            findings[0].message,
            "temporary worktree cleanup incomplete: /tmp/aor/wt-detached (residue: branch)"
        );
        assert_eq!(findings[1].code.as_deref(), Some(codes::CLEAN));
        assert_eq!(ctx.emitted.len(), 1);
    }

    #[test]
    fn incomplete_cleanup_claim_does_not_resolve_a_branch_lease() {
        let path = "/tmp/aor/wt-missing-branch-claim";
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktrees": [{
                "path": path,
                "branch": "aor/missing-branch-claim",
                "base_sha": "base-commit",
                "expires_ms": 1,
            }],
            // The claim removes the directory but leaves branch deletion
            // unproven by omitting both `branch` and `branch_deleted`.
            "worktree_cleanup": [{
                "path": path,
                "removed": true,
                "dirty": false,
            }],
            "now_ms": 2_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        let codes: Vec<_> = findings.iter().filter_map(|f| f.code.as_deref()).collect();
        assert!(
            codes.contains(&codes::WORKTREE_CLEANUP_REQUIRED),
            "{codes:?}"
        );
        assert!(codes.contains(&codes::WORKTREE_RESIDUE), "{codes:?}");
        assert!(!codes.contains(&codes::WORKTREE_CLEAN), "{codes:?}");
        let residue = findings
            .iter()
            .find(|f| f.code.as_deref() == Some(codes::WORKTREE_RESIDUE))
            .expect("residue finding");
        assert_eq!(residue.severity, Severity::High);
        assert!(residue.message.contains("residue: branch"));
        // The repair names the lease branch so the host can actually delete it.
        assert_eq!(
            residue.repairs[0].params["branch"],
            "aor/missing-branch-claim"
        );
        assert_eq!(ctx.emitted.len(), 2);
    }

    #[test]
    fn cleanup_claim_for_a_different_branch_does_not_resolve_the_lease() {
        let path = "/tmp/aor/wt-wrong-branch";
        let mut ctx = make_ctx();
        let ev = dispatch(serde_json::json!({
            "manifest": MANIFEST,
            "resources": [],
            "worktrees": [{
                "path": path,
                "branch": "aor/expected",
                "expires_ms": 1,
            }],
            "worktree_cleanup": [{
                "path": path,
                "branch": "aor/other",
                "removed": true,
                "branch_deleted": true,
                "dirty": false,
            }],
            "now_ms": 2_000,
        }));
        let findings = ResourceGate.observe(&ev, &mut ctx).unwrap();
        let codes: Vec<_> = findings.iter().filter_map(|f| f.code.as_deref()).collect();
        assert!(
            codes.contains(&codes::WORKTREE_CLEANUP_REQUIRED),
            "{codes:?}"
        );
        assert!(codes.contains(&codes::WORKTREE_RESIDUE), "{codes:?}");
        assert!(!codes.contains(&codes::WORKTREE_CLEAN), "{codes:?}");
    }

    /// The lifecycle a host runs: open a sandbox, let it time out or fail,
    /// apply the emitted plan, and report the resulting claimed state.
    #[derive(Debug)]
    struct Sandbox {
        path: String,
        branch: String,
        dir_exists: bool,
        branch_exists: bool,
        dirty: bool,
    }

    impl Sandbox {
        fn open(path: &str, branch: &str, dirty: bool) -> Self {
            Self {
                path: path.to_string(),
                branch: branch.to_string(),
                dir_exists: true,
                branch_exists: true,
                dirty,
            }
        }

        /// Apply the gate's plan the way a host would: force-discard the
        /// dirty tree, delete the branch, remove the directory.
        fn apply(&mut self, repair: &Repair) {
            assert_eq!(repair.action, "resource.cleanup_worktree");
            assert_eq!(repair.params["path"], self.path);
            assert_eq!(repair.params["force"], true);
            if repair.params["delete_branch"] == true {
                self.branch_exists = false;
            }
            self.dirty = false;
            self.dir_exists = false;
        }

        fn claim(&self) -> serde_json::Value {
            serde_json::json!({
                "path": self.path,
                "branch": self.branch,
                "removed": !self.dir_exists,
                "branch_deleted": !self.branch_exists,
                "dirty": self.dirty,
            })
        }

        fn assert_no_residue(&self) {
            assert!(!self.dir_exists, "directory left behind: {}", self.path);
            assert!(!self.branch_exists, "branch left behind: {}", self.branch);
            assert!(!self.dirty, "dirty worktree left behind: {}", self.path);
        }
    }

    fn observe_worktree_lifecycle(sandbox: &mut Sandbox, state: &str) -> Vec<Finding> {
        let mut ctx = make_ctx();
        // Acquire: the lease exists and is still inside its deadline.
        let acquired = ResourceGate
            .observe(
                &dispatch(serde_json::json!({
                    "manifest": MANIFEST,
                    "resources": [],
                    "worktrees": [{
                        "path": sandbox.path,
                        "branch": sandbox.branch,
                        "base_sha": "base-commit",
                        "expires_ms": 2_000,
                        "state": "active",
                    }],
                    "now_ms": 1_000,
                })),
                &mut ctx,
            )
            .unwrap();
        assert_eq!(acquired.len(), 1);
        assert_eq!(acquired[0].code.as_deref(), Some(codes::CLEAN));

        // Timeout or failure: the gate demands teardown.
        let expiry = ResourceGate
            .observe(
                &dispatch(serde_json::json!({
                    "manifest": MANIFEST,
                    "resources": [],
                    "worktrees": [{
                        "path": sandbox.path,
                        "branch": sandbox.branch,
                        "base_sha": "base-commit",
                        "expires_ms": 2_000,
                        "state": state,
                    }],
                    "now_ms": 2_000,
                })),
                &mut ctx,
            )
            .unwrap();
        assert_eq!(expiry[0].severity, Severity::High);
        assert_eq!(
            expiry[0].code.as_deref(),
            Some(codes::WORKTREE_CLEANUP_REQUIRED)
        );
        assert_eq!(expiry[0].repairs[0].params["rollback_to"], "base-commit");
        sandbox.apply(&expiry[0].repairs[0]);
        sandbox.assert_no_residue();

        // Verification: the host reports the cleaned state back.
        let verified = ResourceGate
            .observe(
                &dispatch(serde_json::json!({
                    "manifest": MANIFEST,
                    "resources": [],
                    "worktree_cleanup": [sandbox.claim()],
                    "now_ms": 2_001,
                })),
                &mut ctx,
            )
            .unwrap();
        assert_eq!(verified[0].code.as_deref(), Some(codes::WORKTREE_CLEAN));
        assert_eq!(verified[0].severity, Severity::Info);
        verified
    }

    #[test]
    fn worktree_isolation_lifecycle_cleans_after_timeout() {
        let mut sandbox = Sandbox::open("/tmp/aor/wt-timeout", "aor/timeout", true);
        let verified = observe_worktree_lifecycle(&mut sandbox, "active");
        assert_eq!(verified.len(), 2);
        assert_eq!(verified[1].code.as_deref(), Some(codes::CLEAN));
    }

    #[test]
    fn worktree_isolation_lifecycle_cleans_after_failure() {
        let mut sandbox = Sandbox::open("/tmp/aor/wt-failure", "aor/failure", true);
        let verified = observe_worktree_lifecycle(&mut sandbox, "failed");
        assert_eq!(verified[0].code.as_deref(), Some(codes::WORKTREE_CLEAN));
    }

    #[test]
    fn descriptor_declares_all_channels_implemented() {
        let d = ResourceGate.descriptor();
        assert_eq!(d.name, "resource");
        assert_eq!(d.profiles.len(), 3);
        assert!(d
            .profiles
            .iter()
            .all(|p| p.state == ProfileState::Implemented));
    }
}
