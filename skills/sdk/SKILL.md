---
name: aor-sdk
description: Embed AgentOps-Runtime gates in a Rust host — findings/verdicts library, injected SQLite store, declared channel profiles.
---

# aor SDK mode

Embed `aor` core plus exactly the `aor-<gate>` crates the host enforces,
or use `aor-runtime` for the all-gate assembly.

## When to use

- The host is Rust and wants enforcement primitives — findings and
  verdicts — wired into its own dispatch, hook and outbound channels.
- For a separate process, the CLI and resident `aor serve` stdio protocol
  are alternatives. Pass the same `--data-dir <absolute-dir>` and optional
  `--config <file>` to share storage with one-shot commands and `aor update`;
  see [integration modes](../../docs/integration-modes.md).

## Canonical calls

```rust
use aor::mem::{MemArtifacts, MemStore, TestContext};
use aor::{Event, EventKind, Gate, Verdict};
use serde_json::json;

let event = Event::new(EventKind::Compact, json!({}));
let mut context = TestContext::new(MemStore::new(), MemArtifacts::new());
let findings = aor_handoff::HandoffGate.observe(&event, &mut context)?;
let verdict = Verdict::of(&findings);
let profiles = aor_handoff::DESCRIPTOR.profiles;
```

This is an in-memory fixture, not durable production storage. The complete
[SDK example](../../crates/aor-runtime/examples/sdk.rs) also uses
`Runtime::new` with boxed `Store`/`ArtifactSink` implementations and
`Runtime::dispatch`:

```sh
cargo run -p aor-runtime --example sdk
```

## Rules that keep the contract

- Gates **emit findings; the host enforces** — fail-closed execution is the
  host executor's job (`managed-dispatch`, `outbound-boundary`); a gate
  never blocks your operation itself.
- `hook-observe` is observe/collect/threshold only — native host behavior
  is respected, not overridden.
- Consult `DESCRIPTOR.profiles` before promising coverage: `Incomplete`
  channels are declared, not silently absent.
- A selected gate emits records through the host's `GateContext`; the host
  owns their persistence. The assembled runtime persists observations and
  emitted records through the supplied `Store` and `ArtifactSink`.
- `aor_store::SqliteStore::open` creates parents and runs its own migrations;
  use an AOR-owned database, not another service's managed database. An
  embedded host can implement the storage boundaries itself.
- Dispatching a verification observation does not execute its supplied
  command or prove a check ran. The host owns execution and evidence truth.
