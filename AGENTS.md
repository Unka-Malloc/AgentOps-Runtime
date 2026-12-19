# Agent rules for AgentOps-Runtime

## Gate independence (hard rule)

Gates — `handoff`, `dispatch`, `payload`, `verify`, `close`, `decision`,
`resource`, `wait` — are separate mechanisms, not variants of one.
Architecture keeps them isolated in both directions:

- **Runtime**: a gate's failure never propagates to another gate. No gate
  holds global state a sibling gate depends on.
- **Code**: `aor-<gate>` must not import another gate's internals. Shared
  machinery lives in `aor` core — gate contract, event/finding types,
  record schema, store handles, sweep scheduling. When two gates need the
  same helper, move it into `aor` instead of importing across gates.
- **Development**: work on one gate must not require changes to a sibling
  gate. `aor-runtime` is the only crate allowed to depend on every gate;
  host adapters (managed-dispatch, hook-observe, outbound-boundary) live outside gate crates.
- **Dependency shape**: `aor-<gate>` depends on `aor` and nothing else.

## Gate completeness (hard rule)

Every enforcement channel a gate applies to is declared in its
`DESCRIPTOR.profiles`: `managed-dispatch` (managed-dispatch channel —
the host executes dispatches itself, may fail closed), `hook-observe` (lifecycle-observation channel —
observe + collect + threshold events only), `outbound-boundary`
(outbound checker channel). A partially implemented profile is declared
`Incomplete` — never claimed implemented, and never silently dropped
because "another channel covers it".

## Enforcement ownership (hard rule)

Gate crates emit findings and verdicts; they never block host operations
themselves. Fail-closed execution belongs to the executor that owns the
action — the managed-dispatch host for dispatch, the outbound boundary for
outbound. The hook-observe
channel observes, collects and raises threshold events; native host
behavior is respected, not overridden.

## Environment fidelity (hard rule)

Agent infrastructure never launches an agent with an empty or minimal
"no variables" environment — the user's machine is the source of
truth. Presets, cards and specs declare how every needed value is
*resolved* from the real environment: host environment variables
(PATH and friends), values inside configuration files (TOML, YAML or
JSON — read by key lookup, never copied by hand), and every model or
provider the agent can use. The custody layer resolves those
declarations into concrete values before spawn; the child receives
the user's real environment plus explicit overrides.

An agent started "clean" loses the user's configuration, credentials,
providers and tools — that is a defect, not hardening. Security lives
in *where* values resolve (locally, at the custody boundary) and
*what* may cross a remote boundary (literal values, not references) —
never in running with no environment at all.

## Verify

`scripts/verify.sh` — fmt + clippy + tests across the workspace.
