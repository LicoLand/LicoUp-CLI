# Endpoint remote work control (`org.licoland.feature.collaboration`)

The remote work control slice of the endpoint collaboration package. It owns the
*decision* half of a remote stop: which verified requester may ask, which
already-admitted work a request selects, which request identity has already been
answered, and what this host is allowed to claim afterwards.

This component is a standalone Cargo workspace. The caller supplies a
`LocalWorkOwner` for the work being inspected or stopped.

| Module | What it owns |
| --- | --- |
| `src/control/intent.rs` | The typed intents (`work.inspect`, `work.stop`, `work.stopOwnedChild`, `work.forceStop`), the durable owner a target names, and the bounded redacted diagnostics a force control carries. |
| `src/control/authority.rs` | The ordered control authority, the local grant table, and the verified ingress facts. An announcement grants nothing; a grant is local state. |
| `src/control/ledger.rs` | The durable request ledger: admit before any effect, answer a duplicate from the record, refuse a reused identity, and keep an owner's acknowledgement apart from an observed end. |
| `src/control/owner.rs` | The `LocalWorkOwner` interface and the owner's report of the targets it selected. |
| `src/control/settlement.rs` | Where a result is settled: only locally admitted execution enters the local idle guard, only an authenticated receipt moves a remote state, and a local observation proves no remote outcome. |
| `src/control/mod.rs` | The entry that orders the decisions: verified ingress, current grant, verified ownership, admission, then the owner's own answer. |

## Separation

`RemoteWorkControl` checks ingress, local grants and target ownership before
admission. An admitted request can call `LocalWorkOwner::request_stop` or
`LocalWorkOwner::force_stop`. Acceptance is not evidence that a target ended;
that requires an observation. This component terminates no process, reads no
protected key and authenticates no peer.

Protocol compatibility, authorization and replay semantics over the wire stay
with the pinned SDK and the existing endpoint boundary. This slice owns only the
client-side decision and its durable record.

## Tests

```sh
cargo test --locked --manifest-path components/endpoint-collaboration/control/Cargo.toml
```

The fixtures are synthetic: an in-memory work owner with a small target tree,
synthetic endpoint identities and synthetic request identities. No test performs
a real stop, force stop, remote control, authentication or device operation.
