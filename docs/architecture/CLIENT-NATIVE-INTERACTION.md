# Bridging Contract Layer — Client-Native Interaction Boundary

[Documentation](../README.md) · [Architecture](README.md) · [Architecture (zh-CN)](README.zh-CN.md)

This document defines the technical specification for **Tier 2: Bridging Contract / RPC Protocol Layer**, isolating **Tier 1: Flutter Presentation Layer** from **Tier 3: Rust Functional Core Layer**.

## Communication Contracts

The Desktop process boundary is [JSON-RPC 2.0 over NDJSON](../CLI-JSONRPC-CONTRACT.md).
Start the UI independently of the CLI. Correlate responses by request ID and
route progress notifications by `params.requestId`. Persistent turns belong
to the native host, not the connection that observed them.

Use named methods for typed state, catalog, conversation and strategy work.
Use `cli.execute` for other JSON commands from the CLI catalog. Send private
credential inputs only through pipes; never log command bodies or execution
records.

## Implementation Authorities

The Desktop repository owns native process supervision, typed conversation
ports and presentation. This repository owns request admission in
`crates/licoup/src/contracts/conversation_protocol.rs`, frame dispatch in
`crates/licoup/src/bin/licoup/stdio_rpc/`, and host supervision in
`crates/licoup/src/bin/licoup/conversation_host.rs`.

In `schemas/client_bridge/manifest.json`, `schema` and `rustOutput` are
relative to the CLI repository. `dartOutput` and the `consumer` paths in
`schemas/client_bridge/model_selection.json` are relative to the consuming
Flutter package, independent of its checkout layout.

## Refactor requirements for control and causal observation

Control priority must extend through transport, frame decoding, preparation and
store admission. Reuse the existing cancellation channel. A priority queue alone
does not prove responsiveness when a large frame, synchronous parser or long
transaction blocks it; measure the actual path under those loads.

Correlate the original user action through IPC, admission, queued permit, Agent first
event, persistence, projection, Dart preparation and the actual displayed frame.
Separate waiting from computation and retain causal links across asynchronous work
and multiple predecessors. Use bounded, optionally sampled telemetry. Business
receipts, effect identity and original history remain durable regardless of telemetry
sampling. These measurements do not create another event or execution authority.

These are accepted migration requirements. Existing trace hooks or a passing parser
test alone do not establish end-to-end control latency or frame performance.
