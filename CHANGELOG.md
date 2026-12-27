# Changelog

Changes to the Auditable A2A TypeScript SDK. A package version 0.X.Y implements the extension
`auditable-a2a/0.X`; Y counts the package's own fixes and dependency updates.

## 0.1.4 - 2026-12-27

- **A checkpoint can be kept outside the process.** `exportA2aCheckpoint` writes a checkpoint `verifyA2aLedger`
  returned as text, carrying a-MCP's checkpoint, and `importA2aCheckpoint` reads it back as one to pass as
  `resumeFrom`. An import requires the caller to vouch for the storage (`trust: 'storage'`) and to name the same
  `context`, and reads back only text this SDK wrote at this version. A refusal is a-MCP's `CheckpointRefused`.
  Nothing else changes.
- Depends on `auditable-mcp-sdk` `v0.5.2`, which adds the export and import to a-MCP's checkpoint.

## 0.1.3 - 2026-12-05

- **Verification goes on from a checkpoint.** `verifyA2aLedger` returns a `checkpoint` and takes `resumeFrom`: given
  the records sealed since, it reports what a verification of the whole partition would. a-MCP's recomputation goes
  on from its own checkpoint; §11's checks run again over every record read, against the sessions as passed.
- Depends on `auditable-mcp-sdk` `v0.5.1`, which adds the checkpoint to a-MCP's verification.

## 0.1.2 - 2026-12-04

- Depends on `auditable-mcp-sdk` `v0.5.0`, which implements `auditable-mcp/0.5`. The events of `auditable-a2a/0.1`
  stay at `auditable-mcp/0.4`, the version its URI fixes (§4.1): the SDK no longer takes the a-MCP SDK's current
  version, and emits, ingests and verifies at `AMCP_SPEC_VERSION`. No record, digest or signature changes.

## 0.1.1 - 2026-10-20

- `A2aAuditHost.openSession` refuses a countersigning key whose id is not `{hostKeys}#{kid}` (§7.1, §10.2).
  A delegate resolves a receipt's `host_key_id` at `hostKeys`; a key named any other way is never found there,
  and every countersignature it made reads as `host-signature-invalid`. Found when an audit host named its key
  by the bare `kid` its own registry used.
- `AuditedTask.record` records a transition, a question or an answer: a record that is not an access (§8.1). Its
  attempt has `mutates` and `egress` both `false`, its outcome is `success` however its body ends, and a resumption
  completes an accepted one with `success` instead of sending an execution report (§5.5), which is for accesses.
  Recorded through `action`, such a record read after a restart as an access that may have been performed.
  The own ledger gains a `record` entry: a ledger holding one cannot be resumed by 0.1.0, so do not move back to
  0.1.0 while Tasks it ran are still in flight.

## 0.1.0 - 2026-10-16

Initial release, implementing `auditable-a2a/0.1` over `auditable-mcp/0.4` through `auditable-mcp-sdk` 0.4,
with an optional binding to the official A2A JavaScript SDK (`@a2a-js/sdk` 1.3, `auditable-a2a-sdk/a2a`). The
Python SDK's 0.1.0 implements the same release. See the README for what it covers.
