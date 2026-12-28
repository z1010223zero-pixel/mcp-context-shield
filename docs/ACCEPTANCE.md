# Acceptance Criteria (v0.1 Gate)

> **Current Gate Status**: Stage 1 integration & blind offline evaluation in progress; **NOT** approved for public v0.1 release until external interactive client receipts, pinned `mcp_trunc_proxy` comparison, and independent Dot audit verification (`VERIFIED`) complete.

## 1. Protocol Boundary Closure
- [x] Pin `io.modelcontextprotocol.sdk:mcp-bom:2.2.1` on Java 21.
- [x] Same-version in/out for Classic (`2025-11-25`) and Modern (`2026-07-28`); zero cross-version translation.
- [x] Modern direct `tools/call` without prior `tools/list` observation MUST NOT be compressed.
- [x] Classic bidirectional requests with identical JSON-RPC IDs (`client id:1` and `server id:1`) MUST NOT collide.
- [x] Modern non-completed results (`status != completed`, elicitation) MUST NOT be compressed.
- [x] Single text items carrying extra metadata (`annotations`, `_meta`, unknown fields) MUST NOT be compressed.
- [x] Real Modern (`2026-07-28`) subprocess integration test (`StdioSubprocessIntegrationTest`).
- [ ] Real Modern (`2026-07-28`) external interactive client verification receipt.

## 2. Security & Line-Number Fidelity
- [x] Separate `executeAllowlist`/`executeDenylist` from `compressAllowlist`.
- [x] `strictMode=true` redacts responses even below `thresholdBytes`.
- [x] Full egress checks on `initialize`, `server/discover`, `tools/list`, `content`, `error.message`, `error.data`, `_meta`, upstream `stderr` (including cross-line PEM), and virtual tool outputs.
- [x] Multi-line secret redaction preserves exact 1-to-1 original line numbers.
- [x] Regression tests cover cross-session read (`ACCESS_DENIED`), cross-upstream read (`ACCESS_DENIED`), TTL expiration (`HANDLE_EXPIRED`), LRU eviction (`HANDLE_EVICTED`), and multi-line redaction.
- [x] `stats.jsonl` contains numeric/enum fields only (zero bodies, zero arguments, zero credentials).

## 3. Honest Evaluation & Negative Control
- [x] 5 synthetic Java/JVM fault samples including a negative control (`INSUFFICIENT_EVIDENCE`).
- [x] Baseline explicitly labeled as "built-in head/tail baseline" (no unverified claims against `mcp_trunc_proxy`).
- [x] Blind summary-only anchor extraction in `ComparativeEvalTest` (zero ground-truth oracle leakage during `read_chunk` verification; all verification chunk tokens counted in `ShieldTok*`).
- [x] Per-case reporting of evidence recall, blind anchor line traceability, total tokens (including follow-up chunk verification), and redaction counts.
- [ ] Pinned-version real `mcp_trunc_proxy` head-to-head run.
- [ ] End-to-end LLM task accuracy evaluation (requires explicit user model-quota authorization).

## 4. Real Client Verification & CI
- [x] Separate recording of Mock/Unit tests (`shield-core`), Real Subprocess tests (`StdioSubprocessIntegrationTest`), and Official MCP Java SDK 2.2.1 real client E2E test (`OfficialSdkClientE2eTest`).
- [x] Read-only GitHub Actions Java 21 CI workflow (`.github/workflows/ci.yml`, `contents: read`).
- [ ] At least one external interactive client (OpenCode / Claude Code / MCP Inspector) end-to-end execution receipt.
