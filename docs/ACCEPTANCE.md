# Acceptance Criteria (v0.1 Gate)

> **Current Gate Status**: **Author-Run Stage 1 Receipts Recorded** (`docs/STAGE1_VALIDATION_REPORT.md` + reusable harnesses in `eval/stage1_head_to_head.py`, `eval/stage1_llm_eval.py`); **`CS-001`..`CS-007`, `CS-009`..`CS-020` all `VERIFIED` within scope (Issues `#1`–`#6` all closed) & `CS-008` fixed-corpus offline retrieval gate `VERIFIED` (overall `PARTIAL`) at Dot Audit #040 (`271f90731e40d1fc9a36af8aeca67584be3c01f3`); live blind multi-turn equal-budget LLM re-run & mature third-party Modern client remain open**. Explicit scope limits: author-run receipts are not independent third-party re-execution or public-release sign-off; Layer 2 LLM evaluation is single-turn pre-packaged (not autonomous multi-turn parity); OpenCode v1.19.0 and MCP Inspector CLI currently negotiate Classic `2025-11-25` by default, so Modern `2026-07-28` `server/discover` is verified via `StdioSubprocessIntegrationTest` and a custom external Node.js probe rather than a mature third-party Modern interactive client.

## 1. Protocol Boundary Closure
- [x] Pin `io.modelcontextprotocol.sdk:mcp-bom:2.2.1` on Java 21.
- [x] Same-version in/out for Classic (`2025-11-25`) and Modern (`2026-07-28`); zero cross-version translation.
- [x] Modern direct `tools/call` without prior `tools/list` observation MUST NOT be compressed.
- [x] Classic bidirectional requests with identical JSON-RPC IDs (`client id:1` and `server id:1`) MUST NOT collide.
- [x] Modern non-completed results (`status != completed`, elicitation) MUST NOT be compressed.
- [x] Single text items carrying extra metadata (`annotations`, `_meta`, unknown fields) MUST NOT be compressed.
- [x] Real Modern (`2026-07-28`) subprocess integration test (`StdioSubprocessIntegrationTest`).
- [x] Author-run Modern (`2026-07-28`) external Node.js `server/discover` probe against packaged JAR (Classic `2025-11-25` verified via single-case OpenCode v1.19.0 & MCP Inspector CLI — see `docs/STAGE1_VALIDATION_REPORT.md`; mature third-party Modern `2026-07-28` client remains an open scope limit).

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
- [x] Author-run pinned-version real `mcp-trunc-proxy@0.2.2` head-to-head benchmark (`eval/stage1_head_to_head.py`, `docs/STAGE1_VALIDATION_REPORT.md`).
- [x] Author-run single-turn pre-packaged real-LLM diagnostic evaluation (`deepseek-v4.1-flash`, 10 cases × 3 arms = 30 calls; `eval/stage1_llm_eval.py`, `docs/STAGE1_VALIDATION_REPORT.md`).

## 4. Real Client Verification & CI
- [x] Separate recording of Mock/Unit tests (`shield-core`), Real Subprocess tests (`StdioSubprocessIntegrationTest`), and Official MCP Java SDK 2.2.1 real client E2E test (`OfficialSdkClientE2eTest`).
- [x] Read-only GitHub Actions Java 21 CI workflow (`.github/workflows/ci.yml`, `contents: read`).
- [x] Author-run single-case external interactive client receipts (OpenCode v1.19.0 + MCP Inspector CLI on Classic `2025-11-25`; `docs/STAGE1_VALIDATION_REPORT.md`).
