# Roadmap

## Stage 0 — v0.1 Vertical Prototype (Current)
- [x] Java 21 + Maven multi-module skeleton (`shield-core`, `shield-stdio`, `shield-eval`) pinned to `io.modelcontextprotocol.sdk:mcp-bom:2.2.1`
- [x] Same-version-in/out Classic (`2025-11-25`) & Modern (`2026-07-28`) `stdio` protocol handler with bidirectional ID isolation
- [x] Strict single-text compressibility contract & separated execution/compression policies
- [x] Line-number-preserving multi-line redaction + unified full-envelope egress scrubbing (`initialize`, `server/discover`, `tools/list`, `tools/call`, requests, notifications, `error`, `_meta`, cross-line `stderr`, virtual tools)
- [x] Scoped `EvidenceStore` (session, upstream, TTL, LRU byte cap, over-capacity rejection without evicting valid entries)
- [x] Deterministic `JvmLogCompressor` with `INSUFFICIENT_EVIDENCE_WARNING`
- [x] Offline unit, subprocess integration, and 5-case comparative evaluation tests

## Stage 1 — External & Real-Client Validation (Author-Run Receipts Recorded; Independent Re-Verification Pending)
- [x] Modern (`2026-07-28`) real subprocess upstream test (`server/discover`, undiscovered tool safety, multi-page `tools/list`, virtual chunk read without upstream rerun, `input_required`)
- [x] Author-run real client receipts (single-case OpenCode v1.19.0 Classic `2025-11-25` multi-turn session, single-case MCP Inspector CLI Classic `2025-11-25`, and custom external Node.js `2026-07-28` `server/discover` probe; logged with explicit scope limits in `docs/STAGE1_VALIDATION_REPORT.md`)
- [x] Author-run pinned-version head-to-head benchmark against real `mcp-trunc-proxy@0.2.2` + single-turn pre-packaged real-LLM evaluation (`eval/stage1_head_to_head.py`, `eval/stage1_llm_eval.py`, `docs/STAGE1_VALIDATION_REPORT.md`)
- [ ] Independent audit closure of `CS-008` live blind multi-turn equal-budget LLM evaluation & mature third-party Modern `2026-07-28` client (`CS-008` fixed-corpus offline gate `VERIFIED` / overall `PARTIAL`, and `CS-001`..`CS-007`, `CS-009`..`CS-020` all `VERIFIED` within scope at Dot Audit #040 `271f90731e40d1fc9a36af8aeca67584be3c01f3`, Issues `#1`–`#6` all closed)

## Stage 2 — Future Expansion (Gated on Stage 1 Audit Closure)
- [ ] Streamable HTTP transport with explicit resource-server auth boundaries (no blind Bearer Token passthrough)
- [ ] Optional `spring-boot-starter` for enterprise Spring Boot 3.5+ integration
- [ ] GraalVM Native Image packaging & CI release workflow
