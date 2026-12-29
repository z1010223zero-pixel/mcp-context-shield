# Roadmap

## Stage 0 — v0.1 Vertical Prototype (Current)
- [x] Java 21 + Maven multi-module skeleton (`shield-core`, `shield-stdio`, `shield-eval`) pinned to `io.modelcontextprotocol.sdk:mcp-bom:2.2.1`
- [x] Same-version-in/out Classic (`2025-11-25`) & Modern (`2026-07-28`) `stdio` protocol handler with bidirectional ID isolation
- [x] Strict single-text compressibility contract & separated execution/compression policies
- [x] Line-number-preserving multi-line redaction + unified full-envelope egress scrubbing (`initialize`, `server/discover`, `tools/list`, `tools/call`, requests, notifications, `error`, `_meta`, cross-line `stderr`, virtual tools)
- [x] Scoped `EvidenceStore` (session, upstream, TTL, LRU byte cap, over-capacity rejection without evicting valid entries)
- [x] Deterministic `JvmLogCompressor` with `INSUFFICIENT_EVIDENCE_WARNING`
- [x] Offline unit, subprocess integration, and 5-case comparative evaluation tests

## Stage 1 — External & Real-Client Validation (Complete for v0.1)
- [x] Modern (`2026-07-28`) real subprocess upstream test (`server/discover`, undiscovered tool safety, multi-page `tools/list`, virtual chunk read without upstream rerun, `input_required`)
- [x] Real client end-to-end receipt (OpenCode v1.19.0 multi-turn agent session, MCP Inspector CLI, and external Node.js `2026-07-28` `server/discover` probe; logged in `docs/STAGE1_VALIDATION_REPORT.md`)
- [x] Pinned-version head-to-head benchmark against real `mcp-trunc-proxy@0.2.2` (`docs/STAGE1_VALIDATION_REPORT.md`)
- [x] Independent audit cycle on `dot-audit` branch (`DOT-REVIEW.md`) with all P0/P1 findings `VERIFIED` (`CS-001`..`CS-007` all `VERIFIED` at Audit #013 `881d3a0f0a0da0495fc5ced6ef3e5780e2a5e6c2`, Issues `#1`–`#4` closed)

## Stage 2 — Unlocked Expansion (Post-Validation)
- [ ] Streamable HTTP transport with explicit resource-server auth boundaries (no blind Bearer Token passthrough)
- [ ] Optional `spring-boot-starter` for enterprise Spring Boot 3.5+ integration
- [ ] GraalVM Native Image packaging & CI release workflow
