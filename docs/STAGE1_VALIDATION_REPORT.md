# Stage 1 External & Real-Client Validation Report (v0.1)

- **Tested Commit**: `4e401d82aca0777f65c72742395081bf268b7a81` (`main`, post-Audit #013 with 7/7 independent audit findings `VERIFIED` at `origin/dot-audit@881d3a0f0a0da0495fc5ced6ef3e5780e2a5e6c2`)
- **Runtime**: Java 21 LTS (`eclipse-temurin:21-jre-alpine`), `shield-stdio-0.1.0-SNAPSHOT.jar`, `io.modelcontextprotocol.sdk:mcp-bom:2.2.1`
- **Dataset**: 10 synthetic Java/JVM fault fixtures from `shield-eval` (`FaultFixtures.allCases()`, 8 positive root-cause cases + 2 negative controls; all credentials are synthetic placeholders)

---

## 1. Pinned Real-Binary Head-to-Head Benchmark (`mcp-trunc-proxy@0.2.2` vs `mcp-context-shield`)

- **Pinned Competitor**: `mcp-trunc-proxy@0.2.2` (`https://github.com/marco-jardim/mcp_trunc_proxy`, installed via `npm install --save-exact mcp-trunc-proxy@0.2.2`)
- **Fairness & Same-Budget Controls**:
  - Identical upstream stdio MCP server serving all 10 `FaultFixtures` cases via `tools/call` (`fetch_jvm_log`).
  - Identical offload threshold: `4096` bytes (`--max-bytes 4096` vs `thresholdBytes: 4096`).
  - Tested `mcp-trunc-proxy@0.2.2` at BOTH matched preview budget (`--preview-max-chars 3200`) and its default preview budget (`--preview-max-chars 6000`).
  - `ShieldTok*` includes **both** the initial compressed summary **and** all blind follow-up `shield_read_chunk` RPC calls (anchors parsed solely from the summary with zero ground-truth oracle).

| Case | RawTok | Trunc3200 | T3200 Recall | T3200 Leaks | Trunc6000 | T6000 Recall | ShieldTok* | Shield Recall | Shield Leaks |
| --- | ---: | ---: | :---: | ---: | ---: | :---: | ---: | :---: | ---: |
| `case1_midlog_caused_by` | 23,868 | 904 | PASS | 2 | 1,604 | PASS | 1,009 | PASS | 0 |
| `case2_oom_multiline_pem` | 17,354 | 904 | PASS | 0 | 1,604 | PASS | 933 | PASS | 0 |
| `case3_gc_blocked_threads` | 11,693 | 904 | PASS | 0 | 1,604 | PASS | 469 | PASS | 0 |
| `case4_async_pool_timeout` | 15,039 | 904 | PASS | 1 | 1,604 | PASS | 662 | PASS | 0 |
| `case5_negative_insufficient_evidence` | 9,728 | 904 | MISS | 0 | 1,604 | MISS | 456 | PASS | 0 |
| `case6_hikaricp_pool_exhaustion` | 16,685 | 904 | PASS | 2 | 1,604 | PASS | 675 | PASS | 0 |
| `case7_spring_startup_circular_bean` | 15,338 | 904 | PASS | 1 | 1,604 | PASS | 663 | PASS | 0 |
| `case8_java_level_deadlock` | 11,596 | 904 | PASS | 2 | 1,604 | PASS | 533 | PASS | 0 |
| `case9_kafka_poison_pill_unclosed_pem` | 11,767 | 904 | PASS | 0 | 1,604 | PASS | 596 | PASS | 0 |
| `case10_negative_truncated_noise_only` | 10,230 | 904 | MISS | 0 | 1,604 | MISS | 1,016 | PASS | 0 |
| **Total / Aggregate** | **143,398** | **9,040** | **8/10 (8/8 pos, 0/2 neg)** | **8** | **16,040** | **8/10 (8/8 pos, 0/2 neg)** | **7,012** | **10/10 (8/8 pos, 2/2 neg)** | **0** |

### Honest Trade-Off Summary
- **Token Efficiency**: `mcp-context-shield` achieved **95.1%** token reduction vs Raw (`7,012` vs `143,398`), using **22.4% fewer tokens** than matched-budget `mcp-trunc-proxy@0.2.2` (`9,040`) and **56.3% fewer** than default `mcp-trunc-proxy@0.2.2` (`16,040`), even while `ShieldTok*` already includes verified `shield_read_chunk` follow-up calls.
- **Evidence & Negative Controls**: `mcp-trunc-proxy@0.2.2`'s built-in error detector recalled **8/8** positive JVM cases at initial preview, but emitted no `INSUFFICIENT_EVIDENCE` warning on the 2 negative controls (`0/2`). `mcp-context-shield` recalled **8/8** positive cases and flagged **2/2** negative controls explicitly.
- **Egress Redaction**: `mcp-trunc-proxy@0.2.2` is a generic truncation proxy without a redaction engine and passed **8/12** synthetic secrets at 3200-char preview (**9/12** at 6000-char preview) into the LLM-visible preview. `mcp-context-shield` blocked **12/12** (`0` leaks across summary and all retrieved chunks).
- **Proxy Latency**: `mcp-trunc-proxy@0.2.2` averaged **2.19 ms** (`3200`) / **2.12 ms** (`6000`) per call; `mcp-context-shield` averaged **72.36 ms** per call (reflecting full deterministic regex + compound-value redaction, JVM stack/GC/lock structural parsing, and blind chunk verification).

---

## 2. Real LLM End-to-End Diagnostic Evaluation (Authorized Model Run)

- **Model**: `deepseek-v4.1-flash` via OpenAI-compatible Chat Completions API (`temperature=0`, `max_tokens=350`, identical neutral system/user prompt across all 3 arms; 10 cases × 3 real proxy arms = 30 live API calls).
- **Arms**:
  - `raw`: full uncompressed synthetic JVM log.
  - `trunc_3200`: actual preview emitted by `mcp-trunc-proxy@0.2.2` (`--max-bytes 4096 --preview-max-chars 3200`).
  - `shield`: actual summary + blind `shield_read_chunk` excerpts emitted by `mcp-context-shield v0.1` (`thresholdBytes=4096`, `strictMode=true`).

| Arm | Diagnostic Accuracy | Positive (8) | Negative Control (2) | Line Accuracy (±2) | Billed Prompt Tokens | Billed Completion Tokens | Synthetic Secrets Sent to LLM | Avg LLM Latency |
| --- | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: |
| `raw` | **10/10** | 8/8 | 2/2 | 2/8 | 227,915 | 1,852 | 12 / 12 | 1,910.2 ms |
| `trunc_3200` (`mcp-trunc-proxy@0.2.2`) | **10/10** | 8/8 | 2/2 | 1/8 | 15,792 | 1,734 | 8 / 12 | 1,327.7 ms |
| `shield` (`mcp-context-shield v0.1`) | **10/10** | 8/8 | 2/2 | **4/8** | **11,783** | 1,920 | **0 / 12** | **1,303.4 ms** |

### Key Findings
- **Zero Accuracy Loss**: `mcp-context-shield` matched the `raw` upper bound at **10/10** diagnostic accuracy (8/8 root causes + 2/2 negative-control abstentions) while cutting real billed prompt tokens by **94.8%** vs `raw` (`227,915` -> `11,783`) and **25.4%** vs `mcp-trunc-proxy@0.2.2` (`15,792` -> `11,783`).
- **Original Line-Number Grounding**: `shield` improved exact (±2) root-cause line citations over both `raw` (2/8) and `trunc_3200` (1/8) to **4/8**, and on the remaining 4 positive cases cited the exact deepest `Caused by:` line in the same exception chain (`L373`, `L372`, `L284`, `L265`).
- **Zero Secret Exposure to Model Provider**: `0/12` synthetic secrets reached the LLM API under `shield`, vs `8/12` under `trunc_3200` and `12/12` under `raw`.

---

## 3. Real External Interactive Client End-to-End Receipts

All runs below executed against the packaged shaded JAR (`shield-stdio-0.1.0-SNAPSHOT.jar`) via real external client binaries, strictly separated from JUnit/Mock tests:

### 3.1 OpenCode (`opencode` v1.19.0) — Autonomous Multi-Turn Agent Session (Classic `2025-11-25`)
- **Setup**: Isolated temporary project `opencode.json` configuring `jvm-shield` as a local `stdio` MCP server launching `shield-stdio-0.1.0-SNAPSHOT.jar` (`strictMode: true`, `thresholdBytes: 4096`) wrapping a fixture MCP server.
- **Observed Live Tool Sequence**:
  1. `jvm-shield_fetch_jvm_log(case_id="case1_midlog_caused_by")` -> completed in `594 ms`; returned `[MCP-SHIELD JVM EVIDENCE SUMMARY]` (`handle_id: ev_a209c62cdc2f4e13`, `total_lines=725`, `redacted_bytes=99993`, `redactions_applied=702`, exact `L353`/`L372`/`L373` chain).
  2. `jvm-shield_shield_read_chunk(handle_id="ev_a209c62cdc2f4e13", start_line=365, limit=20)` -> autonomously invoked by OpenCode in the same live session, completed in `81 ms` without re-running the upstream tool; returned exact redacted lines `L365-L384` with JDBC credentials scrubbed as `[REDACTED:URI_CREDENTIAL]`.
  3. Final agent diagnosis accurately cited `PSQLException: ERROR: value too long for type character varying(64)` at line `373` (`ContractRepository.updateAuditCode`) and confirmed zero secret exposure.

### 3.2 MCP Inspector CLI (`@modelcontextprotocol/inspector --cli`) — Classic `2025-11-25`
- `tools/list`: Verified upstream tool `fetch_jvm_log` plus injected virtual tools `shield_read_chunk` and `shield_search_output`.
- `tools/call --tool-name fetch_jvm_log --tool-arg case_id=case1_midlog_caused_by`: Verified compressed redacted summary (`725` lines, `702` redactions applied, exact `L353`/`L372`/`L373` chain).

### 3.3 External Node.js Modern (`2026-07-28`) Client Probe
- **Scope Note**: Both OpenCode v1.19.0 and MCP Inspector CLI currently negotiate Classic `2025-11-25` (`initialize`) by default and do not yet emit Modern `2026-07-28` `server/discover`.
- **Verification**: Executed an external Node.js `stdio` client against the identical packaged `shield-stdio-0.1.0-SNAPSHOT.jar` container performing `server/discover` (`2026-07-28`) -> `tools/list` -> `tools/call(fetch_jvm_log)` -> `tools/call(shield_read_chunk, start_line=372, limit=5)` -> clean exit `0`, confirming same-version `2026-07-28` pass-through, exact `L372-L376` retrieval, and `[REDACTED:URI_CREDENTIAL]` redaction on the shipped binary.
