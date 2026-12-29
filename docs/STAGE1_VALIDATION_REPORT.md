# Stage 1 Author-Run External & Real-Client Validation Receipts (v0.1)

> **Provenance & Scope Notice**: All measurements and client receipts in this report are **author-run validation receipts** executed on the packaged `v0.1` JAR after Dot Audit #013 (`CS-001`..`CS-007` all `VERIFIED`). They are **not** independent third-party re-executions and do **not** represent independent public-release sign-off. Reusable, secret-free benchmark drivers are committed in `shield-eval/.../FaultFixturesExportMain.java`, `eval/fixture_mcp_server.py`, `eval/stage1_head_to_head.py` (using real `--config <yaml> --stats-log <jsonl> -- <upstream>` CLI flags and offline `--smoke` verification), and `eval/stage1_llm_eval.py` (using opaque blind `sample_01`..`sample_10` IDs, separated deterministic root-cause scoring, and offline `--self-test`). Note: the historical 30-call live LLM table below reflects the earlier author-run receipt prior to the blind-ID driver refactor and has not been re-run on live paid LLM APIs in the driver-fix commit.

- **Tested Code Commit**: `4e401d82aca0777f65c72742395081bf268b7a81` (`main`, post-Audit #013 with 7/7 findings `VERIFIED` at `origin/dot-audit@881d3a0f0a0da0495fc5ced6ef3e5780e2a5e6c2`)
- **Packaged Artifact**: `shield-stdio-0.1.0-SNAPSHOT.jar` (`SHA-256: 77d611fa847bc8bf4c36646e2df729e42fac4a48ebd534885ebb34a761f56d29`)
- **Runtime**: Java 21 LTS (`eclipse-temurin:21-jre-alpine`), `io.modelcontextprotocol.sdk:mcp-bom:2.2.1`
- **Dataset**: 10 synthetic Java/JVM fault fixtures from `shield-eval` (`FaultFixtures.allCases()`, 8 positive root-cause cases + 2 negative controls; all credentials are synthetic placeholders)

## Evaluation Layer Separation

To avoid conflating distinct measurement methodologies, this report strictly separates three layers:
1. **Layer 1 (Offline Estimator on Real Proxy Binaries)**: Deterministic `ceil(chars / 4)` token estimation, keyword/negative-control recall, secret leak count, and proxy latency measured directly on real `mcp-trunc-proxy@0.2.2` and `mcp-context-shield` binaries (`eval/stage1_head_to_head.py`).
2. **Layer 2 (Single-Turn Pre-Packaged Real-LLM Diagnosis)**: 30 live Chat Completions API calls (`deepseek-v4.1-flash`, `temperature=0`, 10 cases × 3 pre-packaged arms) measuring billed prompt + completion tokens, diagnostic accuracy, line-citation accuracy, and secret exposure (`eval/stage1_llm_eval.py`). **Scope limit**: this measures single-turn diagnosis on pre-packaged proxy outputs, **not** autonomous multi-turn retrieval parity across proxies.
3. **Layer 3 (External Client Execution Receipts)**: Real external client runs against the packaged JAR — specifically a single-case (`case1_midlog_caused_by`) autonomous OpenCode v1.19.0 session (Classic `2025-11-25`), a single-case MCP Inspector CLI check (Classic `2025-11-25`), and a custom external Node.js `server/discover` (`2026-07-28`) probe (not a mature third-party Modern `2026-07-28` interactive client).

## 1. Layer 1 — Pinned Real-Binary Head-to-Head Benchmark (`mcp-trunc-proxy@0.2.2` vs `mcp-context-shield`)

- **Pinned Competitor**: `mcp-trunc-proxy@0.2.2` (`https://github.com/marco-jardim/mcp_trunc_proxy`, installed via `npm install --save-exact mcp-trunc-proxy@0.2.2`)
- **Harness**: `eval/stage1_head_to_head.py`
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
| **Total / Aggregate** | **143,298** | **9,040** | **8/10 (8/8 pos, 0/2 neg)** | **8** | **16,040** | **8/10 (8/8 pos, 0/2 neg)** | **7,012** | **10/10 (8/8 pos, 2/2 neg)** | **0** |

### Honest Trade-Off Summary (Layer 1)
- **Estimated Token Efficiency (`ceil(chars/4)`)**: `mcp-context-shield` achieved **95.1%** token reduction vs Raw (`7,012` vs `143,298`), using **22.4% fewer estimated tokens** than matched-budget `mcp-trunc-proxy@0.2.2` (`9,040`, `-93.7%` vs Raw) and **56.3% fewer** than default `mcp-trunc-proxy@0.2.2` (`16,040`, `-88.8%` vs Raw), even while `ShieldTok*` already includes verified `shield_read_chunk` follow-up calls.
- **Evidence & Negative Controls**: `mcp-trunc-proxy@0.2.2`'s built-in error detector recalled **8/8** positive JVM cases at initial preview, but emitted no `INSUFFICIENT_EVIDENCE` warning on the 2 negative controls (`0/2`). `mcp-context-shield` recalled **8/8** positive cases and flagged **2/2** negative controls explicitly.
- **Egress Redaction**: `mcp-trunc-proxy@0.2.2` is a generic truncation proxy without a redaction engine and passed **8/12** synthetic secrets at 3200-char preview (**9/12** at 6000-char preview) into the LLM-visible preview. `mcp-context-shield` blocked **12/12** (`0` leaks across summary and all retrieved chunks).
- **Proxy Latency**: `mcp-trunc-proxy@0.2.2` averaged **2.19 ms** (`3200`) / **2.12 ms** (`6000`) per call; `mcp-context-shield` averaged **72.36 ms** per call (reflecting full deterministic regex + compound-value redaction, JVM stack/GC/lock structural parsing, and blind chunk verification).

## 2. Layer 2 — Single-Turn Pre-Packaged Real-LLM Evaluation (Author-Run)

- **Harness**: `eval/stage1_llm_eval.py`
- **Model & Parameters**: `deepseek-v4.1-flash` via OpenAI-compatible Chat Completions API (`temperature=0`, `max_tokens=350`, identical neutral system/user prompt across all 3 arms; 10 cases × 3 pre-packaged arms = 30 live API calls).
- **Arms**:
  - `raw`: full uncompressed synthetic JVM log.
  - `trunc_3200`: actual preview emitted by `mcp-trunc-proxy@0.2.2` (`--max-bytes 4096 --preview-max-chars 3200`).
  - `shield`: actual summary + blind `shield_read_chunk` excerpts emitted by `mcp-context-shield v0.1` (`thresholdBytes=4096`, `strictMode=true`).

### Aggregate Billed Token & Accuracy Summary

| Arm | Diagnostic Accuracy | Pos (8) | Neg (2) | Line Acc (±2) | Billed Prompt Tokens | Billed Completion Tokens | Billed Total Tokens | Secrets Sent | Avg LLM Latency |
| --- | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `raw` | **10/10** | 8/8 | 2/2 | 2/8 | 227,915 | 1,852 | **229,767** | 12 / 12 | 1,910.2 ms |
| `trunc_3200` (`mcp-trunc-proxy@0.2.2`) | **10/10** | 8/8 | 2/2 | 1/8 | 15,792 | 1,734 | **17,526** | 8 / 12 | 1,327.7 ms |
| `shield` (`mcp-context-shield v0.1`) | **10/10** | 8/8 | 2/2 | **4/8** | **11,783** | 1,920 | **13,703** | **0 / 12** | **1,303.4 ms** |

### Per-Case Real-LLM Results (All 30 Calls Passed Diagnostic Check)

| Case | Expected Line | `raw` (PromptTok, CitedLine) | `trunc_3200` (PromptTok, CitedLine, Leaks) | `shield` (PromptTok, CitedLine, Leaks) |
| --- | :---: | :---: | :---: | :---: |
| `case1_midlog_caused_by` | `L352` | 41,713, `L247` | 1,508, `L214`, leak=2 | 1,564, `L373`, leak=0 |
| `case2_oom_multiline_pem` | `L356` | 27,821, `L355` | 1,409, `L355`, leak=0 | 1,411, `L372`, leak=0 |
| `case3_gc_blocked_threads` | `L201` | 19,291, `L127` | 1,816, `L127`, leak=0 | 910, `L201`, leak=0 |
| `case4_async_pool_timeout` | `L281` | 22,245, `L279` | 1,555, `L8`, leak=1 | 1,099, `L284`, leak=0 |
| `case5_negative_insufficient_evidence` | `L0` (Neg) | 16,265, `L0` | 1,672, `L0`, leak=0 | 818, `L0`, leak=0 |
| `case6_hikaricp_pool_exhaustion` | `L261` | 23,591, `L77` | 1,445, `L77`, leak=2 | 1,137, `L265`, leak=0 |
| `case7_spring_startup_circular_bean` | `L242` | 19,566, `L52` | 1,319, `L41`, leak=1 | 1,015, `L244`, leak=0 |
| `case8_java_level_deadlock` | `L221` | 20,862, `L91` | 1,813, `L91`, leak=2 | 948, `L221`, leak=0 |
| `case9_kafka_poison_pill_unclosed_pem` | `L251` | 19,516, `L277` | 1,572, `L143`, leak=0 | 1,021, `L253`, leak=0 |
| `case10_negative_truncated_noise_only` | `L0` (Neg) | 17,045, `L0` | 1,683, `L0`, leak=0 | 1,860, `L0`, leak=0 |

### Key Findings (Layer 2)
- **Billed Token Reduction**: `mcp-context-shield` matched the `raw` upper bound at **10/10** diagnostic accuracy while cutting billed prompt tokens by **94.8%** vs `raw` (`227,915` -> `11,783`) and **25.4%** vs `trunc_3200` (`15,792` -> `11,783`), and cutting **billed total tokens (prompt + completion)** by **94.0%** vs `raw` (`229,767` -> `13,703`) and **21.8%** vs `trunc_3200` (`17,526` -> `13,703`).
- **Original Line-Number Grounding**: `shield` improved exact (±2) root-cause line citations over both `raw` (2/8) and `trunc_3200` (1/8) to **4/8**, and on the remaining 4 positive cases cited the deepest `Caused by:` line in the same exception chain (`L373`, `L372`, `L284`, `L265`).
- **Zero Secret Exposure to Model Provider**: `0/12` synthetic secrets reached the LLM API under `shield`, vs `8/12` under `trunc_3200` and `12/12` under `raw`.

## 3. Layer 3 — Real External Client Execution Receipts (Author-Run)

All runs below executed against the packaged shaded JAR (`shield-stdio-0.1.0-SNAPSHOT.jar`, `SHA-256: 77d611fa847bc8bf4c36646e2df729e42fac4a48ebd534885ebb34a761f56d29`), strictly separated from JUnit/Mock tests:

### 3.1 OpenCode (`opencode` v1.19.0) — Single-Case Autonomous Multi-Turn Session (Classic `2025-11-25`)
- **Setup**: Isolated temporary project `opencode.json` configuring `jvm-shield` as a local `stdio` MCP server launching `shield-stdio-0.1.0-SNAPSHOT.jar` (`strictMode: true`, `thresholdBytes: 4096`) wrapping a fixture MCP server.
- **Observed Live Tool Sequence (`case1_midlog_caused_by`)**:
  1. `jvm-shield_fetch_jvm_log(case_id="case1_midlog_caused_by")` -> completed in `594 ms`; returned `[MCP-SHIELD JVM EVIDENCE SUMMARY]` (`handle_id: ev_a209c62cdc2f4e13`, `total_lines=725`, `redacted_bytes=99993`, `redactions_applied=702`, exact `L353`/`L372`/`L373` chain).
  2. `jvm-shield_shield_read_chunk(handle_id="ev_a209c62cdc2f4e13", start_line=365, limit=20)` -> autonomously invoked by OpenCode in the same live session, completed in `81 ms` without re-running the upstream tool; returned exact redacted lines `L365-L384` with JDBC credentials scrubbed as `[REDACTED:URI_CREDENTIAL]`.
  3. Final agent diagnosis cited `PSQLException: ERROR: value too long for type character varying(64)` at line `373` (`ContractRepository.updateAuditCode`) and confirmed zero secret exposure.

### 3.2 MCP Inspector CLI (`@modelcontextprotocol/inspector --cli`) — Single-Case Classic `2025-11-25`
- `tools/list`: Verified upstream tool `fetch_jvm_log` plus injected virtual tools `shield_read_chunk` and `shield_search_output`.
- `tools/call --tool-name fetch_jvm_log --tool-arg case_id=case1_midlog_caused_by`: Verified compressed redacted summary (`725` lines, `702` redactions applied, exact `L353`/`L372`/`L373` chain).

### 3.3 Custom External Node.js Modern (`2026-07-28`) Client Probe
- **Scope Limit**: Both OpenCode v1.19.0 and MCP Inspector CLI currently negotiate Classic `2025-11-25` (`initialize`) by default and do not yet emit Modern `2026-07-28` `server/discover`. Accordingly, no mature third-party Modern `2026-07-28` interactive client was tested.
- **Verification**: Executed an external Node.js `stdio` client probe against the identical packaged `shield-stdio-0.1.0-SNAPSHOT.jar` performing `server/discover` (`2026-07-28`) -> `tools/list` -> `tools/call(fetch_jvm_log)` -> `tools/call(shield_read_chunk, start_line=372, limit=5)` -> clean exit `0`, confirming same-version `2026-07-28` pass-through, exact `L372-L376` retrieval, and `[REDACTED:URI_CREDENTIAL]` redaction on the shipped binary.

## 4. Untested & Explicit Scope Limits
- **Not Independent Third-Party Re-Execution**: All runs above were executed by the author; independent re-verification of `CS-008` and these receipts remains with the independent audit process.
- **No Multi-Turn Autonomous Parity Across Proxies**: Layer 2 evaluated single-turn pre-packaged outputs (`raw`, `trunc_3200`, `shield`); multi-turn autonomous retrieval loops comparing `mcp-trunc-proxy@0.2.2` vs `mcp-context-shield` across all 10 cases were not run.
- **Single-Case Interactive Client Receipts**: OpenCode v1.19.0 and MCP Inspector CLI were exercised on `case1_midlog_caused_by` (not all 10 fixtures, and not `tools/list_changed` or catalog-collision recovery).
- **No Mature Third-Party Modern (`2026-07-28`) Client**: Modern `2026-07-28` `server/discover` was verified via `StdioSubprocessIntegrationTest` and a custom external Node.js probe, not a third-party interactive client.
