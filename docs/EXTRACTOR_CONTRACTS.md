# Stage 2 JVM extractor contracts

For an eligible log tool, `McpProtocolHandler` redacts the full text before
checking the compression threshold. Above the threshold, `EvidenceStore` and
`JvmLogCompressor` receive the same redacted text. Direct callers must perform
this redaction themselves. See [compressor tuning](COMPRESSOR_TUNING.md) for
tool selection and retrieval.

## What each extractor retains

### Out of memory and GC pauses

- A literal `java.lang.OutOfMemoryError:` with nonblank detail qualifies even
  without frames. Repeated failure anchors carry a count and last line number.
- A spike requires a total pause **strictly above 500 ms**. For legacy HotSpot
  records, use the outer bracket's trailing duration. For unified
  `GC(n) Pause Young|Full|Remark|Cleanup|Mixed` events, require a single
  trailing duration and no nested bracketed phase in the event tail.
  Uptime, nested phases and CPU times cannot establish the total.
- Keep the longest eight spikes, preferring earlier ties, then display them in
  source order. Count recognized events with indeterminate duration separately
  and show up to four. GC pauses alone warrant an insufficient-evidence warning.
  Neither spikes nor an OOM prove a memory leak.

### Spring startup failures

`APPLICATION FAILED TO START`, a top-level `BeanCreationException`,
`UnsatisfiedDependencyException` or `Error creating bean` starts capture.
Retain wrapper and nested causes, plus `Description:` and `Action:` hints
and their continuation text. A detailed OOM or a concrete `Caused by:`
exception, error or throwable in the active chain can resolve the event.
Bean creation and unsatisfied dependency wrappers alone cannot.

A new unrelated timestamped record closes the chain. Outside the failure
banner, blank lines and unrelated records also bound the chain. Any unresolved
startup event triggers a warning even when another event has a concrete cause.
The extractor does not reconstruct the bean dependency graph.

### Java deadlocks and blocked threads

`Found one Java-level deadlock:` and positive numbered JVM deadlock banners
start cycle capture. Keep participant headers, monitor waits, owner lines,
held locks, blocked states and the first matching business frame per thread.
Without a banner, report blocked threads and locks separately. A banner with
fewer than two distinct waiting thread names triggers a warning. Two names
alone do not verify a cycle. The extractor does not build a wait-for graph.

### HTTP failures and timeout cascades

Recognize HTTP or status markers for 502, 503 and 504, their standard status
phrases, `HttpServerErrorException`, `SocketTimeoutException`,
`ConnectTimeoutException` and `TimeoutException`. Keep endpoint hints within
six lines on either side, nearby or continuing nested causes, and the first
configured business frame per stack segment. Isolated gateway symptoms warn.
Other 5xx codes alone do not trigger this rule. Proximity cannot establish
request identity, retry order across threads or downstream responsibility.

## Redaction and retrieval

- Log redaction masks recognized URL queries in full, including `token`,
  `api_key` and `sig`, plus authorization values including Bearer headers.
  URI user/password pairs are masked together. JDBC handling covers IPv6
  authorities and unquoted `user=` and `password=` properties delimited by
  `?`, `&` or `;`. Ordinary GC `user=` timings remain visible.
- Recognized PEM private keys become line-preserving placeholders before
  extraction or chunking. An unclosed key masks the remaining text. Reading
  from the middle of a block cannot reveal its original body.
- Strict JSON egress scrubs keys and values, including metadata and errors.
  The escaped JSON rule distinguishes an embedded escaped quote from the end
  of a credential. Whole-query masking is specific to log text.
- These rules cover recognized syntax. They cannot detect arbitrary unlabeled
  secrets, every driver-specific quoting scheme or arbitrary layers of encoding.

## Limits and warnings

Anchors use one-based source lines. LF separates records, including a final
empty record after a trailing LF. The cache counts redacted UTF-8 payload
bytes including CRLF, with a 1,024-byte minimum capacity. An oversized entry
is refused before eviction. The summary then shows `NONE (OVER_CAPACITY)`.
Read chunks include up to 200 numbered lines. Added line labels and protocol
serialization are outside the cache byte count.

The summary text budget defaults to 8,192 UTF-8 bytes and clamps requests
below 512 to 512. Headers, notices and retrieval instructions count toward it.
Clipping preserves whole code points. OOM and startup share up to 24 ranked
anchor groups. Cycle, blocked-thread and downstream sections each select up
to 12 leading and 12 trailing lines. These anchors allow 512 bytes of source
text each. The total budget can omit entries or entire sections.

`INSUFFICIENT_EVIDENCE_WARNING` reflects the input evidence, independently of
rendering limits. Structural truncation such as `[output truncated]` warns.
Exception prose such as `Data truncated for column` alone does not. A compact
summary can omit a cause even when the input contains it. Verify the source
lines before assigning a diagnosis.

## Offline measurements

Run `mvn -B -pl shield-core,shield-eval test` and inspect `ComparativeEvalTest`.
The eight synthetic `FaultFixtures.stage2Cases()` place evidence between two
blocks of 300 routine GC events. The estimate rounds each nonempty text's
UTF-16 length divided by four up to a whole token. Shield includes the summary
and all blind 12-line verification reads selected from summary anchors.

| Fixture | Raw | Shield | Reduction |
| --- | ---: | ---: | ---: |
| case11_oom_gc_spikes | 14,004 | 486 | 96.53% |
| case12_spring_startup | 14,064 | 458 | 96.74% |
| case13_redacted_bean | 14,013 | 462 | 96.70% |
| case14_truncated_startup | 13,981 | 504 | 96.40% |
| case15_deadlock | 14,013 | 355 | 97.47% |
| case16_http_cascade | 14,040 | 452 | 96.78% |
| case17_secret_endpoint | 14,003 | 424 | 96.97% |
| case18_partial_deadlock | 13,979 | 480 | 96.57% |
| **Total** | **112,097** | **3,621** | **96.77%** |

All 40 scored redacted lines matched exactly in both summaries and blind
chunks. All eight cases passed, including the two negative controls.
These synthetic estimates do not measure provider billing, live model
diagnostic accuracy or performance on arbitrary production workloads.
