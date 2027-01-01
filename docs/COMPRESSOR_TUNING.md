# JVM compressor tuning

## Choose which results to compress

Use `compressAllowlist` for log and thread-dump tools. It defaults to empty.
For an eligible single plain-text result, the proxy redacts first, then measures
UTF-8 bytes. At or below `thresholdBytes` (default 4096), it returns the full
redacted text. Above that limit, extraction and evidence storage both use the
redacted text.

Raise the threshold if short logs are easier to read in full. Remove a tool
from the allowlist when consumers need every event, exact ordering, or
machine-readable output. Keep `strictMode` enabled for redaction on passthrough.

## Read the fixed extraction rules

- **GC pauses** qualify only when the determinable total event duration
  exceeds 500 ms. Uptime prefixes, nested phases and exactly 500 ms do not qualify.
  The spike section keeps the longest eight, favors earlier lines on ties,
  and prints them in source order. Its heading includes the total spike count.
- **OOM** preserves each `java.lang.OutOfMemoryError:` line with a nonblank
  detail, even without a stack trace.
- **Spring Boot** capture starts at `APPLICATION FAILED TO START`,
  `BeanCreationException`, `UnsatisfiedDependencyException`, or `Error creating bean`.
  It retains these markers, subsequent `Caused by:` lines, and `Description:`
  and `Action:` hints. A standalone hint label also retains the next nonblank
  line. Check the stack section for evidence already emitted there.
- **Deadlocks and blocked threads** retain the JVM's singular or numbered
  deadlock banner, participant headers, blocked states, monitor waits, owners,
  held locks and the first configured business frame per thread. A banner
  with fewer than two waiting participants triggers the warning.
- **Downstream HTTP/RPC** retains HTTP 502/503/504, `HttpServerErrorException`,
  socket, connect and generic timeout exceptions, nearby endpoint lines
  (within six lines), nested causes and top business frames. Log tools mask
  URL queries and authorization values before extraction and storage.
  A standalone gateway status or timeout is inconclusive.

Deadlock, blocked-thread and downstream sections each select at most 24 lines
(first and last 12), with up to 512 UTF-8 bytes of each redacted line.
See the [extractor contracts](EXTRACTOR_CONTRACTS.md) for budget and warning rules.

## Verify the diagnosis

`INSUFFICIENT_EVIDENCE_WARNING` also flags truncation, a startup chain whose
last cause is missing or inconclusive without a detailed OOM, or a log
lacking a detailed OOM, cause chain, lock contention or exception stack.
GC spikes alone cannot establish a leak. Even without a warning, verify the
surrounding lines before assigning a cause.

Each `L<n>` refers to the original one-based line number. Folding leaves
numbers intact, and multiline PEM redaction keeps a placeholder on each line.
For `L42`, use the advertised read-chunk tool with the summary's `handle_id`,
`start_line=40` and `limit=5` to inspect lines 40–44. If the handle expired
or the result exceeded cache capacity, request a narrower log window.
