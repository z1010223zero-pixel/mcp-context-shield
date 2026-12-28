package io.github.mcpshield.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic Java/JVM fault-evidence compressor.
 * Operates strictly on ALREADY-REDACTED text and preserves exact 1-indexed original line numbers.
 */
public final class JvmLogCompressor {

    public record CompressionOutput(
            String summaryText,
            int totalLines,
            boolean hasBusinessStack,
            boolean hasCausedByChain,
            boolean hasJvmSignal,
            boolean hasLockContention,
            boolean insufficientEvidence
    ) {}

    private static final Pattern TIMESTAMP_PATTERN = Pattern.compile(
            "(\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:[.,]\\d{1,6})?(?:Z|[+-]\\d{2}:?\\d{2})?)"
    );
    private static final Pattern EXCEPTION_HEADER = Pattern.compile(
            "(?i)(?:Exception|Error|Throwable)(?:\\s*[:\\]]|\\s*$)"
    );
    private static final Pattern CAUSED_BY = Pattern.compile("^\\s*Caused by:\\s*(.+)$");
    private static final Pattern STACK_FRAME = Pattern.compile("^\\s*at\\s+([\\w.$]+)\\(([^)]*)\\)");
    private static final Pattern THREAD_STATE = Pattern.compile("java\\.lang\\.Thread\\.State:\\s*([A-Z_]+)");
    private static final Pattern LOCK_LINE = Pattern.compile("^\\s*-\\s*(waiting to lock|locked|parking to wait for)\\s+<([^>]+)>\\s*(.*)$");
    private static final Pattern JVM_SIGNAL = Pattern.compile(
            "(?i)(OutOfMemoryError|StackOverflowError|Full GC|Pause Full|Found one Java-level deadlock|" +
            "SocketTimeoutException|RejectedExecutionException|queue full|VisibleBufferInputStream|" +
            "ClassLoader|Metaspace|GC overhead limit exceeded|stuck in PARSING|timed out after)"
    );

    private static final List<String> FRAMEWORK_PREFIXES = List.of(
            "org.springframework.",
            "org.apache.catalina.",
            "org.apache.coyote.",
            "org.apache.tomcat.",
            "io.netty.",
            "jdk.internal.",
            "java.base/jdk.internal.",
            "java.base/java.lang.reflect.",
            "sun.reflect.",
            "jakarta.servlet."
    );

    private final List<String> businessPackagePrefixes;

    public JvmLogCompressor(List<String> businessPackagePrefixes) {
        this.businessPackagePrefixes = businessPackagePrefixes == null ? List.of() : List.copyOf(businessPackagePrefixes);
    }

    public CompressionOutput compress(
            String redactedText,
            String handleId,
            int redactionsApplied,
            String readChunkToolName,
            String searchToolName
    ) {
        String safeText = redactedText == null ? "" : redactedText;
        String[] lines = safeText.split("\n", -1);
        int totalLines = lines.length;
        int rawBytes = safeText.getBytes(StandardCharsets.UTF_8).length;

        String firstTs = null;
        String lastTs = null;

        List<String> exceptionBlocks = new ArrayList<>();
        List<String> jvmSignals = new ArrayList<>();
        Map<String, Integer> threadStateCounts = new LinkedHashMap<>();
        Map<String, Integer> lockWaitCounts = new LinkedHashMap<>();
        Map<String, String> lockFirstLine = new LinkedHashMap<>();

        boolean hasBusinessStack = false;
        boolean hasCausedByChain = false;
        boolean hasJvmSignal = false;
        boolean hasLockContention = false;

        int i = 0;
        while (i < totalLines) {
            String line = lines[i];
            int lineNo = i + 1;

            Matcher tsM = TIMESTAMP_PATTERN.matcher(line);
            if (tsM.find()) {
                String ts = tsM.group(1);
                if (firstTs == null) {
                    firstTs = ts;
                }
                lastTs = ts;
            }

            Matcher stateM = THREAD_STATE.matcher(line);
            if (stateM.find()) {
                threadStateCounts.merge(stateM.group(1), 1, Integer::sum);
            }

            Matcher lockM = LOCK_LINE.matcher(line);
            if (lockM.find()) {
                String kind = lockM.group(1);
                String addr = lockM.group(2);
                String desc = lockM.group(3).trim();
                String key = kind + " <" + addr + "> " + desc;
                if ("waiting to lock".equals(kind)) {
                    hasLockContention = true;
                    lockWaitCounts.merge(key, 1, Integer::sum);
                    lockFirstLine.putIfAbsent(key, "L" + lineNo);
                } else if ("locked".equals(kind)) {
                    lockFirstLine.putIfAbsent(key, "L" + lineNo);
                }
            }

            // Detect exception/stack block starting here
            boolean looksLikeStackStart = (EXCEPTION_HEADER.matcher(line).find() || CAUSED_BY.matcher(line).find())
                    && (i + 1 < totalLines && (STACK_FRAME.matcher(lines[i + 1]).find() || CAUSED_BY.matcher(lines[i + 1]).find()));

            if (looksLikeStackStart && exceptionBlocks.size() < 8) {
                StringBuilder block = new StringBuilder();
                int blockStart = lineNo;
                block.append("L").append(lineNo).append(": ").append(trimLine(line, 240));
                int j = i + 1;
                int nonBizKeptInCause = 0;
                int foldedFramework = 0;
                int foldedStart = -1;

                while (j < totalLines) {
                    String next = lines[j];
                    int nextNo = j + 1;
                    Matcher cbM = CAUSED_BY.matcher(next);
                    Matcher sfM = STACK_FRAME.matcher(next);
                    if (cbM.find()) {
                        if (foldedFramework > 0) {
                            block.append("\n  ... [folded ").append(foldedFramework)
                                    .append(" framework frames L").append(foldedStart).append("-L").append(nextNo - 1).append("]");
                            foldedFramework = 0;
                            foldedStart = -1;
                        }
                        hasCausedByChain = true;
                        nonBizKeptInCause = 0;
                        block.append("\nL").append(nextNo).append(": ").append(trimLine(next, 240));
                        j++;
                    } else if (sfM.find()) {
                        String clsMethod = sfM.group(1);
                        boolean isBiz = isBusinessFrame(clsMethod);
                        boolean isFw = isFrameworkFrame(clsMethod);
                        if (isBiz) {
                            if (foldedFramework > 0) {
                                block.append("\n  ... [folded ").append(foldedFramework)
                                        .append(" framework frames L").append(foldedStart).append("-L").append(nextNo - 1).append("]");
                                foldedFramework = 0;
                                foldedStart = -1;
                            }
                            hasBusinessStack = true;
                            block.append("\nL").append(nextNo).append(": ").append(trimLine(next, 220));
                        } else if (!isFw && nonBizKeptInCause < 2) {
                            if (foldedFramework > 0) {
                                block.append("\n  ... [folded ").append(foldedFramework)
                                        .append(" framework frames L").append(foldedStart).append("-L").append(nextNo - 1).append("]");
                                foldedFramework = 0;
                                foldedStart = -1;
                            }
                            nonBizKeptInCause++;
                            block.append("\nL").append(nextNo).append(": ").append(trimLine(next, 220));
                        } else {
                            if (foldedStart == -1) {
                                foldedStart = nextNo;
                            }
                            foldedFramework++;
                        }
                        j++;
                    } else if (next.trim().startsWith("... ") && next.trim().endsWith("more")) {
                        j++;
                    } else {
                        break;
                    }
                }
                if (foldedFramework > 0) {
                    block.append("\n  ... [folded ").append(foldedFramework)
                            .append(" framework frames L").append(foldedStart).append("-L").append(j).append("]");
                }
                block.append("\n  [block span: L").append(blockStart).append("-L").append(j).append("]");
                exceptionBlocks.add(block.toString());

                // Also scan this block for JVM signals
                for (int k = i; k < j; k++) {
                    if (JVM_SIGNAL.matcher(lines[k]).find()) {
                        hasJvmSignal = true;
                    }
                }
                i = j;
                continue;
            }

            // Standalone JVM / operational signal lines (including mid-log!)
            if (JVM_SIGNAL.matcher(line).find()) {
                hasJvmSignal = true;
                if (jvmSignals.size() < 20) {
                    jvmSignals.add("L" + lineNo + ": " + trimLine(line, 240));
                }
            }
            i++;
        }

        // Also check if business stack frames appear in thread dumps (even without Exception header)
        List<String> threadDumpBizAnchors = new ArrayList<>();
        if (!threadStateCounts.isEmpty()) {
            Set<String> seenBiz = new LinkedHashSet<>();
            for (int k = 0; k < totalLines; k++) {
                Matcher sfM = STACK_FRAME.matcher(lines[k]);
                if (sfM.find() && isBusinessFrame(sfM.group(1))) {
                    hasBusinessStack = true;
                    String sig = sfM.group(1);
                    if (seenBiz.add(sig) && threadDumpBizAnchors.size() < 8) {
                        threadDumpBizAnchors.add("L" + (k + 1) + ": " + trimLine(lines[k], 220));
                    }
                }
            }
        }

        boolean insufficientEvidence = !hasBusinessStack && !hasCausedByChain && !hasLockContention
                && exceptionBlocks.isEmpty();
        boolean cached = handleId != null && !handleId.isBlank();

        StringBuilder out = new StringBuilder();
        out.append("[MCP-SHIELD JVM EVIDENCE SUMMARY]\n");
        out.append("handle_id: ").append(cached ? handleId : "NONE (OVER_CAPACITY)").append('\n');
        out.append("source_stats: total_lines=").append(totalLines)
                .append(", redacted_bytes=").append(rawBytes)
                .append(", redactions_applied=").append(redactionsApplied).append('\n');
        if (firstTs != null) {
            out.append("time_range: ").append(firstTs).append(" -> ").append(lastTs).append('\n');
        }
        out.append("evidence_flags: has_business_stack=").append(hasBusinessStack)
                .append(", has_caused_by_chain=").append(hasCausedByChain)
                .append(", has_jvm_signal=").append(hasJvmSignal)
                .append(", has_lock_contention=").append(hasLockContention).append('\n');

        if (insufficientEvidence) {
            out.append("\nINSUFFICIENT_EVIDENCE_WARNING: No business stack frames, Caused-by chain, or lock contention found. ")
                    .append("Do NOT infer a memory leak, GC bug, or root cause from a generic symptom or idle threads alone; ")
                    .append("verify raw lines or report insufficient evidence.\n");
        }

        if (!exceptionBlocks.isEmpty()) {
            out.append("\n## Exception & Caused-By Chains (Exact Original Line Numbers)\n");
            for (int idx = 0; idx < exceptionBlocks.size(); idx++) {
                out.append("--- Chain #").append(idx + 1).append(" ---\n")
                        .append(exceptionBlocks.get(idx)).append('\n');
            }
        }

        if (!threadStateCounts.isEmpty()) {
            out.append("\n## Thread State Summary\n");
            for (Map.Entry<String, Integer> e : threadStateCounts.entrySet()) {
                out.append("- ").append(e.getKey()).append(": ").append(e.getValue()).append('\n');
            }
            if (!lockWaitCounts.isEmpty()) {
                out.append("## Top Blocked Locks\n");
                lockWaitCounts.entrySet().stream()
                        .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                        .limit(5)
                        .forEach(e -> out.append("- (").append(e.getValue()).append(" threads, first at ")
                                .append(lockFirstLine.getOrDefault(e.getKey(), "?")).append(") ")
                                .append(e.getKey()).append('\n'));
            }
            if (!threadDumpBizAnchors.isEmpty()) {
                out.append("## Business Frames in Thread Dump\n");
                for (String anchor : threadDumpBizAnchors) {
                    out.append("- ").append(anchor).append('\n');
                }
            }
        }

        if (!jvmSignals.isEmpty()) {
            out.append("\n## Key JVM / Timeout Signals (Exact Original Line Numbers)\n");
            for (String sig : jvmSignals) {
                out.append("- ").append(sig).append('\n');
            }
        }

        if (exceptionBlocks.isEmpty() && threadStateCounts.isEmpty() && jvmSignals.isEmpty()) {
            out.append("\n## Head & Tail Excerpt (No JVM fault patterns detected)\n");
            int headEnd = Math.min(totalLines, 12);
            for (int k = 0; k < headEnd; k++) {
                out.append("L").append(k + 1).append(": ").append(trimLine(lines[k], 200)).append('\n');
            }
            if (totalLines > 24) {
                out.append("... [omitted L").append(headEnd + 1).append("-L").append(totalLines - 12).append("]\n");
                for (int k = totalLines - 12; k < totalLines; k++) {
                    out.append("L").append(k + 1).append(": ").append(trimLine(lines[k], 200)).append('\n');
                }
            }
        }

        if (cached) {
            out.append("\n## Verify Evidence On Demand\n");
            out.append("Use `").append(readChunkToolName)
                    .append("` (handle_id, start_line, limit) or `").append(searchToolName)
                    .append("` (handle_id, query) to inspect exact redacted lines without re-running the upstream tool.\n");
        } else {
            out.append("\n## Evidence Cache Notice\n");
            out.append("Full redacted output exceeded the configured cache_max_bytes limit and was NOT cached. ")
                    .append("On-demand chunk reading/searching is unavailable for this response.\n");
        }

        return new CompressionOutput(
                out.toString(),
                totalLines,
                hasBusinessStack,
                hasCausedByChain,
                hasJvmSignal,
                hasLockContention,
                insufficientEvidence
        );
    }

    private boolean isBusinessFrame(String clsMethod) {
        for (String prefix : businessPackagePrefixes) {
            if (clsMethod.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private boolean isFrameworkFrame(String clsMethod) {
        for (String prefix : FRAMEWORK_PREFIXES) {
            if (clsMethod.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private String trimLine(String line, int maxLen) {
        String cleaned = line.replace("\r", "");
        return cleaned.length() <= maxLen ? cleaned : cleaned.substring(0, maxLen) + "...";
    }
}
