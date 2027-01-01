package io.github.mcpshield.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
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
    private static final Pattern CAUSED_BY = Pattern.compile("^\\s*Caused by:\\s*(\\S.*)$");
    private static final Pattern OOM = Pattern.compile("\\bjava\\.lang\\.OutOfMemoryError:\\s*\\S");
    private static final Pattern GC_EVENT = Pattern.compile(
            "(?i)\\b(?:GC(?:\\(\\d+\\))?\\s+pause|Full GC|Pause (?:Young|Full|Remark|Cleanup|Mixed))\\b");
    private static final Pattern DURATION = Pattern.compile(
            "(?i)(?<![\\w.+-])(\\d{1,12}(?:\\.\\d{1,12})?)\\s*(ms|s|secs?)\\b");
    private static final int SPIKE_MS = 500;
    private static final int MAX_SPIKES = 8;
    private static final Pattern BEAN_FAILURE = Pattern.compile(
            "BeanCreationException|UnsatisfiedDependencyException|Error creating bean");
    private static final Pattern CONCRETE_CAUSE = Pattern.compile(
            "Caused by:\\s*(?:[\\w$]+\\.)*+(?!BeanCreationException\\b|UnsatisfiedDependencyException\\b)"
                    + "[\\w$]+(?:Exception|Error|Throwable)\\b");
    private static final Pattern TRUNCATED = Pattern.compile(
            "(?i)\\btruncated\\b|Caused by:\\s*$|^\\s*(?:\\.\\.\\.|…)\\s*$");
    private static final Pattern STACK_FRAME = Pattern.compile("^\\s*at\\s+([\\w.$]+)\\(([^)]*)\\)");
    private static final Pattern THREAD_STATE = Pattern.compile("java\\.lang\\.Thread\\.State:\\s*([A-Z_]+)");
    private static final Pattern LOCK_LINE = Pattern.compile("^\\s*-\\s*(waiting to lock|locked|parking to wait for)\\s+<([^>]+)>\\s*(.*)$");
    private static final Pattern DEADLOCK = Pattern.compile("Found (?:one|[1-9]\\d*) Java-level deadlocks?:");
    private static final Pattern THREAD_HEADER = Pattern.compile("^\\s*\"[^\"]+\"(?:\\s|:|$)");
    private static final Pattern MONITOR_WAIT = Pattern.compile(
            "^\\s*(?:-\\s*)?waiting to lock (?:<[^>]+>|monitor\\s+\\S+)");
    private static final Pattern DOWNSTREAM = Pattern.compile(
            "\\b(?:SocketTimeoutException|ConnectTimeoutException|TimeoutException|HttpServerErrorException)\\b"
                    + "|(?i:\\b(?:HTTP(?:/\\d(?:\\.\\d)?)?|status(?:Code)?)\\s*[:=]?\\s*50[234]\\b"
                    + "|\\b50[234]\\s+(?:Bad Gateway|Service Unavailable|Gateway Timeout)\\b)");
    private static final Pattern ENDPOINT = Pattern.compile(
            "(?i)\\b(?:https?://|(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\\s+/"
                    + "|(?:host|method|path|upstream|rpc)\\s*[:=])");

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

    // Scan independently of the generic stack/signal budgets. A cause may have no
    // following frame, or be buried inside a block skipped by the main loop.
    private static final class FaultEvidence {
        private record Pause(int index, double ms) {}

        final BitSet anchors = new BitSet();
        final BitSet pauses = new BitSet();
        final BitSet timedPauses = new BitSet();
        int spikeCount;
        boolean oom;
        boolean startup;
        boolean rootCause;
        boolean truncated;

        FaultEvidence(String[] lines) {
            // Keep the longest pauses, preferring earlier lines on equal durations.
            var longest = new PriorityQueue<>(Comparator.comparingDouble(Pause::ms)
                    .thenComparingInt(p -> -p.index()));
            boolean hintPending = false;
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i];
                truncated |= TRUNCATED.matcher(line).find();
                if (OOM.matcher(line).find()) {
                    oom = true;
                    anchors.set(i);
                }
                double ms = pauseMillis(line);
                if (ms >= 0) {
                    timedPauses.set(i);
                }
                if (ms > SPIKE_MS) {
                    spikeCount++;
                    longest.add(new Pause(i, ms));
                    if (longest.size() > MAX_SPIKES) {
                        longest.remove();
                    }
                }
                boolean bean = BEAN_FAILURE.matcher(line).find();
                if (bean || line.contains("APPLICATION FAILED TO START")) {
                    startup = true;
                    anchors.set(i);
                }
                if (!startup || line.isBlank()) {
                    continue;
                }
                String text = line.strip();
                boolean hint = text.startsWith("Description:") || text.startsWith("Action:");
                if (hint || hintPending) {
                    anchors.set(i);
                }
                hintPending = text.equals("Description:") || text.equals("Action:");
                if (line.contains("Caused by:")) {
                    anchors.set(i);
                    // Wrapper exceptions still need a concrete nested cause.
                    rootCause = CONCRETE_CAUSE.matcher(line).find();
                }
            }
            for (Pause pause : longest) {
                pauses.set(pause.index());
            }
        }

        private static double pauseMillis(String line) {
            Matcher event = GC_EVENT.matcher(line);
            if (!event.find()) {
                return -1;
            }
            // Start after the event name so an uptime prefix cannot count as the pause.
            Matcher duration = DURATION.matcher(line);
            if (!duration.find(event.end())) {
                return -1;
            }
            return Double.parseDouble(duration.group(1))
                    * ("ms".equalsIgnoreCase(duration.group(2)) ? 1 : 1000);
        }

        String stackLine(String[] lines, int index) {
            if (anchors.get(index)) {
                anchors.clear(index); // Already emitted in this stack, avoid duplicates.
                return lines[index];
            }
            return trimLine(lines[index], 240);
        }

        void appendTo(StringBuilder out, String[] lines) {
            if (!anchors.isEmpty()) {
                out.append("\n## ").append(oom && startup ? "OOM / Spring Boot" : oom ? "OOM" : "Spring Boot")
                        .append(" Failure Evidence\n");
                appendLines(out, lines, anchors);
            }
            if (!pauses.isEmpty()) {
                out.append("\n## GC Pause Spikes (> ").append(SPIKE_MS).append(" ms, longest ")
                        .append(pauses.cardinality()).append(" of ").append(spikeCount).append(")\n");
                // Preserve the entire record including before->after(total) and units.
                appendLines(out, lines, pauses);
            }
        }

        private static void appendLines(StringBuilder out, String[] lines, BitSet selected) {
            for (int i = selected.nextSetBit(0); i >= 0; i = selected.nextSetBit(i + 1)) {
                out.append("L").append(i + 1).append(": ").append(lines[i]).append('\n');
            }
        }
    }

    // Select independently of generic stack folding and signal limits. Keep both ends
    // of dense sections so the final nested cause survives a retry storm.
    private static final class Section {
        final BitSet lines = new BitSet();
        private static final int LIMIT = 24;

        void appendTo(StringBuilder out, String title, String[] source) {
            if (lines.isEmpty()) return;
            out.append("\n## ").append(title).append('\n');
            int count = lines.cardinality();
            int position = 0;
            for (int i = lines.nextSetBit(0); i >= 0; i = lines.nextSetBit(i + 1)) {
                if (++position > LIMIT / 2 && position <= count - LIMIT / 2) {
                    if (position == LIMIT / 2 + 1) out.append("... [omitted evidence]\n");
                    continue;
                }
                out.append("L").append(i + 1).append(": ").append(trimLine(source[i], 512)).append('\n');
            }
        }
    }

    private final class DumpEvidence {
        final Section blocked = new Section();
        final Section cycle = new Section();
        boolean business;
        boolean contention;
        boolean incomplete;

        DumpEvidence(String[] lines) {
            int header = -1;
            int frame = -1;
            boolean relevant = false;
            boolean inCycle = false;
            Set<String> waiters = new LinkedHashSet<>();
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i];
                if (DEADLOCK.matcher(line).find()) {
                    incomplete |= inCycle && waiters.size() < 2;
                    waiters.clear();
                    inCycle = true;
                    cycle.lines.set(i);
                    header = -1;
                    continue;
                }

                boolean newThread = THREAD_HEADER.matcher(line).find();
                boolean wait = MONITOR_WAIT.matcher(line).find();
                boolean detail = wait || line.stripLeading().startsWith("- locked <")
                        || line.contains("Thread.State: BLOCKED")
                        || (inCycle && line.contains("which is held by"));
                Matcher stack = STACK_FRAME.matcher(line);
                boolean stackFrame = stack.find();
                if (newThread) {
                    header = i;
                    frame = -1;
                    relevant = inCycle || line.contains("BLOCKED");
                } else if (header >= 0 && stackFrame && frame < 0 && isBusinessFrame(stack.group(1))) {
                    frame = i;
                } else if (!detail && !stackFrame && !line.isBlank() && !line.startsWith(" ")
                        && !line.startsWith("\t") && !line.startsWith("=")
                        && !line.startsWith("Java stack information")) {
                    // Do not associate subsequent log records with the last participant.
                    incomplete |= inCycle && waiters.size() < 2;
                    inCycle = false;
                    header = -1;
                    continue;
                }

                BitSet selected = inCycle ? cycle.lines : blocked.lines;
                if (wait) {
                    contention = true;
                    if (inCycle && header >= 0 && waiters.size() < 2) {
                        String name = lines[header].stripLeading();
                        waiters.add(name.substring(1, name.indexOf('"', 1)));
                    }
                }
                if (detail) {
                    relevant = true;
                    selected.set(i);
                }
                if (relevant && header >= 0) {
                    selected.set(header);
                    if (frame >= 0) {
                        business = true;
                        selected.set(frame);
                    }
                }
            }
            incomplete |= inCycle && waiters.size() < 2;
        }
    }

    private final class DownstreamEvidence {
        final Section chain = new Section();
        boolean cause;
        boolean business;
        boolean concrete;

        DownstreamEvidence(String[] lines) {
            final int context = 6;
            int lastSignal = -context - 1;
            var endpoints = new ArrayDeque<Integer>();
            boolean inStack = false;
            boolean keptFrame = false;
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i];
                boolean signal = DOWNSTREAM.matcher(line).find();
                boolean endpoint = ENDPOINT.matcher(line).find();
                while (!endpoints.isEmpty() && i - endpoints.getFirst() > context) {
                    endpoints.removeFirst();
                }
                if (endpoint) endpoints.addLast(i);
                if (signal) {
                    lastSignal = i;
                    endpoints.forEach(chain.lines::set);
                }
                boolean nested = CAUSED_BY.matcher(line).find();
                if (signal || (nested && (inStack || i - lastSignal <= context))) {
                    chain.lines.set(i);
                    cause |= nested;
                    if (nested) concrete = CONCRETE_CAUSE.matcher(line).find();
                    keptFrame = false;
                    inStack = true;
                } else if (endpoint && i - lastSignal <= context) {
                    chain.lines.set(i);
                } else if (inStack) {
                    Matcher stack = STACK_FRAME.matcher(line);
                    if (stack.find()) {
                        if (!keptFrame && isBusinessFrame(stack.group(1))) {
                            chain.lines.set(i);
                            keptFrame = true;
                            business = true;
                        }
                    } else if (!line.stripLeading().startsWith("... ")) {
                        inStack = false;
                    }
                }
            }
        }
    }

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
        FaultEvidence faults = new FaultEvidence(lines);
        DumpEvidence dump = new DumpEvidence(lines);
        DownstreamEvidence http = new DownstreamEvidence(lines);
        boolean downstream = !http.chain.lines.isEmpty();

        String firstTs = null;
        String lastTs = null;

        List<String> exceptionBlocks = new ArrayList<>();
        List<String> jvmSignals = new ArrayList<>();
        Map<String, Integer> threadStateCounts = new LinkedHashMap<>();
        Map<String, Integer> lockWaitCounts = new LinkedHashMap<>();
        Map<String, String> lockFirstLine = new LinkedHashMap<>();

        boolean hasBusinessStack = dump.business || http.business;
        boolean hasCausedByChain = faults.rootCause || http.cause;
        boolean hasJvmSignal = downstream || !dump.cycle.lines.isEmpty() || faults.oom || !faults.pauses.isEmpty();
        boolean hasLockContention = dump.contention;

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
                    lockWaitCounts.merge(key, 1, Integer::sum);
                    lockFirstLine.putIfAbsent(key, "L" + lineNo);
                } else if ("locked".equals(kind)) {
                    lockFirstLine.putIfAbsent(key, "L" + lineNo);
                }
            }

            if (http.chain.lines.get(i) || dump.cycle.lines.get(i)) {
                i++;
                continue;
            }

            // Detect exception/stack block starting here
            boolean looksLikeStackStart = (EXCEPTION_HEADER.matcher(line).find() || CAUSED_BY.matcher(line).find())
                    && (i + 1 < totalLines && (STACK_FRAME.matcher(lines[i + 1]).find() || CAUSED_BY.matcher(lines[i + 1]).find()));

            if (looksLikeStackStart && exceptionBlocks.size() < 8) {
                StringBuilder block = new StringBuilder();
                int blockStart = lineNo;
                block.append("L").append(lineNo).append(": ").append(faults.stackLine(lines, i));
                int j = i + 1;
                int nonBizKeptInCause = 0;
                int foldedFramework = 0;
                int foldedStart = -1;

                while (j < totalLines && !http.chain.lines.get(j)) {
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
                        block.append("\nL").append(nextNo).append(": ").append(faults.stackLine(lines, j));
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
            if (!faults.anchors.get(i) && !faults.timedPauses.get(i) && JVM_SIGNAL.matcher(line).find()) {
                hasJvmSignal = true;
                if (jvmSignals.size() < 20) {
                    jvmSignals.add("L" + lineNo + ": " + trimLine(line, 240));
                }
            }
            i++;
        }

        // Also check if business stack frames appear in thread dumps (even without Exception header)
        List<String> threadDumpBizAnchors = new ArrayList<>();
        if (!threadStateCounts.isEmpty() && dump.blocked.lines.isEmpty() && dump.cycle.lines.isEmpty()) {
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

        boolean insufficientEvidence = faults.truncated || dump.incomplete || (faults.startup && !faults.rootCause && !faults.oom)
                || (downstream && !http.concrete && !http.business && !faults.oom && exceptionBlocks.isEmpty())
                || (!faults.oom && !http.business && !hasCausedByChain && !hasLockContention && exceptionBlocks.isEmpty());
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
            out.append("\nINSUFFICIENT_EVIDENCE_WARNING: Evidence is incomplete or lacks a clear cause. ")
                    .append("Do NOT infer a memory leak, GC bug, or root cause from a generic symptom or idle threads alone; ")
                    .append("verify raw lines or report insufficient evidence.\n");
        }

        faults.appendTo(out, lines);
        dump.cycle.appendTo(out, "Java-level Deadlock Evidence", lines);
        dump.blocked.appendTo(out, "Blocked Threads and Locks", lines);
        if (!exceptionBlocks.isEmpty()) {
            out.append("\n## Exception & Caused-By Chains (Exact Original Line Numbers)\n");
            for (int idx = 0; idx < exceptionBlocks.size(); idx++) {
                out.append("--- Chain #").append(idx + 1).append(" ---\n")
                        .append(exceptionBlocks.get(idx)).append('\n');
            }
        }

        http.chain.appendTo(out, "Downstream HTTP / RPC Failures", lines);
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
                                .append(trimLine(e.getKey(), 240)).append('\n'));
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

        if (exceptionBlocks.isEmpty() && threadStateCounts.isEmpty() && jvmSignals.isEmpty()
                && !downstream && dump.blocked.lines.isEmpty() && dump.cycle.lines.isEmpty()
                && faults.anchors.isEmpty() && faults.pauses.isEmpty()) {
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

    private static String trimLine(String line, int maxLen) {
        String cleaned = line.replace("\r", "");
        return cleaned.length() <= maxLen ? cleaned : cleaned.substring(0, maxLen) + "...";
    }
}
