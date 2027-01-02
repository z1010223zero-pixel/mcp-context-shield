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
 * Operates strictly on ALREADY-REDACTED text, preserves exact 1-indexed original line numbers,
 * enforces an explicit UTF-8 total summary budget, attributes startup failures conservatively
 * within event/causal-chain boundaries, and parses GC pause durations only for determinable formats.
 */
public final class JvmLogCompressor {

    public static final int DEFAULT_MAX_SUMMARY_BYTES = 8192;
    public static final int MIN_SUMMARY_BYTES = 512;

    private static final int MAX_ANCHOR_ENTRIES = 24;
    private static final int MAX_ANCHOR_LINE_BYTES = 512;
    private static final int MAX_UNKNOWN_GC_SHOWN = 4;

    public record CompressionOutput(
            String summaryText,
            int totalLines,
            boolean hasBusinessStack,
            boolean hasCausedByChain,
            boolean hasJvmSignal,
            boolean hasLockContention,
            boolean insufficientEvidence
    ) {}

    private static final String RECORD_TIME = "\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}"
            + "(?:[.,]\\d{1,6})?(?:Z|[+-]\\d{2}:?\\d{2})?"
            + "|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \\d{1,2}, \\d{4} \\d{1,2}:\\d{2}:\\d{2} [AP]M";
    private static final Pattern TIMESTAMP_PATTERN = Pattern.compile("(" + RECORD_TIME + ")");
    private static final Pattern NEW_LOG_RECORD_HEADER = Pattern.compile(
            "^\\s*(?:" + RECORD_TIME + "|\\[\\d+(?:\\.\\d+)?s?\\]\\[)"
    );
    private static final Pattern DISPLAY_CONTROLS = Pattern.compile(
            "(?:\\x1b\\[|\\x9b)[0-?]*[ -/]*[@-~]|[\\x00-\\x08\\x0e-\\x1f\\x7f-\\x84\\x86-\\x9f]");
    private static final Pattern EXCEPTION_HEADER = Pattern.compile(
            "(?i)(?:Exception|Error|Throwable)(?:\\s*[:\\]]|\\s*$)"
    );
    private static final Pattern CAUSED_BY = Pattern.compile("^\\s*Caused by:\\s*(\\S.*)$");
    private static final Pattern SUPPRESSED = Pattern.compile("^\\s*Suppressed:\\s*(\\S.*)$");
    private static final Pattern OOM = Pattern.compile("\\bjava\\.lang\\.OutOfMemoryError:\\s*\\S");

    // GC pause formats (CS-013): parse total event duration only for determinable HotSpot formats.
    private static final Pattern GC_EVENT = Pattern.compile(
            "(?i)\\b(?:GC(?:\\(\\d+\\))?\\s+pause|Full GC|Pause (?:Young|Full|Remark|Cleanup|Mixed))\\b");
    private static final Pattern LEGACY_GC_OPEN = Pattern.compile(
            "(?i)\\[(?:Full GC|GC(?:\\s+pause|\\s*\\([^)]*\\)))");
    private static final Pattern LEGACY_OUTER_DURATION = Pattern.compile(
            "(?i),\\s*(\\d{1,12}(?:\\.\\d{1,12})?)\\s*(ms|s|secs?)\\s*$");
    private static final Pattern UNIFIED_GC_EVENT = Pattern.compile(
            "(?i)\\bGC\\((\\d+)\\)\\s+Pause\\s+(?:Young|Full|Remark|Cleanup|Mixed)\\b");
    private static final Pattern UNIFIED_GC_START_TAG = Pattern.compile(
            "(?i)\\[[^\\[\\]]*\\bgc,start\\b[^\\[\\]]*\\]");
    private static final Pattern UNIFIED_TAIL_DURATION = Pattern.compile(
            "(?i)(?:^|\\s)(\\d{1,12}(?:\\.\\d{1,12})?)\\s*(ms|s|secs?)\\s*$");
    private static final Pattern DURATION = Pattern.compile(
            "(?i)(?<![\\w.+-])(\\d{1,12}(?:\\.\\d{1,12})?)\\s*(ms|s|secs?)\\b");

    private static final int SPIKE_MS = 500;
    private static final int MAX_SPIKES = 8;

    private static final Pattern BEAN_FAILURE = Pattern.compile(
            "BeanCreationException|UnsatisfiedDependencyException|Error creating bean");
    private static final Pattern CONCRETE_CAUSE = Pattern.compile(
            "Caused by:\\s*(?:[\\w$]+\\.)*+(?!BeanCreationException\\b|UnsatisfiedDependencyException\\b)"
                    + "[\\w$]+(?:Exception|Error|Throwable)\\b");
    // CS-012: match structural/explicit truncation markers only, never exception message prose like "Data truncated for column".
    private static final Pattern TRUNCATED = Pattern.compile(
            "(?i)^\\s*\\[(?:[^\\]]*\\b)?truncated(?:\\b[^\\]]*)?\\]\\s*$"
                    + "|(?i)\\[\\s*(?:\\.\\.\\.\\s*)?truncated\\s*\\]"
                    + "|(?i)^\\s*(?:\\.\\.\\.|…)\\s*+(?:truncated|omitted|cut\\s+off)?\\s*$"
                    + "|(?i)^\\s*(?:log|output|stack(?:\\s*trace)?|trace|excerpt|response)\\s+(?:was\\s+)?truncated\\b"
                    + "|Caused by:\\s*$"
    );
    private static final Pattern STACK_FRAME = Pattern.compile(
            "^\\s*at\\s+(?:[\\w.]+(?:@[\\w.+-]+)?/)?([\\w.$]+)\\(([^)]*)\\)");
    private static final Pattern THREAD_STATE = Pattern.compile("java\\.lang\\.Thread\\.State:\\s*([A-Z_]+)");
    private static final Pattern LOCK_LINE = Pattern.compile("^\\s*-\\s*(waiting to lock|locked|parking to wait for)\\s+<([^>]+)>\\s*(.*)$");
    private static final Pattern DEADLOCK = Pattern.compile("Found (?:one|[1-9]\\d*) Java-level deadlocks?:");
    private static final Pattern THREAD_HEADER = Pattern.compile("^\\s*\"[^\"]+\"(?:\\s|:|$)");
    private static final Pattern MONITOR_WAIT = Pattern.compile(
            "^\\s*(?:-\\s*)?waiting to lock (?:<[^>]+>|monitor\\s+\\S+)");
    private static final Pattern DOWNSTREAM = Pattern.compile(
            "\\b(?:SocketTimeoutException|ConnectTimeoutException|TimeoutException|HttpServerErrorException)\\b"
                    + "|(?i:\\b(?:HTTP(?:/\\d(?:\\.\\d)?)?|status(?:Code)?)\\s*+(?:[:=]\\s*+)?50[234]\\b"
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
            "java.lang.reflect.",
            "sun.reflect.",
            "jakarta.servlet."
    );

    private final List<String> businessPackagePrefixes;
    private final int maxSummaryBytes;

    record GcPauseParse(double ms, String sourceFormat, boolean matchedEvent, boolean startEvent, String gcId) {}

    private record ExceptionBlock(String fullText, String compactCauseText, List<AnchorGroup> singletonAnchors) {}

    private static final class AnchorGroup {
        final String content;
        final int firstIndex;
        int lastIndex;
        int count;
        int priority;
        boolean emittedInStack;

        AnchorGroup(String content, int firstIndex, int priority) {
            this.content = content;
            this.firstIndex = firstIndex;
            this.lastIndex = firstIndex;
            this.count = 1;
            this.priority = priority;
        }

        void recordOccurrence(int index, int p) {
            // One source line can match multiple rules (e.g. a Spring cause that is also an OOM).
            if (index != lastIndex) {
                lastIndex = index;
                count++;
            }
            if (p > this.priority) {
                this.priority = p;
            }
        }
    }

    // Scan independently of the generic stack/signal budgets. A cause may have no
    // following frame, or be buried inside a block skipped by the main loop.
    private static final class FaultEvidence {
        private record Pause(int index, double ms, String sourceFormat) {}

        final BitSet anchors = new BitSet();
        final Map<String, AnchorGroup> anchorGroups = new LinkedHashMap<>();
        final Map<Integer, AnchorGroup> firstIndexToGroup = new LinkedHashMap<>();
        final BitSet pauses = new BitSet();
        final Map<Integer, String> pauseSourceByIndex = new LinkedHashMap<>();
        final BitSet timedPauses = new BitSet();
        final List<Integer> unknownGcIndices = new ArrayList<>();
        final List<Integer> unclosedGcStartIndices = new ArrayList<>();
        int spikeCount;
        int unknownDurationGcCount;
        int incompleteGcStartCount;
        boolean oom;
        boolean startup;
        boolean hasStartupConcreteCause;
        int startupEventCount;
        int unresolvedStartupEventCount;
        boolean truncated;

        FaultEvidence(String[] lines) {
            // Keep the longest pauses, preferring earlier lines on equal durations.
            var longest = new PriorityQueue<>(Comparator.comparingDouble(Pause::ms)
                    .thenComparingInt(p -> -p.index()));

            Map<String, Integer> pendingGcStartLineById = new LinkedHashMap<>();

            boolean inStartupChain = false;
            boolean inFailureBanner = false;
            boolean currentStartupHasConcreteCause = false;
            boolean hintPending = false;

            for (int i = 0; i < lines.length; i++) {
                String line = lines[i];
                String cleaned = line.replace("\r", "");
                String stripped = cleaned.strip();

                if (TRUNCATED.matcher(cleaned).find()) {
                    truncated = true;
                }

                boolean isOom = OOM.matcher(cleaned).find();
                boolean isCausedBy = CAUSED_BY.matcher(cleaned).find();
                boolean isBannerStart = cleaned.contains("APPLICATION FAILED TO START");
                boolean isTopLevelBeanFailure = !isCausedBy && BEAN_FAILURE.matcher(cleaned).find();
                boolean isHint = stripped.startsWith("Description:") || stripped.startsWith("Action:");
                boolean isBannerSeparator = !stripped.isEmpty() && stripped.chars().allMatch(c -> c == '*');
                boolean isStackOrContinuation = STACK_FRAME.matcher(cleaned).find()
                        || isCausedBy
                        || SUPPRESSED.matcher(cleaned).find()
                        || (stripped.startsWith("... ") && stripped.endsWith("more"))
                        || (stripped.startsWith("... ") && stripped.contains("common frames omitted"));
                boolean isNewRecord = NEW_LOG_RECORD_HEADER.matcher(cleaned).find();

                if (isOom) {
                    oom = true;
                    addAnchor(i, cleaned, 3);
                }

                GcPauseParse gc = parseGcPause(cleaned);
                if (gc.matchedEvent()) {
                    timedPauses.set(i);
                    if (gc.startEvent()) {
                        if (gc.gcId() != null) {
                            Integer prevStart = pendingGcStartLineById.put(gc.gcId(), i);
                            if (prevStart != null) {
                                unclosedGcStartIndices.add(prevStart);
                            }
                        } else {
                            unclosedGcStartIndices.add(i);
                        }
                    } else {
                        if (gc.gcId() != null) {
                            pendingGcStartLineById.remove(gc.gcId());
                        }
                        if (gc.ms() >= 0) {
                            if (gc.ms() > SPIKE_MS) {
                                spikeCount++;
                                longest.add(new Pause(i, gc.ms(), gc.sourceFormat()));
                                if (longest.size() > MAX_SPIKES) {
                                    longest.remove();
                                }
                            }
                        } else {
                            unknownDurationGcCount++;
                            if (unknownGcIndices.size() < MAX_UNKNOWN_GC_SHOWN) {
                                unknownGcIndices.add(i);
                            }
                        }
                    }
                }

                // Close an active startup chain conservatively on event/causal-chain boundary.
                if (inStartupChain) {
                    if (cleaned.isBlank()) {
                        if (!inFailureBanner) {
                            if (!currentStartupHasConcreteCause) {
                                unresolvedStartupEventCount++;
                            }
                            inStartupChain = false;
                            currentStartupHasConcreteCause = false;
                            hintPending = false;
                        }
                    } else if (isNewRecord) {
                        if (!currentStartupHasConcreteCause) {
                            unresolvedStartupEventCount++;
                        }
                        inStartupChain = false;
                        inFailureBanner = false;
                        currentStartupHasConcreteCause = false;
                        hintPending = false;
                    } else if (!inFailureBanner && !isStackOrContinuation && !isBannerStart
                            && !isTopLevelBeanFailure && !isHint && !hintPending && !isOom) {
                        if (!currentStartupHasConcreteCause) {
                            unresolvedStartupEventCount++;
                        }
                        inStartupChain = false;
                        currentStartupHasConcreteCause = false;
                        hintPending = false;
                    }
                }

                if (isBannerStart) {
                    if (!inStartupChain) {
                        startup = true;
                        startupEventCount++;
                        inStartupChain = true;
                        currentStartupHasConcreteCause = false;
                    }
                    inFailureBanner = true;
                    addAnchor(i, cleaned, 2);
                } else if (isTopLevelBeanFailure) {
                    if (!inStartupChain) {
                        startup = true;
                        startupEventCount++;
                        inStartupChain = true;
                        currentStartupHasConcreteCause = false;
                    }
                    addAnchor(i, cleaned, 2);
                }

                if (!inStartupChain || cleaned.isBlank()) {
                    continue;
                }

                if (isOom) {
                    currentStartupHasConcreteCause = true;
                    hasStartupConcreteCause = true;
                }

                if (isBannerSeparator) {
                    continue;
                }

                if (isHint || hintPending) {
                    addAnchor(i, cleaned, 1);
                }
                hintPending = stripped.equals("Description:") || stripped.equals("Action:");

                if (isCausedBy) {
                    if (CONCRETE_CAUSE.matcher(cleaned).find()) {
                        currentStartupHasConcreteCause = true;
                        hasStartupConcreteCause = true;
                        addAnchor(i, cleaned, 3);
                    } else {
                        addAnchor(i, cleaned, 1);
                    }
                }
            }

            if (inStartupChain && !currentStartupHasConcreteCause) {
                unresolvedStartupEventCount++;
            }

            if (!pendingGcStartLineById.isEmpty()) {
                unclosedGcStartIndices.addAll(pendingGcStartLineById.values());
            }
            incompleteGcStartCount = unclosedGcStartIndices.size();

            for (Pause pause : longest) {
                pauses.set(pause.index());
                pauseSourceByIndex.put(pause.index(), pause.sourceFormat());
            }
        }

        private void addAnchor(int index, String cleanedContent, int priority) {
            anchors.set(index);
            AnchorGroup existing = anchorGroups.get(cleanedContent);
            if (existing == null) {
                AnchorGroup group = new AnchorGroup(cleanedContent, index, priority);
                anchorGroups.put(cleanedContent, group);
                firstIndexToGroup.put(index, group);
            } else {
                existing.recordOccurrence(index, priority);
            }
        }

        String stackLine(String[] lines, int index, List<AnchorGroup> blockAnchors) {
            AnchorGroup group = firstIndexToGroup.get(index);
            if (group != null && group.count == 1) {
                if (blockAnchors != null) {
                    blockAnchors.add(group);
                }
            }
            if (anchors.get(index)) {
                return trimAnchor(lines[index], MAX_ANCHOR_LINE_BYTES);
            }
            return trimUtf8(lines[index], 240);
        }

        String topPriorityAnchorLine(int maxBytes) {
            AnchorGroup best = null;
            for (AnchorGroup g : anchorGroups.values()) {
                if (best == null || g.priority > best.priority
                        || (g.priority == best.priority && g.firstIndex < best.firstIndex)) {
                    best = g;
                }
            }
            if (best == null || maxBytes < 24) {
                return "";
            }
            String formatted = formatAnchorGroup(best);
            if (utf8Length(formatted) <= maxBytes) {
                return formatted;
            }
            String prefix = "L" + (best.firstIndex + 1) + ": ";
            int avail = maxBytes - utf8Length(prefix) - 1;
            if (avail < 16) {
                return "";
            }
            return prefix + trimAnchor(best.content, avail) + "\n";
        }

        boolean hasUnemittedAnchors() {
            for (AnchorGroup g : anchorGroups.values()) {
                if (!g.emittedInStack) {
                    return true;
                }
            }
            return false;
        }

        String renderFailureEvidenceSection(int maxBytes) {
            List<AnchorGroup> pending = new ArrayList<>();
            for (AnchorGroup g : anchorGroups.values()) {
                if (!g.emittedInStack) {
                    pending.add(g);
                }
            }
            if (pending.isEmpty()) {
                return "";
            }
            String header = "\n## " + (oom && startup ? "OOM / Spring Boot" : oom ? "OOM" : "Spring Boot")
                    + " Failure Evidence\n";
            if (utf8Length(header) >= maxBytes) {
                return "";
            }

            // Select highest-priority anchors first, breaking ties by earlier line number.
            List<AnchorGroup> ranked = new ArrayList<>(pending);
            ranked.sort(Comparator.comparingInt((AnchorGroup g) -> -g.priority)
                    .thenComparingInt(g -> g.firstIndex));

            List<AnchorGroup> selected = new ArrayList<>();
            int limit = Math.min(MAX_ANCHOR_ENTRIES, ranked.size());
            for (int i = 0; i < limit; i++) {
                selected.add(ranked.get(i));
            }
            // Present selected anchors in source line order.
            selected.sort(Comparator.comparingInt(g -> g.firstIndex));

            int omittedGroups = ranked.size() - selected.size();
            int omittedLines = 0;
            for (int i = limit; i < ranked.size(); i++) {
                omittedLines += ranked.get(i).count;
            }

            StringBuilder sb = new StringBuilder(header);
            int usedBytes = utf8Length(header);
            int reserveForNotice = 110;
            int emittedCount = 0;

            for (int idx = 0; idx < selected.size(); idx++) {
                AnchorGroup g = selected.get(idx);
                String formatted = formatAnchorGroup(g);
                int lineBytes = utf8Length(formatted);
                int remainingGroupsAfterThis = (selected.size() - idx - 1) + omittedGroups;
                int reserve = remainingGroupsAfterThis > 0 ? reserveForNotice : 0;
                if (usedBytes + lineBytes + reserve > maxBytes) {
                    for (int rest = idx; rest < selected.size(); rest++) {
                        omittedGroups++;
                        omittedLines += selected.get(rest).count;
                    }
                    break;
                }
                sb.append(formatted);
                usedBytes += lineBytes;
                emittedCount++;
            }

            boolean noticeAppended = false;
            if (omittedGroups > 0) {
                String notice = "... [omitted " + omittedGroups + " additional anchor group(s), "
                        + omittedLines + " line(s) due to summary budget]\n";
                if (usedBytes + utf8Length(notice) <= maxBytes) {
                    sb.append(notice);
                    noticeAppended = true;
                }
            }
            return emittedCount > 0 || noticeAppended ? sb.toString() : "";
        }

        private static String trimAnchor(String line, int maxBytes) {
            String clipped = trimUtf8(line, maxBytes);
            // A long log prefix can hide the very OOM that promoted this line.
            if (clipped.length() < line.length() && !OOM.matcher(clipped).find()) {
                Matcher oom = OOM.matcher(line);
                if (oom.find() && oom.start() > 0) {
                    return "... " + trimUtf8(line.substring(oom.start()), maxBytes - 4);
                }
            }
            return clipped;
        }

        private static String formatAnchorGroup(AnchorGroup g) {
            String trimmed = trimAnchor(g.content, MAX_ANCHOR_LINE_BYTES);
            if (g.count == 1) {
                return "L" + (g.firstIndex + 1) + ": " + trimmed + "\n";
            }
            return "L" + (g.firstIndex + 1) + ": " + trimmed
                    + " [repeated x" + g.count + ", last L" + (g.lastIndex + 1) + "]\n";
        }

        String renderGcSection(String[] lines, int maxBytes) {
            if (pauses.isEmpty() && unknownDurationGcCount == 0 && incompleteGcStartCount == 0) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            int usedBytes = 0;

            if (!pauses.isEmpty()) {
                Map<String, Integer> sourceCounts = new LinkedHashMap<>();
                for (int i = pauses.nextSetBit(0); i >= 0; i = pauses.nextSetBit(i + 1)) {
                    String src = pauseSourceByIndex.getOrDefault(i, "unknown");
                    sourceCounts.merge(src, 1, Integer::sum);
                }
                StringBuilder srcDesc = new StringBuilder();
                for (Map.Entry<String, Integer> e : sourceCounts.entrySet()) {
                    if (!srcDesc.isEmpty()) {
                        srcDesc.append(", ");
                    }
                    srcDesc.append(e.getKey()).append('=').append(e.getValue());
                }
                String header = "\n## GC Pause Spikes (> " + SPIKE_MS + " ms, longest "
                        + pauses.cardinality() + " of " + spikeCount
                        + "; duration_source: " + srcDesc + ")\n";
                if (utf8Length(header) < maxBytes) {
                    StringBuilder part = new StringBuilder(header);
                    int partBytes = utf8Length(header);
                    int emittedPauses = 0;
                    int omittedPauses = 0;
                    int reserve = 80;
                    for (int i = pauses.nextSetBit(0); i >= 0; i = pauses.nextSetBit(i + 1)) {
                        String entry = "L" + (i + 1) + ": " + trimUtf8(lines[i], MAX_ANCHOR_LINE_BYTES) + "\n";
                        int entryBytes = utf8Length(entry);
                        boolean more = pauses.nextSetBit(i + 1) >= 0;
                        if (usedBytes + partBytes + entryBytes + (more ? reserve : 0) > maxBytes) {
                            omittedPauses++;
                            while ((i = pauses.nextSetBit(i + 1)) >= 0) {
                                omittedPauses++;
                            }
                            break;
                        }
                        part.append(entry);
                        partBytes += entryBytes;
                        emittedPauses++;
                    }
                    boolean noticeAppended = false;
                    if (omittedPauses > 0) {
                        String notice = "... [omitted " + omittedPauses + " GC spike line(s) due to summary budget]\n";
                        if (usedBytes + partBytes + utf8Length(notice) <= maxBytes) {
                            part.append(notice);
                            partBytes += utf8Length(notice);
                            noticeAppended = true;
                        }
                    }
                    if (emittedPauses > 0 || noticeAppended) {
                        sb.append(part);
                        usedBytes += partBytes;
                    }
                }
            }

            if (unknownDurationGcCount > 0) {
                String unknownHeader = "\n## GC Events With Indeterminate Duration (duration=unknown, count="
                        + unknownDurationGcCount + ")\n";
                if (usedBytes + utf8Length(unknownHeader) < maxBytes) {
                    StringBuilder part = new StringBuilder(unknownHeader);
                    int partBytes = utf8Length(unknownHeader);
                    int emitted = 0;
                    for (int idx : unknownGcIndices) {
                        String entry = "L" + (idx + 1) + ": " + trimUtf8(lines[idx], MAX_ANCHOR_LINE_BYTES) + "\n";
                        if (usedBytes + partBytes + utf8Length(entry) > maxBytes) {
                            break;
                        }
                        part.append(entry);
                        partBytes += utf8Length(entry);
                        emitted++;
                    }
                    if (emitted > 0) {
                        sb.append(part);
                        usedBytes += partBytes;
                    }
                }
            }

            if (incompleteGcStartCount > 0) {
                String unclosedHeader = "\n## Unclosed GC Start Events (missing_end, count="
                        + incompleteGcStartCount + ")\n";
                if (usedBytes + utf8Length(unclosedHeader) < maxBytes) {
                    StringBuilder part = new StringBuilder(unclosedHeader);
                    int partBytes = utf8Length(unclosedHeader);
                    int emitted = 0;
                    int shown = Math.min(MAX_UNKNOWN_GC_SHOWN, unclosedGcStartIndices.size());
                    for (int k = 0; k < shown; k++) {
                        int idx = unclosedGcStartIndices.get(k);
                        String entry = "L" + (idx + 1) + ": " + trimUtf8(lines[idx], MAX_ANCHOR_LINE_BYTES) + "\n";
                        if (usedBytes + partBytes + utf8Length(entry) > maxBytes) {
                            break;
                        }
                        part.append(entry);
                        partBytes += utf8Length(entry);
                        emitted++;
                    }
                    if (emitted > 0) {
                        sb.append(part);
                        usedBytes += partBytes;
                    }
                }
            }

            return sb.toString();
        }
    }

    // Select independently of generic stack folding and signal limits. Keep both ends
    // of dense sections so the final nested cause survives a retry storm.
    private static final class Section {
        final BitSet lines = new BitSet();
        String render(String title, String[] source, int budget) {
            if (lines.isEmpty()) return "";
            String header = "\n## " + title + "\n";
            int used = utf8Length(header);
            if (used >= budget) return "";

            int count = lines.cardinality();
            List<String> entries = new ArrayList<>();
            int position = 0;
            for (int i = lines.nextSetBit(0); i >= 0; i = lines.nextSetBit(i + 1)) {
                if (++position > MAX_ANCHOR_ENTRIES / 2 && position <= count - MAX_ANCHOR_ENTRIES / 2) {
                    continue;
                }
                String entry = "L" + (i + 1) + ": " + trimUtf8(source[i], MAX_ANCHOR_LINE_BYTES) + "\n";
                entries.add(entry);
                used += utf8Length(entry);
            }

            // Drop middle entries first, retaining the original order and the late cause.
            String notice = "... [omitted evidence]\n";
            int noticeBytes = utf8Length(notice);
            while (!entries.isEmpty() && used + (entries.size() < count ? noticeBytes : 0) > budget) {
                used -= utf8Length(entries.remove(entries.size() / 2));
            }
            if (entries.size() < count) {
                if (used + noticeBytes > budget) return "";
                entries.add((entries.size() + 1) / 2, notice);
            }
            return header + String.join("", entries);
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
                // A held monitor alone does not make an idle worker blocked.
                boolean detail = wait || ((inCycle || (header >= 0 && relevant))
                        && line.stripLeading().startsWith("- locked <"))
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
        int unresolvedEventCount;

        DownstreamEvidence(String[] lines) {
            final int context = 6;
            int lastSignal = -context - 1;
            var endpoints = new ArrayDeque<Integer>();
            boolean inDownstreamEvent = false;
            boolean currentEventResolved = false;
            boolean inStack = false;
            boolean keptFrame = false;
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i];
                boolean isNewRecord = NEW_LOG_RECORD_HEADER.matcher(line).find();
                boolean signal = DOWNSTREAM.matcher(line).find();
                boolean endpoint = ENDPOINT.matcher(line).find();
                boolean nested = CAUSED_BY.matcher(line).find();

                // CS-014: Close prior downstream event on any new timestamped log record so unrelated
                // subsequent exceptions cannot resolve an earlier isolated gateway/timeout symptom.
                if (isNewRecord) {
                    if (inDownstreamEvent && !currentEventResolved) {
                        unresolvedEventCount++;
                    }
                    inDownstreamEvent = false;
                    currentEventResolved = false;
                    inStack = false;
                    keptFrame = false;
                    if (!signal) {
                        lastSignal = -context - 1;
                    }
                }

                while (!endpoints.isEmpty() && i - endpoints.getFirst() > context) {
                    endpoints.removeFirst();
                }
                if (endpoint) endpoints.addLast(i);
                boolean continuation = nested && inDownstreamEvent && (inStack || i - lastSignal <= context);
                if (continuation || signal) {
                    if (!continuation) {
                        if (!inDownstreamEvent) {
                            inDownstreamEvent = true;
                            currentEventResolved = false;
                        }
                        endpoints.forEach(chain.lines::set);
                    }
                    if (signal) {
                        lastSignal = i;
                    }
                    // A Caused by line can itself be the first downstream signal.
                    if (nested) {
                        cause = true;
                        if (CONCRETE_CAUSE.matcher(line).find()) {
                            concrete = true;
                            currentEventResolved = true;
                        }
                    }
                    chain.lines.set(i);
                    keptFrame = false;
                    inStack = true;
                } else if (endpoint && inDownstreamEvent && i - lastSignal <= context) {
                    chain.lines.set(i);
                } else if (inStack && inDownstreamEvent) {
                    Matcher stack = STACK_FRAME.matcher(line);
                    if (stack.find()) {
                        if (!keptFrame && isBusinessFrame(stack.group(1))) {
                            chain.lines.set(i);
                            keptFrame = true;
                            business = true;
                            currentEventResolved = true;
                        }
                    } else if (!line.stripLeading().startsWith("... ")) {
                        inStack = false;
                    }
                }
            }
            if (inDownstreamEvent && !currentEventResolved) {
                unresolvedEventCount++;
            }
        }
    }

    /**
     * Format-aware GC pause duration parser (CS-013).
     * Parses total event pause duration ONLY for determinable HotSpot formats:
     * 1) Legacy bracketed GC records (`[GC ... , 0.555 secs]` / `[Full GC ... [CMS: ..., 0.12s] ..., 0.780 secs]`):
     *    extracts ONLY the outer bracket's top-level trailing duration, ignoring nested subphase brackets.
     * 2) Unified logging GC pause records (`GC(3) Pause Young ... 500.001ms`):
     *    requires no nested `[...]` sub-blocks after the event name and exactly one duration token at end-of-line.
     * Returns ms = -1 with sourceFormat = "unknown" when a GC event line has an indeterminate format.
     */
    static GcPauseParse parseGcPause(String line) {
        if (line == null || line.isEmpty()) {
            return new GcPauseParse(-1, "none", false, false, null);
        }

        Matcher legacy = LEGACY_GC_OPEN.matcher(line);
        if (legacy.find()) {
            int openIdx = legacy.start();
            int depth = 0;
            StringBuilder outerContent = new StringBuilder();
            boolean closed = false;
            for (int i = openIdx; i < line.length(); i++) {
                char c = line.charAt(i);
                if (c == '[') {
                    depth++;
                } else if (c == ']') {
                    depth--;
                    if (depth == 0) {
                        closed = true;
                        break;
                    }
                } else if (depth == 1) {
                    outerContent.append(c);
                }
            }
            if (!closed) {
                return new GcPauseParse(-1, "unknown", true, false, null);
            }
            Matcher outerDur = LEGACY_OUTER_DURATION.matcher(outerContent.toString());
            if (!outerDur.find()) {
                return new GcPauseParse(-1, "unknown", true, false, null);
            }
            return new GcPauseParse(toMillis(outerDur.group(1), outerDur.group(2)), "legacy-outer", true, false, null);
        }

        Matcher unified = UNIFIED_GC_EVENT.matcher(line);
        if (unified.find()) {
            String gcId = unified.group(1);
            String tail = line.substring(unified.end());
            if (tail.indexOf('[') >= 0 || tail.indexOf(']') >= 0) {
                return new GcPauseParse(-1, "unknown", true, false, gcId);
            }
            Matcher allDurations = DURATION.matcher(tail);
            int count = 0;
            while (allDurations.find()) {
                count++;
                if (count > 1) {
                    return new GcPauseParse(-1, "unknown", true, false, gcId);
                }
            }
            if (count == 0 && UNIFIED_GC_START_TAG.matcher(line).find()) {
                return new GcPauseParse(-1, "unified-start", true, true, gcId);
            }
            if (count != 1) {
                return new GcPauseParse(-1, "unknown", true, false, gcId);
            }
            Matcher endDur = UNIFIED_TAIL_DURATION.matcher(tail);
            if (!endDur.find()) {
                return new GcPauseParse(-1, "unknown", true, false, gcId);
            }
            return new GcPauseParse(toMillis(endDur.group(1), endDur.group(2)), "unified-tail", true, false, gcId);
        }

        if (GC_EVENT.matcher(line).find()) {
            return new GcPauseParse(-1, "unknown", true, false, null);
        }
        return new GcPauseParse(-1, "none", false, false, null);
    }

    private static double toMillis(String value, String unit) {
        return Double.parseDouble(value) * ("ms".equalsIgnoreCase(unit) ? 1.0 : 1000.0);
    }

    public JvmLogCompressor(List<String> businessPackagePrefixes) {
        this(businessPackagePrefixes, DEFAULT_MAX_SUMMARY_BYTES);
    }

    public JvmLogCompressor(List<String> businessPackagePrefixes, int maxSummaryBytes) {
        this.businessPackagePrefixes = businessPackagePrefixes == null ? List.of() : List.copyOf(businessPackagePrefixes);
        this.maxSummaryBytes = Math.max(MIN_SUMMARY_BYTES, maxSummaryBytes);
    }

    public int maxSummaryBytes() {
        return maxSummaryBytes;
    }

    public CompressionOutput compress(
            String redactedText,
            String handleId,
            int redactionsApplied,
            String readChunkToolName,
            String searchToolName
    ) {
        return compress(redactedText, handleId, redactionsApplied, readChunkToolName, searchToolName, this.maxSummaryBytes);
    }

    public CompressionOutput compress(
            String redactedText,
            String handleId,
            int redactionsApplied,
            String readChunkToolName,
            String searchToolName,
            int maxSummaryBytesOverride
    ) {
        int effectiveMaxBytes = Math.max(MIN_SUMMARY_BYTES, maxSummaryBytesOverride);
        String safeText = redactedText == null ? "" : redactedText;
        int rawBytes = utf8Length(safeText);
        String plain = DISPLAY_CONTROLS.matcher(safeText).replaceAll("");
        if (!plain.equals(safeText)) {
            // Removing display controls can join previously split sensitive field names.
            var masked = new RedactionEngine().redactLogText(plain);
            safeText = masked.redactedText();
            redactionsApplied = (int) Math.min(Integer.MAX_VALUE, (long) redactionsApplied + masked.redactionCount());
        }
        String[] lines = EvidenceStore.splitPhysicalLines(safeText, false);
        int totalLines = lines.length;
        FaultEvidence faults = new FaultEvidence(lines);
        DumpEvidence dump = new DumpEvidence(lines);
        DownstreamEvidence http = new DownstreamEvidence(lines);
        boolean downstream = !http.chain.lines.isEmpty();

        String firstTs = null;
        String lastTs = null;

        List<ExceptionBlock> exceptionBlocks = new ArrayList<>();
        int totalExceptionBlocksSeen = 0;
        List<String> jvmSignals = new ArrayList<>();
        int totalJvmSignalsSeen = 0;
        Map<String, Integer> threadStateCounts = new LinkedHashMap<>();
        Map<String, Integer> lockWaitCounts = new LinkedHashMap<>();
        Map<String, String> lockFirstLine = new LinkedHashMap<>();

        boolean hasBusinessStack = dump.business || http.business;
        boolean hasCausedByChain = faults.hasStartupConcreteCause || http.cause;
        boolean hasJvmSignal = downstream || !dump.cycle.lines.isEmpty() || faults.oom || !faults.pauses.isEmpty()
                || faults.unknownDurationGcCount > 0 || faults.incompleteGcStartCount > 0;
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
                    && i + 1 < totalLines && (STACK_FRAME.matcher(lines[i + 1]).find()
                    || CAUSED_BY.matcher(lines[i + 1]).find() || SUPPRESSED.matcher(lines[i + 1]).find());

            if (looksLikeStackStart) {
                totalExceptionBlocksSeen++;
                boolean renderBlock = exceptionBlocks.size() < 8;
                if (CAUSED_BY.matcher(line).find()) {
                    hasCausedByChain = true;
                }
                StringBuilder block = renderBlock ? new StringBuilder() : null;
                StringBuilder compactCause = renderBlock ? new StringBuilder() : null;
                List<AnchorGroup> blockAnchors = renderBlock ? new ArrayList<>() : null;
                int blockStart = lineNo;
                if (renderBlock) {
                    String headText = "L" + lineNo + ": " + faults.stackLine(lines, i, blockAnchors);
                    block.append(headText);
                    compactCause.append(headText);
                }
                int j = i + 1;
                int nonBizKeptInCause = 0;
                int foldedFramework = 0;
                int foldedStart = -1;

                while (j < totalLines && !http.chain.lines.get(j)) {
                    String next = lines[j];
                    int nextNo = j + 1;
                    boolean causedBy = CAUSED_BY.matcher(next).find();
                    Matcher sfM = STACK_FRAME.matcher(next);
                    if (causedBy || SUPPRESSED.matcher(next).find()) {
                        hasCausedByChain |= causedBy;
                        if (renderBlock) {
                            if (foldedFramework > 0) {
                                block.append("\n  ... [folded ").append(foldedFramework)
                                        .append(" framework frames L").append(foldedStart).append("-L").append(nextNo - 1).append("]");
                                foldedFramework = 0;
                                foldedStart = -1;
                            }
                            nonBizKeptInCause = 0;
                            String causeText = "L" + nextNo + ": " + faults.stackLine(lines, j, blockAnchors);
                            block.append("\n").append(causeText);
                            compactCause.append("\n").append(causeText);
                        }
                        j++;
                    } else if (sfM.find()) {
                        String clsMethod = sfM.group(1);
                        boolean isBiz = isBusinessFrame(clsMethod);
                        if (isBiz) {
                            hasBusinessStack = true;
                        }
                        if (renderBlock) {
                            boolean isFw = isFrameworkFrame(clsMethod);
                            if (isBiz) {
                                if (foldedFramework > 0) {
                                    block.append("\n  ... [folded ").append(foldedFramework)
                                            .append(" framework frames L").append(foldedStart).append("-L").append(nextNo - 1).append("]");
                                    foldedFramework = 0;
                                    foldedStart = -1;
                                }
                                block.append("\nL").append(nextNo).append(": ").append(trimUtf8(next, 220));
                            } else if (!isFw && nonBizKeptInCause < 2) {
                                if (foldedFramework > 0) {
                                    block.append("\n  ... [folded ").append(foldedFramework)
                                            .append(" framework frames L").append(foldedStart).append("-L").append(nextNo - 1).append("]");
                                    foldedFramework = 0;
                                    foldedStart = -1;
                                }
                                nonBizKeptInCause++;
                                block.append("\nL").append(nextNo).append(": ").append(trimUtf8(next, 220));
                            } else {
                                if (foldedStart == -1) {
                                    foldedStart = nextNo;
                                }
                                foldedFramework++;
                            }
                        }
                        j++;
                    } else if (next.trim().startsWith("... ") && next.trim().endsWith("more")) {
                        j++;
                    } else {
                        break;
                    }
                }
                if (renderBlock) {
                    if (foldedFramework > 0) {
                        block.append("\n  ... [folded ").append(foldedFramework)
                                .append(" framework frames L").append(foldedStart).append("-L").append(j).append("]");
                    }
                    block.append("\n  [block span: L").append(blockStart).append("-L").append(j).append("]");
                    compactCause.append("\n  ... [omitted stack frames in L").append(blockStart)
                            .append("-L").append(j).append(" due to summary budget]");
                    exceptionBlocks.add(new ExceptionBlock(block.toString(), compactCause.toString(), blockAnchors));
                }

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
                totalJvmSignalsSeen++;
                if (jvmSignals.size() < 20) {
                    jvmSignals.add("L" + lineNo + ": " + trimUtf8(line, 240));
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
                        threadDumpBizAnchors.add("L" + (k + 1) + ": " + trimUtf8(lines[k], 220));
                    }
                }
            }
        }

        boolean insufficientEvidence = faults.truncated
                || faults.unresolvedStartupEventCount > 0
                || http.unresolvedEventCount > 0
                || dump.incomplete
                || (downstream && !http.concrete && !http.business && !faults.oom && exceptionBlocks.isEmpty())
                || (!faults.oom && !http.business && !hasCausedByChain && !hasLockContention && exceptionBlocks.isEmpty());
        boolean cached = handleId != null && !handleId.isBlank();

        // Build mandatory header & footer first so budget accounting never drops handle/cache notices.
        StringBuilder header = new StringBuilder();
        header.append("[MCP-SHIELD JVM EVIDENCE SUMMARY]\n");
        header.append("handle_id: ").append(cached ? handleId : "NONE (OVER_CAPACITY)").append('\n');
        header.append("source_stats: total_lines=").append(totalLines)
                .append(", redacted_bytes=").append(rawBytes)
                .append(", redactions_applied=").append(redactionsApplied)
                .append(", max_summary_bytes=").append(effectiveMaxBytes).append('\n');
        if (firstTs != null) {
            header.append("time_range: ").append(firstTs).append(" -> ").append(lastTs).append('\n');
        }
        header.append("evidence_flags: has_business_stack=").append(hasBusinessStack)
                .append(", has_caused_by_chain=").append(hasCausedByChain)
                .append(", has_jvm_signal=").append(hasJvmSignal)
                .append(", has_lock_contention=").append(hasLockContention);
        if (faults.unknownDurationGcCount > 0) {
            header.append(", unknown_duration_gc_events=").append(faults.unknownDurationGcCount);
        }
        if (faults.incompleteGcStartCount > 0) {
            header.append(", incomplete_gc_start_events=").append(faults.incompleteGcStartCount);
        }
        header.append('\n');

        if (insufficientEvidence) {
            header.append("\nINSUFFICIENT_EVIDENCE_WARNING: Evidence is incomplete or lacks a clear cause. ")
                    .append("Do NOT infer a memory leak, GC bug, or root cause from a generic symptom or idle threads alone; ")
                    .append("verify raw lines or report insufficient evidence.\n");
        }

        StringBuilder footer = new StringBuilder();
        if (cached) {
            footer.append("\n## Verify Evidence On Demand\n");
            footer.append("Use `").append(readChunkToolName)
                    .append("` (handle_id, start_line, limit) or `").append(searchToolName)
                    .append("` (handle_id, query) to inspect exact redacted lines without re-running the upstream tool.\n");
        } else {
            footer.append("\n## Evidence Cache Notice\n");
            footer.append("Full redacted output exceeded the configured cache_max_bytes limit and was NOT cached. ")
                    .append("On-demand chunk reading/searching is unavailable for this response.\n");
        }

        String headerStr = header.toString();
        String footerStr = footer.toString();
        int remainingBodyBytes = effectiveMaxBytes - utf8Length(headerStr) - utf8Length(footerStr);
        StringBuilder body = new StringBuilder();
        boolean anyBudgetOmission = false;
        boolean omissionNoticeEmitted = false;

        boolean hasAnyEvidence = !faults.anchorGroups.isEmpty() || !faults.pauses.isEmpty()
                || faults.unknownDurationGcCount > 0 || faults.incompleteGcStartCount > 0
                || !exceptionBlocks.isEmpty() || !dump.cycle.lines.isEmpty()
                || !dump.blocked.lines.isEmpty() || downstream
                || !threadStateCounts.isEmpty() || !jvmSignals.isEmpty();

        if (remainingBodyBytes > 0) {
            // CS-011: Only suppress a singleton anchor from Failure Evidence if we ACTUALLY reserve its
            // exact chain bytes up front AND prioritize those reserved chains in Priority 3 so neither
            // GC/Deadlock/Downstream sections nor earlier oversized generic chains can starve them out.
            String chainsHeader = "\n## Exception & Caused-By Chains (Exact Original Line Numbers)\n";
            int reservedChainBytes = 0;
            int chainReserveForNotice = 90;
            Set<Integer> reservedChainIndices = new LinkedHashSet<>();
            for (int idx = 0; idx < exceptionBlocks.size(); idx++) {
                ExceptionBlock blk = exceptionBlocks.get(idx);
                if (blk.singletonAnchors().isEmpty()) {
                    continue;
                }
                String fullEntry = "--- Chain #" + (idx + 1) + " ---\n" + blk.fullText() + "\n";
                int fullEntryBytes = utf8Length(fullEntry);
                int needed = (reservedChainBytes == 0 ? utf8Length(chainsHeader) + chainReserveForNotice : 0)
                        + fullEntryBytes;
                if (reservedChainBytes + needed <= remainingBodyBytes) {
                    for (AnchorGroup g : blk.singletonAnchors()) {
                        g.emittedInStack = true;
                    }
                    reservedChainBytes += needed;
                    reservedChainIndices.add(idx);
                }
            }
            remainingBodyBytes -= reservedChainBytes;

            // Priority 1: OOM / Spring Boot Failure Evidence (deduplicated, counted, prioritized)
            boolean hadPendingAnchors = faults.hasUnemittedAnchors();
            String failureSection = faults.renderFailureEvidenceSection(remainingBodyBytes);
            if (!failureSection.isEmpty()) {
                body.append(failureSection);
                remainingBodyBytes -= utf8Length(failureSection);
                if (failureSection.contains("due to summary budget]\n")) {
                    anyBudgetOmission = true;
                    omissionNoticeEmitted = true;
                }
            } else if (hadPendingAnchors) {
                anyBudgetOmission = true;
            }

            // Priority 2: GC Pause Spikes, Unknown-Duration GC & Unclosed GC Start events
            boolean hasGcEvidence = !faults.pauses.isEmpty() || faults.unknownDurationGcCount > 0
                    || faults.incompleteGcStartCount > 0;
            if (hasGcEvidence) {
                if (remainingBodyBytes > 0) {
                    String gcSection = faults.renderGcSection(lines, remainingBodyBytes);
                    if (!gcSection.isEmpty()) {
                        body.append(gcSection);
                        remainingBodyBytes -= utf8Length(gcSection);
                        if (gcSection.contains("due to summary budget]\n")) {
                            anyBudgetOmission = true;
                            omissionNoticeEmitted = true;
                        }
                    } else {
                        anyBudgetOmission = true;
                    }
                } else {
                    anyBudgetOmission = true;
                }
            }

            // Reserve space for each active extractor before generic stack folding.
            int sectionsLeft = (dump.cycle.lines.isEmpty() ? 0 : 1)
                    + (dump.blocked.lines.isEmpty() ? 0 : 1) + (downstream ? 1 : 0);
            if (!dump.cycle.lines.isEmpty()) {
                String cycle = remainingBodyBytes > 0
                        ? dump.cycle.render("Java-level Deadlock Evidence", lines, remainingBodyBytes / sectionsLeft--)
                        : "";
                if (!cycle.isEmpty()) {
                    body.append(cycle);
                    remainingBodyBytes -= utf8Length(cycle);
                    if (cycle.contains("... [omitted evidence]\n")) {
                        anyBudgetOmission = true;
                        omissionNoticeEmitted = true;
                    }
                } else {
                    anyBudgetOmission = true;
                }
            }
            if (!dump.blocked.lines.isEmpty()) {
                String blocked = remainingBodyBytes > 0
                        ? dump.blocked.render("Blocked Threads and Locks", lines, remainingBodyBytes / sectionsLeft)
                        : "";
                if (!blocked.isEmpty()) {
                    body.append(blocked);
                    remainingBodyBytes -= utf8Length(blocked);
                    if (blocked.contains("... [omitted evidence]\n")) {
                        anyBudgetOmission = true;
                        omissionNoticeEmitted = true;
                    }
                } else {
                    anyBudgetOmission = true;
                }
            }
            // Budget retries now, but emit the original exception before downstream causes.
            String chain = (downstream && remainingBodyBytes > 0)
                    ? http.chain.render("Downstream HTTP / RPC Failures", lines, remainingBodyBytes)
                    : "";
            if (downstream) {
                if (chain.isEmpty()) {
                    anyBudgetOmission = true;
                } else if (chain.contains("... [omitted evidence]\n")) {
                    anyBudgetOmission = true;
                    omissionNoticeEmitted = true;
                }
            }
            remainingBodyBytes -= utf8Length(chain);

            // Release the reserved chain bytes now that Priority 3 (Exception & Caused-By Chains) renders.
            remainingBodyBytes += reservedChainBytes;

            // Priority 3: Exception & Caused-By Chains (render reserved singleton-anchor chains FIRST so
            // earlier oversized generic chains can never starve protected OOM/Spring anchors, then render
            // remaining chains in original order with compact cause-only fallback before skipping).
            if (!exceptionBlocks.isEmpty()) {
                if (remainingBodyBytes > utf8Length(chainsHeader)) {
                    StringBuilder sec = new StringBuilder(chainsHeader);
                    int used = utf8Length(chainsHeader);
                    int emittedChains = 0;
                    int omittedChains = Math.max(0, totalExceptionBlocksSeen - exceptionBlocks.size());
                    int reserve = chainReserveForNotice;
                    List<Integer> renderOrder = new ArrayList<>(exceptionBlocks.size());
                    for (Integer rIdx : reservedChainIndices) {
                        renderOrder.add(rIdx);
                    }
                    for (int idx = 0; idx < exceptionBlocks.size(); idx++) {
                        if (!reservedChainIndices.contains(idx)) {
                            renderOrder.add(idx);
                        }
                    }
                    for (int pos = 0; pos < renderOrder.size(); pos++) {
                        int idx = renderOrder.get(pos);
                        ExceptionBlock blk = exceptionBlocks.get(idx);
                        String entry = "--- Chain #" + (idx + 1) + " ---\n" + blk.fullText() + "\n";
                        int entryBytes = utf8Length(entry);
                        boolean more = pos + 1 < renderOrder.size() || omittedChains > 0;
                        if (used + entryBytes + (more ? reserve : 0) <= remainingBodyBytes) {
                            sec.append(entry);
                            used += entryBytes;
                            emittedChains++;
                            continue;
                        }
                        // Full business stack doesn't fit: preserve root exception & Caused-By lines instead of atomic drop.
                        String compactEntry = "--- Chain #" + (idx + 1) + " ---\n" + blk.compactCauseText() + "\n";
                        int compactBytes = utf8Length(compactEntry);
                        if (used + compactBytes + (more ? reserve : 0) <= remainingBodyBytes) {
                            sec.append(compactEntry);
                            used += compactBytes;
                            emittedChains++;
                            anyBudgetOmission = true;
                            omissionNoticeEmitted = true;
                            continue;
                        }
                        omittedChains++;
                        anyBudgetOmission = true;
                    }
                    boolean noticeAppended = false;
                    if (omittedChains > 0) {
                        String notice = "... [omitted " + omittedChains + " exception chain(s) due to summary budget]\n";
                        if (used + utf8Length(notice) <= remainingBodyBytes) {
                            sec.append(notice);
                            used += utf8Length(notice);
                            noticeAppended = true;
                            omissionNoticeEmitted = true;
                        }
                    }
                    if (emittedChains > 0 || noticeAppended) {
                        body.append(sec);
                        remainingBodyBytes -= used;
                    } else {
                        anyBudgetOmission = true;
                    }
                } else {
                    anyBudgetOmission = true;
                }
            }

            body.append(chain);

            // Priority 4: Thread State Summary / Top Blocked Locks / Business Frames
            if (!threadStateCounts.isEmpty() && remainingBodyBytes > 0) {
                StringBuilder sec = new StringBuilder();
                sec.append("\n## Thread State Summary\n");
                for (Map.Entry<String, Integer> e : threadStateCounts.entrySet()) {
                    sec.append("- ").append(e.getKey()).append(": ").append(e.getValue()).append('\n');
                }
                if (!lockWaitCounts.isEmpty()) {
                    sec.append("## Top Blocked Locks\n");
                    lockWaitCounts.entrySet().stream()
                            .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                            .limit(5)
                            .forEach(e -> sec.append("- (").append(e.getValue()).append(" threads, first at ")
                                    .append(lockFirstLine.getOrDefault(e.getKey(), "?")).append(") ")
                                    .append(trimUtf8(e.getKey(), 200)).append('\n'));
                }
                if (!threadDumpBizAnchors.isEmpty()) {
                    sec.append("## Business Frames in Thread Dump\n");
                    for (String anchor : threadDumpBizAnchors) {
                        sec.append("- ").append(anchor).append('\n');
                    }
                }
                String secStr = sec.toString();
                if (utf8Length(secStr) <= remainingBodyBytes) {
                    body.append(secStr);
                    remainingBodyBytes -= utf8Length(secStr);
                } else {
                    String clipped = appendLinesWithinBudget(secStr, remainingBodyBytes,
                            "... [omitted remaining thread dump summary due to summary budget]\n");
                    if (!clipped.isEmpty()) {
                        body.append(clipped);
                        remainingBodyBytes -= utf8Length(clipped);
                        if (clipped.contains("due to summary budget]\n")) {
                            omissionNoticeEmitted = true;
                        }
                    }
                    anyBudgetOmission = true;
                }
            }

            // Priority 5: Key JVM / Timeout Signals
            if (!jvmSignals.isEmpty()) {
                String secHeader = "\n## Key JVM / Timeout Signals (Exact Original Line Numbers)\n";
                if (utf8Length(secHeader) < remainingBodyBytes) {
                    StringBuilder sec = new StringBuilder(secHeader);
                    int used = utf8Length(secHeader);
                    int emittedSigs = 0;
                    int omittedSigs = Math.max(0, totalJvmSignalsSeen - jvmSignals.size());
                    int reserve = 85;
                    for (int idx = 0; idx < jvmSignals.size(); idx++) {
                        String entry = "- " + jvmSignals.get(idx) + "\n";
                        int entryBytes = utf8Length(entry);
                        boolean more = idx + 1 < jvmSignals.size() || omittedSigs > 0;
                        if (used + entryBytes + (more ? reserve : 0) > remainingBodyBytes) {
                            omittedSigs += (jvmSignals.size() - idx);
                            anyBudgetOmission = true;
                            break;
                        }
                        sec.append(entry);
                        used += entryBytes;
                        emittedSigs++;
                    }
                    boolean noticeAppended = false;
                    if (omittedSigs > 0) {
                        String notice = "... [omitted " + omittedSigs + " JVM signal(s) due to summary budget]\n";
                        if (used + utf8Length(notice) <= remainingBodyBytes) {
                            sec.append(notice);
                            used += utf8Length(notice);
                            noticeAppended = true;
                            omissionNoticeEmitted = true;
                        }
                    }
                    if (emittedSigs > 0 || noticeAppended) {
                        body.append(sec);
                        remainingBodyBytes -= used;
                    } else {
                        anyBudgetOmission = true;
                    }
                } else {
                    anyBudgetOmission = true;
                }
            }

            // Priority 6: Head & Tail Excerpt (when no fault patterns detected)
            if (exceptionBlocks.isEmpty() && threadStateCounts.isEmpty() && jvmSignals.isEmpty()
                    && !downstream && dump.blocked.lines.isEmpty() && dump.cycle.lines.isEmpty()
                    && !faults.hasUnemittedAnchors() && faults.anchors.isEmpty()
                    && faults.pauses.isEmpty() && faults.unknownDurationGcCount == 0
                    && faults.incompleteGcStartCount == 0
                    && remainingBodyBytes > 0) {
                StringBuilder sec = new StringBuilder("\n## Head & Tail Excerpt (No JVM fault patterns detected)\n");
                int headEnd = Math.min(totalLines, 12);
                for (int k = 0; k < headEnd; k++) {
                    sec.append("L").append(k + 1).append(": ").append(trimUtf8(lines[k], 200)).append('\n');
                }
                if (totalLines > 24) {
                    sec.append("... [omitted L").append(headEnd + 1).append("-L").append(totalLines - 12).append("]\n");
                    for (int k = totalLines - 12; k < totalLines; k++) {
                        sec.append("L").append(k + 1).append(": ").append(trimUtf8(lines[k], 200)).append('\n');
                    }
                }
                String secStr = sec.toString();
                if (utf8Length(secStr) <= remainingBodyBytes) {
                    body.append(secStr);
                    remainingBodyBytes -= utf8Length(secStr);
                } else {
                    String clipped = appendLinesWithinBudget(secStr, remainingBodyBytes,
                            "... [omitted excerpt lines due to summary budget]\n");
                    if (!clipped.isEmpty()) {
                        body.append(clipped);
                        remainingBodyBytes -= utf8Length(clipped);
                        if (clipped.contains("due to summary budget]\n")) {
                            omissionNoticeEmitted = true;
                        }
                    }
                    anyBudgetOmission = true;
                }
            }
        }

        if (remainingBodyBytes <= 0 && hasAnyEvidence && body.isEmpty()) {
            anyBudgetOmission = true;
        }
        if (anyBudgetOmission && !omissionNoticeEmitted) {
            String genericOmission = "\n... [additional evidence omitted due to summary budget]\n";
            if (utf8Length(genericOmission) <= remainingBodyBytes) {
                body.append(genericOmission);
                remainingBodyBytes -= utf8Length(genericOmission);
                omissionNoticeEmitted = true;
            }
        }

        String finalSummary = headerStr + body + footerStr;
        boolean missingOmissionMarker = anyBudgetOmission && !omissionNoticeEmitted;
        // A notice can fit before any source line does. Keep the compact anchor in that gap.
        boolean omittedAllAnchors = anyBudgetOmission && !faults.anchorGroups.isEmpty()
                && body.indexOf("\nL") < 0;
        if (utf8Length(finalSummary) > effectiveMaxBytes || missingOmissionMarker || omittedAllAnchors) {
            // Compact fallback for extremely tight budgets (including 512B) that ALWAYS preserves
            // omission notice, top root-cause line when space allows, and strict cached/uncached handle contract.
            String compactHead = "[MCP-SHIELD JVM EVIDENCE SUMMARY]\n"
                    + "handle_id: " + (cached ? handleId : "NONE (OVER_CAPACITY)") + "\n"
                    + "source_stats: total_lines=" + totalLines + ", redacted_bytes=" + rawBytes
                    + ", redactions_applied=" + redactionsApplied + ", max_summary_bytes=" + effectiveMaxBytes + "\n"
                    + (insufficientEvidence ? "INSUFFICIENT_EVIDENCE_WARNING: Evidence incomplete; verify raw lines.\n" : "");
            String compactTail = "... [additional evidence omitted due to max_summary_bytes budget]\n"
                    + (cached ? "Use `" + readChunkToolName + "` or `" + searchToolName + "`.\n"
                              : "NOT cached; on-demand reading unavailable.\n");
            int availForTopAnchor = effectiveMaxBytes - utf8Length(compactHead) - utf8Length(compactTail);
            String topAnchor = availForTopAnchor > 32 ? faults.topPriorityAnchorLine(availForTopAnchor) : "";
            String compact = compactHead + topAnchor + compactTail;
            finalSummary = trimUtf8Hard(compact, effectiveMaxBytes);
        }

        return new CompressionOutput(
                finalSummary,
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

    private static int utf8Length(String s) {
        return s.getBytes(StandardCharsets.UTF_8).length;
    }

    private static String appendLinesWithinBudget(String section, int budgetBytes, String omissionNotice) {
        String[] secLines = section.split("\n", -1);
        StringBuilder out = new StringBuilder();
        int used = 0;
        int noticeBytes = utf8Length(omissionNotice);
        boolean truncated = false;
        for (int i = 0; i < secLines.length; i++) {
            String l = secLines[i];
            if (i == secLines.length - 1 && l.isEmpty()) {
                continue;
            }
            String candidate = l + "\n";
            int cBytes = utf8Length(candidate);
            if (used + cBytes + noticeBytes > budgetBytes) {
                truncated = true;
                break;
            }
            out.append(candidate);
            used += cBytes;
        }
        if (truncated && used + noticeBytes <= budgetBytes) {
            out.append(omissionNotice);
        }
        return out.toString();
    }

    private static String trimUtf8(String line, int maxBytes) {
        String cleaned = line.replace("\r", "");
        int totalBytes = utf8Length(cleaned);
        if (totalBytes <= maxBytes) {
            return cleaned;
        }
        String suffix = "... [truncated]";
        int allowedPrefixBytes = Math.max(0, maxBytes - utf8Length(suffix));
        String prefix = takeUtf8Prefix(cleaned, allowedPrefixBytes);
        int omittedBytes = totalBytes - utf8Length(prefix);
        String detailedSuffix = "... [truncated +" + omittedBytes + "B]";
        if (utf8Length(prefix) + utf8Length(detailedSuffix) <= maxBytes) {
            return prefix + detailedSuffix;
        }
        int adjustedAllowed = Math.max(0, maxBytes - utf8Length(detailedSuffix));
        prefix = takeUtf8Prefix(cleaned, adjustedAllowed);
        omittedBytes = totalBytes - utf8Length(prefix);
        detailedSuffix = "... [truncated +" + omittedBytes + "B]";
        if (utf8Length(prefix) + utf8Length(detailedSuffix) <= maxBytes) {
            return prefix + detailedSuffix;
        }
        return takeUtf8Prefix(cleaned, Math.max(0, maxBytes - utf8Length(suffix))) + suffix;
    }

    private static String trimUtf8Hard(String text, int maxBytes) {
        if (utf8Length(text) <= maxBytes) {
            return text;
        }
        return takeUtf8Prefix(text, maxBytes);
    }

    private static String takeUtf8Prefix(String s, int maxBytes) {
        if (maxBytes <= 0 || s.isEmpty()) {
            return "";
        }
        int bytes = 0;
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            int cpBytes = cp <= 0x7F ? 1 : cp <= 0x7FF ? 2 : cp <= 0xFFFF ? 3 : 4;
            if (bytes + cpBytes > maxBytes) {
                break;
            }
            bytes += cpBytes;
            i += Character.charCount(cp);
        }
        return s.substring(0, i);
    }
}
