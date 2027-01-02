package io.github.mcpshield.core;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Session-scoped, TTL-bounded, LRU byte-capped store for ALREADY-REDACTED evidence text.
 * Never stores raw unredacted content and never re-executes upstream tools.
 *
 * Concurrency & search budget contract:
 * - Lookup/validation holds the store lock only briefly to obtain an immutable line snapshot;
 *   line formatting (readChunk) and scanning (search) execute outside the lock so concurrent
 *   reads on other handles are never blocked.
 * - Both literal and regex search enforce explicit query length, character-step budget, and
 *   wall-clock deadline, returning SEARCH_BUDGET_EXCEEDED cleanly when exceeded.
 */
public final class EvidenceStore {

    public static final int DEFAULT_MAX_QUERY_LENGTH = 256;
    public static final long DEFAULT_SEARCH_STEP_BUDGET = 2_000_000L;
    public static final long DEFAULT_SEARCH_TIMEOUT_MS = 500L;

    public enum Status {
        OK,
        OVER_CAPACITY,
        ACCESS_DENIED,
        HANDLE_EXPIRED,
        HANDLE_EVICTED,
        HANDLE_NOT_FOUND,
        INVALID_QUERY,
        SEARCH_BUDGET_EXCEEDED
    }

    public record StoreResult(
            Status status,
            String handleId,
            long payloadBytes,
            long maxBytes
    ) {}

    public record ReadResult(
            Status status,
            String message,
            int totalLines,
            int startLine,
            int endLine,
            String content
    ) {}

    public record SearchMatch(int lineNumber, String snippet) {}

    public record SearchResult(
            Status status,
            String message,
            int totalMatches,
            List<SearchMatch> matches
    ) {}

    private static final class Entry {
        final String handleId;
        final String sessionId;
        final String upstreamId;
        final String toolName;
        final List<String> redactedLines; // Immutable snapshot (List.of)
        final long byteSize;
        final Instant expiresAt;

        Entry(String handleId, String sessionId, String upstreamId, String toolName,
              List<String> redactedLines, long byteSize, Instant expiresAt) {
            this.handleId = handleId;
            this.sessionId = sessionId;
            this.upstreamId = upstreamId;
            this.toolName = toolName;
            this.redactedLines = redactedLines;
            this.byteSize = byteSize;
            this.expiresAt = expiresAt;
        }
    }

    private static final class LookupResult {
        final Status status;
        final List<String> linesSnapshot;

        LookupResult(Status status, List<String> linesSnapshot) {
            this.status = status;
            this.linesSnapshot = linesSnapshot;
        }
    }

    private static final class BudgetExceededException extends RuntimeException {
        BudgetExceededException(String msg) {
            super(msg, null, false, false);
        }
    }

    /**
     * CharSequence wrapper that enforces both a hard character-step budget and a wall-clock deadline
     * during regex evaluation, preventing catastrophic backtracking from stalling the proxy.
     */
    private static final class BudgetedCharSequence implements CharSequence {
        private final CharSequence delegate;
        private final long[] remainingSteps;
        private final long deadlineNanos;
        private int ticks;

        BudgetedCharSequence(CharSequence delegate, long[] remainingSteps, long deadlineNanos) {
            this.delegate = delegate;
            this.remainingSteps = remainingSteps;
            this.deadlineNanos = deadlineNanos;
        }

        @Override
        public int length() {
            return delegate.length();
        }

        @Override
        public char charAt(int index) {
            if (--remainingSteps[0] < 0) {
                throw new BudgetExceededException("step budget exhausted");
            }
            if ((++ticks & 0xFF) == 0 && System.nanoTime() > deadlineNanos) {
                throw new BudgetExceededException("time budget exhausted");
            }
            return delegate.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new BudgetedCharSequence(delegate.subSequence(start, end), remainingSteps, deadlineNanos);
        }

        @Override
        public String toString() {
            return delegate.toString();
        }
    }

    private final long ttlSeconds;
    private final long maxBytes;
    private final Clock clock;
    private final int maxQueryLength;
    private final long searchStepBudget;
    private final long searchTimeoutMs;
    private final Supplier<String> handleIdSupplier;

    private static final SecureRandom HANDLE_RANDOM = new SecureRandom();
    private static final char[] OPAQUE_HANDLE_ALPHABET = "abcdefghijklmnop".toCharArray();

    /**
     * Generates a redaction-safe opaque handle ID ("ev_" + 20 lowercase letters from [a-p], 80 bits of entropy).
     * Contains zero digits and zero token/URL punctuation so egress redaction rules (e.g. CN_MOBILE, CN_ID_CARD,
     * JWT, AWS/GitHub/Slack/SK tokens) can never mangle a generated handle in summary output (CS-015).
     */
    public static String defaultHandleIdGenerator() {
        byte[] raw = new byte[10];
        HANDLE_RANDOM.nextBytes(raw);
        char[] out = new char[23];
        out[0] = 'e';
        out[1] = 'v';
        out[2] = '_';
        for (int i = 0; i < raw.length; i++) {
            int b = raw[i] & 0xFF;
            out[3 + i * 2] = OPAQUE_HANDLE_ALPHABET[(b >>> 4) & 0x0F];
            out[4 + i * 2] = OPAQUE_HANDLE_ALPHABET[b & 0x0F];
        }
        return new String(out);
    }
    private static final int MAX_RETIRED_HANDLES_PER_STATUS = 1024;

    /**
     * Shared physical line-splitting contract used by both EvidenceStore and JvmLogCompressor
     * so LF, CRLF, CR-only, and mixed-EOL logs always agree on 1-based line numbers and trailing blank lines.
     * When {@code preserveCrlfCarriageReturn} is true, CRLF lines retain their trailing {@code \r} so
     * {@link #readChunk} (which joins lines with {@code \n}) preserves exact CRLF line endings while still
     * splitting standalone {@code \r} (CR-only) terminators identically to {@link JvmLogCompressor}.
     */
    static String[] splitPhysicalLines(String text, boolean preserveCrlfCarriageReturn) {
        String s = text == null ? "" : text;
        List<String> out = new ArrayList<>();
        int start = 0;
        int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c == '\r') {
                if (i + 1 < len && s.charAt(i + 1) == '\n') {
                    out.add(s.substring(start, preserveCrlfCarriageReturn ? i + 1 : i));
                    i++;
                    start = i + 1;
                } else {
                    out.add(s.substring(start, i));
                    start = i + 1;
                }
            } else if (c == '\n') {
                out.add(s.substring(start, i));
                start = i + 1;
            }
        }
        out.add(s.substring(start));
        return out.toArray(String[]::new);
    }

    private record RetiredOwner(String sessionId, String upstreamId) {
        boolean matches(String sessionId, String upstreamId) {
            return Objects.equals(this.sessionId, sessionId) && Objects.equals(this.upstreamId, upstreamId);
        }
    }

    // Promote explicitly after authorization so denied lookups cannot influence eviction.
    private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>();
    private final LinkedHashMap<String, RetiredOwner> evictedTombstones = new LinkedHashMap<>();
    private final LinkedHashMap<String, RetiredOwner> expiredTombstones = new LinkedHashMap<>();
    private long currentBytes = 0L;

    public EvidenceStore(long ttlSeconds, long maxBytes) {
        this(ttlSeconds, maxBytes, Clock.systemUTC(), DEFAULT_MAX_QUERY_LENGTH, DEFAULT_SEARCH_STEP_BUDGET, DEFAULT_SEARCH_TIMEOUT_MS);
    }

    public EvidenceStore(long ttlSeconds, long maxBytes, Clock clock) {
        this(ttlSeconds, maxBytes, clock, DEFAULT_MAX_QUERY_LENGTH, DEFAULT_SEARCH_STEP_BUDGET, DEFAULT_SEARCH_TIMEOUT_MS);
    }

    public EvidenceStore(long ttlSeconds, long maxBytes, Clock clock,
                         int maxQueryLength, long searchStepBudget, long searchTimeoutMs) {
        this(ttlSeconds, maxBytes, clock, maxQueryLength, searchStepBudget, searchTimeoutMs,
                EvidenceStore::defaultHandleIdGenerator);
    }

    public EvidenceStore(long ttlSeconds, long maxBytes, Clock clock,
                         int maxQueryLength, long searchStepBudget, long searchTimeoutMs,
                         Supplier<String> handleIdSupplier) {
        this.ttlSeconds = Math.max(1L, ttlSeconds);
        this.maxBytes = Math.max(1024L, maxBytes);
        this.clock = clock;
        this.maxQueryLength = Math.max(8, maxQueryLength);
        this.searchStepBudget = Math.max(256L, searchStepBudget);
        this.searchTimeoutMs = Math.max(10L, searchTimeoutMs);
        this.handleIdSupplier = Objects.requireNonNull(handleIdSupplier, "handleIdSupplier");
    }

    /**
     * Stores ALREADY-REDACTED text under a session-scoped handle.
     * If the single payload exceeds maxBytes, rejects caching BEFORE any LRU eviction so existing
     * valid entries remain intact and no misleading handle is returned.
     */
    public synchronized StoreResult storeRedacted(String sessionId, String upstreamId, String toolName, String redactedText) {
        purgeExpiredLocked();
        String normalized = redactedText == null ? "" : redactedText;
        long bytes = normalized.getBytes(StandardCharsets.UTF_8).length;

        if (bytes > maxBytes) {
            return new StoreResult(Status.OVER_CAPACITY, null, bytes, maxBytes);
        }

        String handleId = handleIdSupplier.get();
        while (handleId == null || handleId.isBlank()
                || entries.containsKey(handleId)
                || expiredTombstones.containsKey(handleId)
                || evictedTombstones.containsKey(handleId)) {
            handleId = defaultHandleIdGenerator();
        }
        List<String> lines = List.of(splitPhysicalLines(normalized, true));
        Instant expiresAt = clock.instant().plusSeconds(ttlSeconds);

        // Enforce byte cap via LRU eviction before adding new entry
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (currentBytes + bytes > maxBytes && it.hasNext()) {
            Map.Entry<String, Entry> oldest = it.next();
            currentBytes -= oldest.getValue().byteSize;
            recordTombstone(evictedTombstones, oldest.getValue().sessionId, oldest.getValue().upstreamId, oldest.getKey());
            it.remove();
        }

        entries.put(handleId, new Entry(handleId, sessionId, upstreamId, toolName, lines, bytes, expiresAt));
        currentBytes += bytes;
        return new StoreResult(Status.OK, handleId, bytes, maxBytes);
    }

    private synchronized LookupResult lookupLinesSnapshot(String sessionId, String upstreamId, String handleId) {
        purgeExpiredLocked();
        Status err = validateAccessLocked(sessionId, upstreamId, handleId);
        if (err != Status.OK) {
            return new LookupResult(err, null);
        }
        Entry entry = entries.get(handleId);
        entries.putLast(handleId, entry);
        return new LookupResult(Status.OK, entry.redactedLines);
    }

    public ReadResult readChunk(String sessionId, String upstreamId, String handleId,
                                int startLine, int limit) {
        LookupResult lookup = lookupLinesSnapshot(sessionId, upstreamId, handleId);
        if (lookup.status != Status.OK) {
            return new ReadResult(lookup.status, errorMessage(lookup.status, handleId), 0, 0, 0, "");
        }
        List<String> lines = lookup.linesSnapshot;
        int total = lines.size();
        int safeStart = Math.max(1, Math.min(startLine, Math.max(1, total)));
        int safeLimit = Math.max(1, Math.min(limit, 200));
        int endLine = Math.min(total, safeStart + safeLimit - 1);

        StringBuilder sb = new StringBuilder();
        for (int lineNo = safeStart; lineNo <= endLine; lineNo++) {
            if (lineNo > safeStart) {
                sb.append('\n');
            }
            sb.append("L").append(lineNo).append(": ").append(lines.get(lineNo - 1));
        }
        return new ReadResult(Status.OK, "OK", total, safeStart, endLine, sb.toString());
    }

    public SearchResult search(String sessionId, String upstreamId, String handleId,
                               String query, boolean regex, int contextLines, int maxMatches) {
        return searchInternal(sessionId, upstreamId, handleId, query, regex, contextLines, maxMatches, null);
    }

    SearchResult searchWithLineHook(String sessionId, String upstreamId, String handleId,
                                    String query, boolean regex, int contextLines, int maxMatches,
                                    Runnable perLineHook) {
        return searchInternal(sessionId, upstreamId, handleId, query, regex, contextLines, maxMatches, perLineHook);
    }

    private SearchResult searchInternal(String sessionId, String upstreamId, String handleId,
                                        String query, boolean regex, int contextLines, int maxMatches,
                                        Runnable perLineHook) {
        if (query == null || query.isEmpty()) {
            return new SearchResult(Status.INVALID_QUERY, "Query must not be empty", 0, List.of());
        }
        if (query.length() > maxQueryLength) {
            return new SearchResult(Status.INVALID_QUERY,
                    "Query exceeds maximum length (" + maxQueryLength + " chars)", 0, List.of());
        }
        Pattern compiled = null;
        if (regex) {
            try {
                compiled = Pattern.compile(query, Pattern.CASE_INSENSITIVE);
            } catch (PatternSyntaxException ex) {
                return new SearchResult(Status.INVALID_QUERY, "Invalid regex: " + ex.getDescription(), 0, List.of());
            }
        }

        // Acquire lock ONLY to validate & capture immutable line snapshot; scan outside lock!
        LookupResult lookup = lookupLinesSnapshot(sessionId, upstreamId, handleId);
        if (lookup.status != Status.OK) {
            return new SearchResult(lookup.status, errorMessage(lookup.status, handleId), 0, List.of());
        }

        List<String> lines = lookup.linesSnapshot;
        String lowerQuery = query.toLowerCase(Locale.ROOT);
        int ctx = Math.max(0, Math.min(contextLines, 5));
        int cap = Math.max(1, Math.min(maxMatches, 50));

        List<SearchMatch> matches = new ArrayList<>();
        int totalMatches = 0;
        int totalLines = lines.size();
        long[] remainingSteps = new long[]{searchStepBudget};
        long deadlineNanos = System.nanoTime() + searchTimeoutMs * 1_000_000L;

        try {
            for (int i = 0; i < totalLines; i++) {
                if (perLineHook != null) {
                    perLineHook.run();
                }
                if (System.nanoTime() > deadlineNanos) {
                    throw new BudgetExceededException("time budget exhausted");
                }
                String line = lines.get(i);
                boolean hit;
                if (compiled != null) {
                    BudgetedCharSequence budgeted = new BudgetedCharSequence(line, remainingSteps, deadlineNanos);
                    try {
                        hit = compiled.matcher(budgeted).find();
                    } catch (StackOverflowError exhausted) {
                        // Recursive regex nodes can exhaust the JVM stack before the next step check.
                        throw new BudgetExceededException("regex stack exhausted");
                    }
                } else {
                    long cost = Math.max(1L, line.length());
                    remainingSteps[0] -= cost;
                    if (remainingSteps[0] < 0) {
                        throw new BudgetExceededException("step budget exhausted");
                    }
                    hit = line.toLowerCase(Locale.ROOT).contains(lowerQuery);
                }
                if (hit) {
                    totalMatches++;
                    if (matches.size() < cap) {
                        int from = Math.max(0, i - ctx);
                        int to = Math.min(totalLines - 1, i + ctx);
                        StringBuilder snippet = new StringBuilder();
                        for (int j = from; j <= to; j++) {
                            if (j > from) {
                                snippet.append('\n');
                            }
                            snippet.append("L").append(j + 1).append(": ").append(lines.get(j));
                        }
                        matches.add(new SearchMatch(i + 1, snippet.toString()));
                    }
                }
            }
        } catch (BudgetExceededException ex) {
            return new SearchResult(
                    Status.SEARCH_BUDGET_EXCEEDED,
                    "Search stopped (" + ex.getMessage() + "; maxSteps=" + searchStepBudget
                            + ", timeoutMs=" + searchTimeoutMs + "); use a narrower literal query or read_chunk",
                    totalMatches,
                    matches
            );
        }
        return new SearchResult(Status.OK, "OK", totalMatches, matches);
    }

    public synchronized void clearSession(String sessionId) {
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Entry> e = it.next();
            if (e.getValue().sessionId.equals(sessionId)) {
                currentBytes -= e.getValue().byteSize;
                it.remove();
            }
        }
    }

    public synchronized long currentBytes() {
        purgeExpiredLocked();
        return currentBytes;
    }

    private Status validateAccessLocked(String sessionId, String upstreamId, String handleId) {
        if (handleId == null || handleId.isBlank()) {
            return Status.HANDLE_NOT_FOUND;
        }
        Entry entry = entries.get(handleId);
        if (entry == null) {
            RetiredOwner expiredOwner = expiredTombstones.get(handleId);
            if (expiredOwner != null) {
                return expiredOwner.matches(sessionId, upstreamId) ? Status.HANDLE_EXPIRED : Status.HANDLE_NOT_FOUND;
            }
            RetiredOwner evictedOwner = evictedTombstones.get(handleId);
            if (evictedOwner != null) {
                return evictedOwner.matches(sessionId, upstreamId) ? Status.HANDLE_EVICTED : Status.HANDLE_NOT_FOUND;
            }
            return Status.HANDLE_NOT_FOUND;
        }
        if (!entry.sessionId.equals(sessionId) || !entry.upstreamId.equals(upstreamId)) {
            return Status.ACCESS_DENIED;
        }
        if (!clock.instant().isBefore(entry.expiresAt)) {
            entries.remove(handleId);
            currentBytes -= entry.byteSize;
            recordTombstone(expiredTombstones, entry.sessionId, entry.upstreamId, handleId);
            return Status.HANDLE_EXPIRED;
        }
        return Status.OK;
    }

    private void purgeExpiredLocked() {
        Instant now = clock.instant();
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Entry> e = it.next();
            if (!now.isBefore(e.getValue().expiresAt)) {
                currentBytes -= e.getValue().byteSize;
                recordTombstone(expiredTombstones, e.getValue().sessionId, e.getValue().upstreamId, e.getKey());
                it.remove();
            }
        }
    }

    private void recordTombstone(LinkedHashMap<String, RetiredOwner> map,
                                 String sessionId, String upstreamId, String handleId) {
        map.put(handleId, new RetiredOwner(sessionId, upstreamId));
        if (map.size() > MAX_RETIRED_HANDLES_PER_STATUS) {
            Iterator<Map.Entry<String, RetiredOwner>> it = map.entrySet().iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
    }

    private String errorMessage(Status status, String handleId) {
        return switch (status) {
            case ACCESS_DENIED -> "Access denied for handle " + handleId + " (session or upstream mismatch).";
            case HANDLE_EXPIRED -> "Handle " + handleId + " has expired (TTL exceeded). Re-run the upstream tool if fresh data is required.";
            case HANDLE_EVICTED -> "Handle " + handleId + " was evicted due to cache capacity limits.";
            case HANDLE_NOT_FOUND -> "Handle " + handleId + " was not found.";
            default -> status.name();
        };
    }
}
