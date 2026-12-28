package io.github.mcpshield.core;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Session-scoped, TTL-bounded, LRU byte-capped store for ALREADY-REDACTED evidence text.
 * Never stores raw unredacted content and never re-executes upstream tools.
 */
public final class EvidenceStore {

    public enum Status {
        OK,
        OVER_CAPACITY,
        ACCESS_DENIED,
        HANDLE_EXPIRED,
        HANDLE_EVICTED,
        HANDLE_NOT_FOUND,
        INVALID_QUERY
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
        final List<String> redactedLines;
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

    private final long ttlSeconds;
    private final long maxBytes;
    private final Clock clock;
    private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>(16, 0.75f, true);
    private final Set<String> evictedHandles = new LinkedHashSet<>();
    private final Set<String> expiredHandles = new LinkedHashSet<>();
    private long currentBytes = 0L;

    public EvidenceStore(long ttlSeconds, long maxBytes) {
        this(ttlSeconds, maxBytes, Clock.systemUTC());
    }

    public EvidenceStore(long ttlSeconds, long maxBytes, Clock clock) {
        this.ttlSeconds = Math.max(1L, ttlSeconds);
        this.maxBytes = Math.max(1024L, maxBytes);
        this.clock = clock;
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

        String handleId = "ev_" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        List<String> lines = List.of(normalized.split("\n", -1));
        Instant expiresAt = clock.instant().plusSeconds(ttlSeconds);

        // Enforce byte cap via LRU eviction before adding new entry
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (currentBytes + bytes > maxBytes && it.hasNext()) {
            Map.Entry<String, Entry> oldest = it.next();
            currentBytes -= oldest.getValue().byteSize;
            recordTombstone(evictedHandles, oldest.getKey());
            it.remove();
        }

        entries.put(handleId, new Entry(handleId, sessionId, upstreamId, toolName, lines, bytes, expiresAt));
        currentBytes += bytes;
        return new StoreResult(Status.OK, handleId, bytes, maxBytes);
    }

    public synchronized ReadResult readChunk(String sessionId, String upstreamId, String handleId,
                                             int startLine, int limit) {
        purgeExpiredLocked();
        Status err = validateAccessLocked(sessionId, upstreamId, handleId);
        if (err != Status.OK) {
            return new ReadResult(err, errorMessage(err, handleId), 0, 0, 0, "");
        }
        Entry entry = entries.get(handleId);
        int total = entry.redactedLines.size();
        int safeStart = Math.max(1, Math.min(startLine, Math.max(1, total)));
        int safeLimit = Math.max(1, Math.min(limit, 200));
        int endLine = Math.min(total, safeStart + safeLimit - 1);

        StringBuilder sb = new StringBuilder();
        for (int lineNo = safeStart; lineNo <= endLine; lineNo++) {
            if (lineNo > safeStart) {
                sb.append('\n');
            }
            sb.append("L").append(lineNo).append(": ").append(entry.redactedLines.get(lineNo - 1));
        }
        return new ReadResult(Status.OK, "OK", total, safeStart, endLine, sb.toString());
    }

    public synchronized SearchResult search(String sessionId, String upstreamId, String handleId,
                                            String query, boolean regex, int contextLines, int maxMatches) {
        purgeExpiredLocked();
        Status err = validateAccessLocked(sessionId, upstreamId, handleId);
        if (err != Status.OK) {
            return new SearchResult(err, errorMessage(err, handleId), 0, List.of());
        }
        if (query == null || query.isEmpty()) {
            return new SearchResult(Status.INVALID_QUERY, "Query must not be empty", 0, List.of());
        }
        Pattern compiled = null;
        if (regex) {
            try {
                compiled = Pattern.compile(query, Pattern.CASE_INSENSITIVE);
            } catch (PatternSyntaxException ex) {
                return new SearchResult(Status.INVALID_QUERY, "Invalid regex: " + ex.getDescription(), 0, List.of());
            }
        }
        String lowerQuery = query.toLowerCase(Locale.ROOT);
        Entry entry = entries.get(handleId);
        int ctx = Math.max(0, Math.min(contextLines, 5));
        int cap = Math.max(1, Math.min(maxMatches, 50));

        List<SearchMatch> matches = new ArrayList<>();
        int totalMatches = 0;
        int totalLines = entry.redactedLines.size();

        for (int i = 0; i < totalLines; i++) {
            String line = entry.redactedLines.get(i);
            boolean hit = compiled != null
                    ? compiled.matcher(line).find()
                    : line.toLowerCase(Locale.ROOT).contains(lowerQuery);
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
                        snippet.append("L").append(j + 1).append(": ").append(entry.redactedLines.get(j));
                    }
                    matches.add(new SearchMatch(i + 1, snippet.toString()));
                }
            }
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
            if (expiredHandles.contains(handleId)) {
                return Status.HANDLE_EXPIRED;
            }
            if (evictedHandles.contains(handleId)) {
                return Status.HANDLE_EVICTED;
            }
            return Status.HANDLE_NOT_FOUND;
        }
        if (!entry.sessionId.equals(sessionId) || !entry.upstreamId.equals(upstreamId)) {
            return Status.ACCESS_DENIED;
        }
        if (!clock.instant().isBefore(entry.expiresAt)) {
            entries.remove(handleId);
            currentBytes -= entry.byteSize;
            recordTombstone(expiredHandles, handleId);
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
                recordTombstone(expiredHandles, e.getKey());
                it.remove();
            }
        }
    }

    private void recordTombstone(Set<String> set, String handleId) {
        if (set.size() >= 1024) {
            Iterator<String> it = set.iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        set.add(handleId);
    }

    private String errorMessage(Status status, String handleId) {
        return switch (status) {
            case ACCESS_DENIED -> "Access denied: handle does not belong to this session/upstream (" + handleId + ")";
            case HANDLE_EXPIRED -> "Handle expired (TTL exceeded): " + handleId;
            case HANDLE_EVICTED -> "Handle evicted due to cache capacity limit: " + handleId;
            case HANDLE_NOT_FOUND -> "Handle not found: " + handleId;
            case OVER_CAPACITY -> "Payload exceeded cache capacity limit and was not stored";
            default -> status.name();
        };
    }
}
