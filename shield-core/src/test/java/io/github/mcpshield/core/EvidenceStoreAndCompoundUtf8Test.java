package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;

import static io.github.mcpshield.core.EvidenceStore.Status.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class EvidenceStoreAndCompoundUtf8Test {
    private static final String OOM = "Caused by: java.lang.OutOfMemoryError: 堆不足🚀";
    private static final String SECRET = "privateFixtureValue";
    private static final Pattern ANCHOR = Pattern.compile("L(\\d+): (.*)");

    @Test
    void springCauseAndOomCountEachPhysicalLineOnlyOnce() {
        var compressor = new JvmLogCompressor(List.of());
        String log = "APPLICATION FAILED TO START\r\n" + OOM;
        String once = compressor.compress(log, "fixed", 0, "read_chunk", "search").summaryText();
        assertTrue(once.contains("L2: " + OOM), once);
        assertFalse(once.contains("[repeated"), once);
        String twice = compressor.compress(log + "\r\n" + OOM, "fixed", 0, "read_chunk", "search").summaryText();
        assertTrue(twice.contains("L2: " + OOM + " [repeated x2, last L3]"), twice);
    }

    @Test
    void compoundFaultsKeepRedactedReadChunkAnchorsAcrossUtf8Boundaries() {
        String raw = String.join("\r\n",
                "APPLICATION FAILED TO START",
                "BeanCreationException: 初始化 password=" + SECRET,
                OOM + "界🚀".repeat(180),
                "",
                "Found one Java-level deadlock:",
                "\"甲🚀\":", "  waiting to lock monitor 0x01",
                "\"乙🚀\":", "  waiting to lock monitor 0x02",
                "HTTP 503 GET https://api.internal/支付?token=" + SECRET,
                "Caused by: java.net.SocketTimeoutException: 超时🚀",
                "[0.9s][info][gc] GC(1) Pause Full 600ms", "");
        var red = new RedactionEngine().redactLogText(raw);
        String safe = red.redactedText();
        assertFalse(safe.contains(SECRET));
        assertTrue(red.redactionCount() >= 2);
        String[] lines = safe.split("\r\n", -1);
        assertEquals(13, lines.length);
        var store = new EvidenceStore(300, 4096);
        String id = put(store, "s", safe);
        var compressor = new JvmLogCompressor(List.of());
        boolean exactFit = false;
        for (int cap : new int[]{512, 513, 514, 515, 516, 517, 518, 767, 1023, 1536, 2048}) {
            var result = compressor.compress(safe, id, red.redactionCount(), "read_chunk", "search", cap);
            assertEquals(result, compressor.compress(safe, id, red.redactionCount(), "read_chunk", "search", cap));
            assertEquals(lines.length, result.totalLines());
            assertTrue(result.hasLockContention());
            assertFalse(result.insufficientEvidence());
            String summary = result.summaryText();
            int bytes = summary.getBytes(UTF_8).length;
            assertTrue(bytes <= cap, summary);
            exactFit |= bytes == cap;
            if (cap <= 518) {
                assertTrue(summary.contains("L3: " + OOM) && summary.contains("[truncated"), summary);
            }
            assertTrue(UTF_8.newEncoder().canEncode(summary));
            assertFalse(summary.contains("\uFFFD") || summary.contains("\r") || summary.contains(SECRET));
            assertTrue(summary.contains(id) && summary.contains("read_chunk"), summary);
            var anchors = ANCHOR.matcher(summary);
            int count = 0;
            while (anchors.find()) {
                int n = Integer.parseInt(anchors.group(1));
                var chunk = store.readChunk("s", "up", id, n, 1);
                assertEquals(OK, chunk.status());
                assertEquals("L" + n + ": " + lines[n - 1] + (n < lines.length ? "\r" : ""), chunk.content());
                String text = anchors.group(2);
                int cut = text.indexOf("... [truncated");
                if (cut >= 0) {
                    assertTrue(lines[n - 1].startsWith(text.substring(0, cut)), anchors.group());
                } else {
                    assertEquals(lines[n - 1], text);
                }
                count++;
            }
            assertTrue(count > 0, summary);
            if (cap == 2048) {
                for (int n : new int[]{1, 2, 5, 10, 11, 12}) {
                    assertTrue(summary.contains("L" + n + ": " + lines[n - 1]), summary);
                }
                assertTrue(summary.contains("L3: " + OOM + "界🚀"), summary);
            }
        }
        assertTrue(exactFit, "Expected at least one exact UTF-8 boundary");
    }

    private static String put(EvidenceStore store, String session, String text) {
        var result = store.storeRedacted(session, "up", "logs", text);
        assertEquals(OK, result.status());
        assertEquals(text.getBytes(UTF_8).length, result.payloadBytes());
        return result.handleId();
    }

    @Test
    void searchAndReadProtectHotEntriesAcrossMultipleEvictions() {
        var store = new EvidenceStore(300, 1024);
        String hot = put(store, "s", "🚀");
        String cold = put(store, "s", "a");
        String large = put(store, "s", "界".repeat(339));
        String tiny = put(store, "s", "bb");
        assertEquals(1, store.search("s", "up", hot, "🚀", false, 0, 1).totalMatches());
        assertEquals(ACCESS_DENIED, store.search("s", "other", cold, "a", false, 0, 1).status());
        put(store, "s", "x");
        assertEquals(HANDLE_EVICTED, store.readChunk("s", "up", cold, 1, 1).status());
        assertEquals(OK, store.readChunk("s", "up", large, 1, 1).status());
        put(store, "s", "123456");
        assertEquals(1024, store.currentBytes());
        for (String id : List.of(tiny, hot)) {
            assertEquals(HANDLE_EVICTED, store.readChunk("s", "up", id, 1, 1).status());
        }
        assertEquals(OK, store.readChunk("s", "up", large, 1, 1).status());
    }

    @Test
    void emptyAndBlankEntriesRespectSessionCleanupAndReleasedCapacity() {
        var store = new EvidenceStore(300, 1024);
        String empty = put(store, "a", "");
        String blank = put(store, "a", " \t\r\n");
        String keep = put(store, "ab", "🚀".repeat(255));
        assertEquals("L1: ", store.readChunk("a", "up", empty, 1, 2).content());
        assertEquals("L1:  \t\r\nL2: ", store.readChunk("a", "up", blank, 1, 2).content());
        assertEquals(1024, store.currentBytes());
        store.clearSession("a");
        store.clearSession("a");
        assertEquals(1020, store.currentBytes());
        for (String id : List.of(empty, blank)) {
            assertEquals(HANDLE_NOT_FOUND, store.readChunk("a", "up", id, 1, 1).status());
        }
        put(store, "a", "🚀");
        assertEquals(OK, store.readChunk("ab", "up", keep, 1, 1).status());
        store.clearSession("ab");
        assertEquals(4, store.currentBytes());
    }

    @Test
    void exactFitSingleLineSurvivesOneByteOversizeRejection() {
        int cap = 1 << 20;
        var store = new EvidenceStore(300, cap);
        String line = "🚀".repeat(cap / 4);
        String id = put(store, "s", line);
        var rejected = store.storeRedacted("s", "up", "logs", line + "x");
        assertEquals(OVER_CAPACITY, rejected.status());
        assertNull(rejected.handleId());
        assertEquals(cap, store.currentBytes());
        var chunk = store.readChunk("s", "up", id, 1, 200);
        assertEquals(1, chunk.totalLines());
        assertEquals("L1: " + line, chunk.content());
        put(store, "s", "x");
        assertEquals(HANDLE_EVICTED, store.readChunk("s", "up", id, 1, 1).status());
        assertEquals(1, store.currentBytes());
    }
}
