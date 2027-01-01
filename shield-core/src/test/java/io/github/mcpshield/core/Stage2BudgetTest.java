package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class Stage2BudgetTest {
    private static void assertUtf8(String text) {
        assertTrue(UTF_8.newEncoder().canEncode(text), "Unpaired surrogate");
        assertFalse(text.contains("\uFFFD"), "Unexpected replacement character");
    }

    @Test
    void exactFitRejectAndEvictUsePayloadBytesIncludingCrlf() {
        var store = new EvidenceStore(60, 1); // Effective minimum is 1024 bytes.
        String line = "故障🚀";
        String flood = (line + "\r\n").repeat(85) + "🚀";
        assertEquals(1024, flood.getBytes(UTF_8).length);
        var full = store.storeRedacted("s", "u", "logs", flood);
        assertEquals(EvidenceStore.Status.OK, full.status());
        assertEquals(1024, store.currentBytes());
        var rejected = store.storeRedacted("s", "u", "logs", flood + "x");
        assertEquals(EvidenceStore.Status.OVER_CAPACITY, rejected.status());
        assertEquals(1025, rejected.payloadBytes());
        assertNull(rejected.handleId());
        assertEquals(1024, store.currentBytes());

        var chunk = store.readChunk("s", "u", full.handleId(), Integer.MIN_VALUE, Integer.MAX_VALUE);
        assertEquals(86, chunk.totalLines());
        assertEquals(flood, chunk.content().replaceAll("(?m)^L\\d+: ", ""));
        assertUtf8(chunk.content());
        var hits = store.search("s", "u", full.handleId(), line, false, 1, 100);
        assertEquals(EvidenceStore.Status.OK, hits.status());
        assertEquals(85, hits.totalMatches());
        assertEquals(50, hits.matches().size());
        hits.matches().forEach(hit -> assertUtf8(hit.snippet()));

        var next = store.storeRedacted("s", "u", "logs", line);
        assertEquals(EvidenceStore.Status.OK, next.status());
        assertEquals(10, store.currentBytes());
        assertEquals(EvidenceStore.Status.HANDLE_EVICTED,
                store.readChunk("s", "u", full.handleId(), 1, 1).status());
    }

    @Test
    void duplicateFloodRetainsSourceCountsAndClipsOnlyWholeCodePoints() {
        var compressor = new JvmLogCompressor(List.of());
        String log = "java.lang.OutOfMemoryError: 堆🚀\r\n".repeat(4096)
                + "java.lang.OutOfMemoryError: " + "界🚀".repeat(150);
        var result = compressor.compress(log, "fixed", 0, "read", "search");
        String text = result.summaryText();
        assertEquals(4097, result.totalLines());
        assertTrue(text.contains("堆🚀 [repeated x4096, last L4096]"), text);
        assertTrue(text.contains("L4097: java.lang.OutOfMemoryError: 界🚀"));
        assertTrue(text.contains("[truncated"));
        assertFalse(text.contains("\r"));
        assertFalse(result.insufficientEvidence());
        assertTrue(text.getBytes(UTF_8).length <= 8192);
        assertUtf8(text);
    }

    @Test
    void warningIsIndependentOfBudgetCacheAndDuplicateSymptoms() {
        var compressor = new JvmLogCompressor(List.of(), Integer.MIN_VALUE);
        assertEquals(512, compressor.maxSummaryBytes());
        String flood = "HTTP 504 GET /支付/🚀\r\n".repeat(256);
        for (boolean incomplete : List.of(true, false)) {
            String log = flood + (incomplete ? "[output truncated]" : "Caused by: java.net.SocketTimeoutException: 超时🚀");
            for (String handle : new String[]{null, "ev_1234567890abcdef"}) {
                for (int cap : new int[]{Integer.MIN_VALUE, 0, 511, 512, 513, 767, 1023, 2049, 8192}) {
                    var result = compressor.compress(log, handle, 0, "read", "search", cap);
                    String text = result.summaryText();
                    assertEquals(result, compressor.compress(log, handle, 0, "read", "search", cap));
                    assertTrue(text.getBytes(UTF_8).length <= Math.max(512, cap));
                    assertUtf8(text);
                    assertEquals(incomplete, result.insufficientEvidence());
                    assertEquals(incomplete, text.contains("INSUFFICIENT_EVIDENCE_WARNING"), text);
                    assertTrue(text.contains(handle == null ? "NONE (OVER_CAPACITY)" : handle));
                    assertEquals(handle == null, text.contains("NOT cached"));
                }
            }
        }
    }
}
