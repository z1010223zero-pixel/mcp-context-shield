package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class EvidenceStoreTombstoneIsolationTest {

    private static final class MutableClock extends Clock {
        private Instant current;

        MutableClock(Instant initial) {
            this.current = initial;
        }

        void advanceSeconds(long seconds) {
            this.current = this.current.plusSeconds(seconds);
        }

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return current; }
    }

    @Test
    void expiredAndEvictedTombstonesDoNotLeakAcrossSessionsOrUpstreams() {
        MutableClock clock = new MutableClock(Instant.parse("2027-01-02T00:00:00Z"));
        EvidenceStore store = new EvidenceStore(10L, 1024L, clock);

        // 1. Expired handle
        var exp = store.storeRedacted("s1", "u1", "fetch_log", "hello");
        assertEquals(EvidenceStore.Status.OK, exp.status());
        clock.advanceSeconds(11L);
        assertEquals(EvidenceStore.Status.HANDLE_EXPIRED,
                store.readChunk("s1", "u1", exp.handleId(), 1, 10).status());
        assertEquals(EvidenceStore.Status.HANDLE_NOT_FOUND,
                store.readChunk("s2", "u1", exp.handleId(), 1, 10).status());
        assertEquals(EvidenceStore.Status.HANDLE_NOT_FOUND,
                store.readChunk("s1", "u2", exp.handleId(), 1, 10).status());

        // 2. LRU-evicted handle
        var first = store.storeRedacted("s1", "u1", "fetch_log", "a".repeat(700));
        var second = store.storeRedacted("s2", "u2", "fetch_log", "b".repeat(700));
        assertEquals(EvidenceStore.Status.OK, first.status());
        assertEquals(EvidenceStore.Status.OK, second.status());
        assertEquals(EvidenceStore.Status.HANDLE_EVICTED,
                store.readChunk("s1", "u1", first.handleId(), 1, 10).status());
        assertEquals(EvidenceStore.Status.HANDLE_NOT_FOUND,
                store.readChunk("s2", "u1", first.handleId(), 1, 10).status());
        assertEquals(EvidenceStore.Status.HANDLE_NOT_FOUND,
                store.readChunk("s1", "u2", first.handleId(), 1, 10).status());
    }

    @Test
    void nullBlankOrTombstonedSuppliedHandlesFallBackToSafeGenerator() {
        MutableClock clock = new MutableClock(Instant.parse("2027-01-02T00:00:00Z"));
        Deque<String> supplied = new ArrayDeque<>(List.of("ev_firsthandle", "   ", "ev_firsthandle"));
        EvidenceStore store = new EvidenceStore(10L, 1024L, clock, 256, 10_000L, 200L,
                () -> supplied.isEmpty() ? null : supplied.removeFirst());

        var r1 = store.storeRedacted("s1", "u1", "fetch_log", "one");
        assertEquals("ev_firsthandle", r1.handleId());
        clock.advanceSeconds(11L);
        // Trigger expiry tombstone for ev_firsthandle
        assertEquals(EvidenceStore.Status.HANDLE_EXPIRED,
                store.readChunk("s1", "u1", r1.handleId(), 1, 5).status());

        var r2 = store.storeRedacted("s1", "u1", "fetch_log", "two");
        assertNotNull(r2.handleId());
        assertFalse(r2.handleId().isBlank());
        assertNotEquals("ev_firsthandle", r2.handleId());

        var r3 = store.storeRedacted("s1", "u1", "fetch_log", "three");
        assertNotNull(r3.handleId());
        assertNotEquals("ev_firsthandle", r3.handleId());

        var r4 = store.storeRedacted("s1", "u1", "fetch_log", "four");
        assertNotNull(r4.handleId());
        assertFalse(r4.handleId().isBlank());
    }
}
