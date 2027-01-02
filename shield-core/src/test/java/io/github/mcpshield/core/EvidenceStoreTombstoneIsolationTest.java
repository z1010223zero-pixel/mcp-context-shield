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

    @Test
    void mixedHighChurnKeepsRetiredHandlesUniqueForOriginalOwnerReadAndSearch() {
        // Case A: 1 expired anchor followed by 2200 LRU evictions (> old 2048 separate-set cap),
        // then deterministic supplier attempts to re-issue the expired anchor handle.
        MutableClock clockA = new MutableClock(Instant.parse("2027-01-02T01:00:00Z"));
        Deque<String> suppliedA = new ArrayDeque<>();
        suppliedA.add("ev_expired_anchor");
        EvidenceStore storeA = new EvidenceStore(10L, 1024L, clockA, 256, 10_000L, 200L,
                () -> suppliedA.isEmpty() ? EvidenceStore.defaultHandleIdGenerator() : suppliedA.removeFirst());

        var expiredAnchor = storeA.storeRedacted("s1", "u1", "fetch_log", "original expired evidence");
        assertEquals("ev_expired_anchor", expiredAnchor.handleId());
        clockA.advanceSeconds(11L);
        assertEquals(EvidenceStore.Status.HANDLE_EXPIRED,
                storeA.readChunk("s1", "u1", "ev_expired_anchor", 1, 10).status());

        String bigPayload = "x".repeat(700);
        for (int i = 0; i < 2200; i++) {
            var churn = storeA.storeRedacted("s2", "u2", "fetch_log", bigPayload);
            assertEquals(EvidenceStore.Status.OK, churn.status());
        }
        assertTrue(storeA.currentBytes() <= 1024L);

        // Attempt to collide with retained expired handle for both original and another owner
        suppliedA.add("ev_expired_anchor");
        var freshSameOwner = storeA.storeRedacted("s1", "u1", "fetch_log", "new unrelated evidence");
        assertEquals(EvidenceStore.Status.OK, freshSameOwner.status());
        assertNotEquals("ev_expired_anchor", freshSameOwner.handleId());

        suppliedA.add("ev_expired_anchor");
        var freshOtherOwner = storeA.storeRedacted("s2", "u2", "fetch_log", "other unrelated evidence");
        assertEquals(EvidenceStore.Status.OK, freshOtherOwner.status());
        assertNotEquals("ev_expired_anchor", freshOtherOwner.handleId());

        // Original owner read & search on retired handle MUST still report HANDLE_EXPIRED, never new evidence
        var readExpired = storeA.readChunk("s1", "u1", "ev_expired_anchor", 1, 10);
        assertEquals(EvidenceStore.Status.HANDLE_EXPIRED, readExpired.status());
        assertTrue(readExpired.content().isEmpty());
        var searchExpired = storeA.search("s1", "u1", "ev_expired_anchor", "unrelated", false, 0, 10);
        assertEquals(EvidenceStore.Status.HANDLE_EXPIRED, searchExpired.status());
        assertTrue(searchExpired.matches().isEmpty());
        assertEquals(EvidenceStore.Status.HANDLE_NOT_FOUND,
                storeA.readChunk("s2", "u1", "ev_expired_anchor", 1, 10).status());

        // Case B: symmetric — 1 evicted anchor followed by 2200 expirations, then deterministic collision attempt.
        MutableClock clockB = new MutableClock(Instant.parse("2027-01-02T02:00:00Z"));
        Deque<String> suppliedB = new ArrayDeque<>();
        suppliedB.add("ev_evicted_anchor");
        EvidenceStore storeB = new EvidenceStore(10L, 1024L, clockB, 256, 10_000L, 200L,
                () -> suppliedB.isEmpty() ? EvidenceStore.defaultHandleIdGenerator() : suppliedB.removeFirst());

        var evictedAnchor = storeB.storeRedacted("s1", "u1", "fetch_log", "y".repeat(700));
        assertEquals("ev_evicted_anchor", evictedAnchor.handleId());
        var evictor = storeB.storeRedacted("s2", "u2", "fetch_log", "z".repeat(700));
        assertEquals(EvidenceStore.Status.OK, evictor.status());
        assertEquals(EvidenceStore.Status.HANDLE_EVICTED,
                storeB.readChunk("s1", "u1", "ev_evicted_anchor", 1, 10).status());

        for (int i = 0; i < 2200; i++) {
            clockB.advanceSeconds(11L);
            var churn = storeB.storeRedacted("s2", "u2", "fetch_log", "ephemeral-" + i);
            assertEquals(EvidenceStore.Status.OK, churn.status());
        }
        assertTrue(storeB.currentBytes() <= 1024L);

        suppliedB.add("ev_evicted_anchor");
        var freshAfterEvict = storeB.storeRedacted("s1", "u1", "fetch_log", "replacement evidence");
        assertEquals(EvidenceStore.Status.OK, freshAfterEvict.status());
        assertNotEquals("ev_evicted_anchor", freshAfterEvict.handleId());

        var readEvicted = storeB.readChunk("s1", "u1", "ev_evicted_anchor", 1, 10);
        assertEquals(EvidenceStore.Status.HANDLE_EVICTED, readEvicted.status());
        assertTrue(readEvicted.content().isEmpty());
        var searchEvicted = storeB.search("s1", "u1", "ev_evicted_anchor", "replacement", false, 0, 10);
        assertEquals(EvidenceStore.Status.HANDLE_EVICTED, searchEvicted.status());
        assertTrue(searchEvicted.matches().isEmpty());
        assertEquals(EvidenceStore.Status.HANDLE_NOT_FOUND,
                storeB.readChunk("s1", "u2", "ev_evicted_anchor", 1, 10).status());
    }
}
