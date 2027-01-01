package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class ProtocolConcurrencyAndStressTest {
    private static final int WORKERS = 16;
    private static final String PHONE = "13812345678";
    private static final String MASK = "[REDACTED:CN_MOBILE]";
    private static final ObjectMapper JSON = new ObjectMapper();

    private static ObjectNode object() {
        return JSON.createObjectNode();
    }

    private static ObjectNode result(String text) {
        var result = object();
        result.putArray("content").addObject().put("type", "text").put("text", text);
        return result;
    }

    private static String text(JsonNode response) {
        return response.at("/result/content/0/text").require().asText();
    }

    private static String handle(String summary) {
        String id = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst()
                .orElseThrow().substring("handle_id: ".length());
        assertTrue(id.matches("ev_[a-p]{20}"), id);
        return id;
    }

    private static class Session {
        final McpProtocolHandler handler;
        final String version;
        final int index;

        Session(int index, EvidenceStore store, long capacity) throws Exception {
            this.index = index;
            boolean modern = index % 2 == 1;
            version = modern ? "2026-07-28" : "2025-11-25";
            var config = new ShieldConfig(true, failClosed(), 512, Set.of(), Set.of(),
                    Set.of("logs", "typed", "unknown"), "shield_", 300, capacity, List.of(), null, 4096);
            handler = new McpProtocolHandler(config, new RedactionEngine(), store,
                    new JvmLogCompressor(List.of()), new StatsLogger(null), "s" + index, "up");
            var params = object();
            if (!modern) {
                params.put("protocolVersion", version).putObject("capabilities");
            }
            send(1, modern ? "server/discover" : "initialize", params);
            reply(1, object().put("protocolVersion", version).set("capabilities", object()));
            assertEquals(version, handler.getDetectedProtocol());
        }

        boolean failClosed() {
            return index % 4 >= 2;
        }

        McpProtocolHandler.Action request(int id, String method, ObjectNode params) throws Exception {
            if (version.equals("2026-07-28")) {
                params.putObject("_meta").put("protocolVersion", version);
            }
            return handler.onClientMessage(object().put("jsonrpc", "2.0").put("id", id)
                    .put("method", method).set("params", params).toString());
        }

        void send(int id, String method, ObjectNode params) throws Exception {
            var action = request(id, method, params);
            assertEquals(id, JSON.readTree(action.forwardToUpstream()).required("id").asInt());
        }

        JsonNode reply(int id, ObjectNode body) throws Exception {
            var envelope = object().put("jsonrpc", "2.0").put("id", id);
            envelope.set(body.has("code") ? "error" : "result", body);
            var response = JSON.readTree(handler.onUpstreamMessage(envelope.toString()).respondToClient());
            assertEquals(id, response.required("id").asInt());
            assertFalse(response.toString().contains(PHONE));
            return response;
        }

        void firstPage() throws Exception {
            send(2, "tools/list", object());
            var page = object().put("nextCursor", "shared-cursor");
            page.putArray("tools").addObject().put("name", "logs");
            assertEquals(page, reply(2, page).get("result"));
        }

        void lastPage() throws Exception {
            send(3, "tools/list", object().put("cursor", "shared-cursor"));
            var page = object();
            page.putArray("tools").addObject().put("name", "typed").putObject("outputSchema").put("type", "object");
            var tools = reply(3, page).at("/result/tools");
            assertEquals(3, tools.size());
            assertEquals("shield_read_chunk", tools.get(1).path("name").asText());
            assertEquals("shield_search_output", tools.get(2).path("name").asText());
        }

        void call(int id, String name) throws Exception {
            send(id, "tools/call", object().put("name", name).set("arguments", object()));
        }

        String compress(int id, String log) throws Exception {
            call(id, "logs");
            return text(reply(id, result(log)));
        }

        String read(int id, String key, boolean denied) throws Exception {
            var params = object().put("name", "shield_read_chunk");
            params.putObject("arguments").put("handle_id", key).put("start_line", 2).put("limit", 2);
            var action = request(id, "tools/call", params);
            assertNull(action.forwardToUpstream());
            var response = JSON.readTree(action.respondToClient());
            assertEquals(id, response.required("id").asInt());
            assertEquals(denied, response.at("/result/isError").asBoolean());
            return text(response);
        }
    }

    interface Scenario {
        void run(Session session, CyclicBarrier barrier) throws Exception;
    }

    private void concurrent(Scenario scenario) throws Exception {
        long capacity = 4L * 1024 * 1024;
        var store = new EvidenceStore(300, capacity);
        var barrier = new CyclicBarrier(WORKERS);
        try (var pool = Executors.newFixedThreadPool(WORKERS)) {
            var futures = IntStream.range(0, WORKERS).mapToObj(i -> pool.submit(() -> {
                var session = new Session(i, store, capacity);
                barrier.await(30, TimeUnit.SECONDS);
                scenario.run(session, barrier);
                assertEquals(session.version, session.handler.getDetectedProtocol());
                assertTrue(session.handler.pendingClientIds().isEmpty());
                return null;
            })).toList();
            for (var future : futures) {
                future.get(60, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void interleavedCallsAndVirtualReadsIsolateEverySession() throws Exception {
        var ids = ConcurrentHashMap.<String>newKeySet();
        var keys = new String[WORKERS];
        concurrent((s, barrier) -> {
            s.firstPage();
            s.lastPage();
            String marker = "java.lang.IllegalStateException: worker-" + s.index;
            String log = "begin\n" + marker + "\ncontact " + PHONE + "\n" + "INFO padding\n".repeat(200);
            String expected = "L2: " + marker + "\nL3: contact " + MASK;
            String baseline = null;
            for (int round = 0; round < 4; round++) {
                int id = 100 * (round + 1);
                String summary = s.compress(id, log);
                String key = handle(summary);
                assertTrue(ids.add(key));
                assertTrue(summary.contains("L2: " + marker), summary);
                String normalized = summary.replace(key, "<handle>");
                if (baseline == null) baseline = normalized;
                assertEquals(baseline, normalized);
                keys[s.index] = key;
                barrier.await(30, TimeUnit.SECONDS);
                s.call(id + 1, "logs");
                assertEquals("[EVIDENCE CHUNK handle=" + key + " lines=L2-L3 of 204]\n" + expected,
                        s.read(id + 2, key, false));
                for (int i = 0; i < WORKERS; i++) {
                    if (i == s.index) continue;
                    assertEquals("[ACCESS_DENIED] Access denied for handle " + keys[i]
                            + " (session or upstream mismatch).", s.read(id + 3 + i, keys[i], true));
                }
                String second = text(s.reply(id + 1, result(log)));
                String other = handle(second);
                assertTrue(ids.add(other));
                assertEquals(baseline, second.replace(other, "<handle>"));
                barrier.await(30, TimeUnit.SECONDS);
            }
        });
        assertEquals(128, ids.size());
    }

    @Test
    void paginatedDiscoveryAndStrictContractsPreserveResponseShape() throws Exception {
        concurrent((s, barrier) -> {
            String raw = "INFO detail\n".repeat(100) + PHONE;
            String safe = raw.replace(PHONE, MASK);
            s.firstPage();
            s.call(4, "logs");
            barrier.await(30, TimeUnit.SECONDS);
            s.lastPage();
            assertEquals(result(safe), s.reply(4, result(raw)).get("result"));
            for (int id = 5; id <= 12; id++) {
                s.call(id, id == 5 ? "unknown" : id == 6 ? "typed" : "logs");
            }
            var error = object().put("code", -32000).put("message", raw);
            assertEquals(object().put("code", -32000).put("message", safe), s.reply(12, error).get("error"));
            for (int id = 11; id >= 5; id--) {
                var body = result(raw);
                switch (id) {
                    case 11 -> body.putArray("content").addObject().put("type", "image")
                            .put("mimeType", "image/png").put("data", "YWJj".repeat(200));
                    case 10 -> body.put("isError", true);
                    case 9 -> body.withArray("content").addObject().put("type", "image")
                            .put("mimeType", "image/png").put("data", "YWJj");
                    case 8 -> body.withArray("content").addObject().put("type", "text").put("text", "extra");
                    case 7 -> body.putObject("structuredContent").put("value", 42);
                }
                var response = s.reply(id, body);
                if (s.failClosed() && id != 5) {
                    assertEquals(-32010, response.at("/error/code").asInt());
                    assertFalse(response.has("result"));
                } else {
                    if (id != 11) ((ObjectNode) body.at("/content/0")).put("text", safe);
                    assertEquals(body, response.get("result"));
                }
            }
            handle(s.compress(13, raw));
        });
    }

    @Test
    void twoMiBSingleLineRejectedWithoutDisturbingLruOrSplittingUnicode() throws Exception {
        var store = new EvidenceStore(300, 1024);
        var s = new Session(0, store, 1024);
        s.firstPage();
        s.lastPage();
        String a = store.storeRedacted("s0", "up", "logs", "a".repeat(512)).handleId();
        String b = store.storeRedacted("s0", "up", "logs", "b".repeat(512)).handleId();
        String line = "ERROR:  " + "🚀".repeat(524286);
        assertEquals(2 * 1024 * 1024, line.getBytes(UTF_8).length);
        var rejected = store.storeRedacted("s0", "up", "logs", line);
        assertEquals(EvidenceStore.Status.OVER_CAPACITY, rejected.status());
        assertNull(rejected.handleId());
        String summary = s.compress(4, line);
        assertTrue(summary.contains("handle_id: NONE (OVER_CAPACITY)"));
        assertTrue(summary.contains("🚀"));
        assertTrue(UTF_8.newEncoder().canEncode(summary));
        assertFalse(summary.contains("\uFFFD"));
        assertTrue(summary.getBytes(UTF_8).length <= 4096);
        assertEquals(1024, store.currentBytes());
        assertEquals("L1: " + "b".repeat(512), store.readChunk("s0", "up", b, 1, 1).content());
        assertEquals("L1: " + "a".repeat(512), store.readChunk("s0", "up", a, 1, 1).content());
        assertEquals(EvidenceStore.Status.ACCESS_DENIED, store.readChunk("foreign", "up", b, 1, 1).status());
        store.storeRedacted("s0", "up", "logs", "c");
        assertEquals(EvidenceStore.Status.HANDLE_EVICTED, store.readChunk("s0", "up", b, 1, 1).status());
        assertEquals(EvidenceStore.Status.OK, store.readChunk("s0", "up", a, 1, 1).status());
    }

    @Test
    void duplicateHandleCannotOverwriteAnotherSession() {
        var store = new EvidenceStore(300, 1024, Clock.systemUTC(), 256, 2000000, 500, () -> "duplicate");
        var a = store.storeRedacted("a", "up", "logs", "first");
        var b = store.storeRedacted("b", "up", "logs", "second");
        assertNotEquals(a.handleId(), b.handleId());
        assertEquals("L1: first", store.readChunk("a", "up", a.handleId(), 1, 1).content());
        assertEquals("L1: second", store.readChunk("b", "up", b.handleId(), 1, 1).content());
        assertEquals(11, store.currentBytes());
    }
}
