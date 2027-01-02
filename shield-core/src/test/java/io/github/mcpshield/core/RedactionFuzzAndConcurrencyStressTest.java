package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Random;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static io.github.mcpshield.core.EvidenceStore.Status.*;
import static org.junit.jupiter.api.Assertions.*;

class RedactionFuzzAndConcurrencyStressTest {
    private static final int SESSIONS = 8;
    private static final int WORKERS = 2 * SESSIONS;
    private static final int PAYLOAD_BYTES = 128;

    record Sample(String format, String input, String preserved) {
        @Override public String toString() {
            return format;
        }
    }

    static Stream<Sample> samples() {
        var random = new Random(66);
        var cases = Stream.<Sample>builder();
        for (int i = 0; i < 16; i++) {
            String key = List.of("password", "client_secret", "access-token", "ApiKey",
                    "refreshToken", "pwd", "SECRET", "session_token").get(i % 8);
            String nl = i < 8 ? "\n" : "\r\n";
            String value = "Canary" + Long.toHexString(random.nextLong());
            String tail = "HiddenTail" + i;
            String json = "{\"event\":[{\"" + key + "\":\"" + value + "\\\"" + tail + "\",\"code\":503}]}";
            cases.add(new Sample("nested", json, "503"));
            cases.add(new Sample("escaped", json.replace("\\", "\\\\").replace("\"", "\\\""), "503"));
            cases.add(new Sample("compound", "{\"" + key + "\":[{\"id\":\"" + value + "\"}],\"ok\":true}", "true"));
            cases.add(new Sample("yaml", "db:" + nl + "  " + key + ": '" + value + "''" + tail + "' # retry", "# retry"));
            cases.add(new Sample("yaml prefix", key + ": 'null''" + value + "' # retry", "# retry"));
            cases.add(new Sample("truncated yaml", key + ": '" + value + "''" + tail, key));
            cases.add(new Sample("query", "GET /orders?trace=" + value + "&id=" + tail + " HTTP/2", "HTTP/2"));
            cases.add(new Sample("encoded", key + "%3D" + value + "%26code=503", "code=503"));
            cases.add(new Sample("header", "Authorization: Bearer " + value + nl + "Host: local", "Host: local"));
            cases.add(new Sample("cookie", "Cookie: sid=" + value + "; id=" + tail + nl + "status=200", "status=200"));
            cases.add(new Sample("frame", "at app.Db.open(Db.java:42) (" + key + "=" + value + ", retries=2)", "retries=2"));
            cases.add(new Sample("quoted arg", "args: --" + key + "=\"" + value + ", " + tail + "\" --debug", "--debug"));
            String pem = "-----BEGIN RSA PRIVATE KEY";
            cases.add(new Sample("pem", pem + "-----" + nl + value + nl + "-----END RSA PRIVATE KEY-----" + nl + "done", "done"));
            cases.add(new Sample("fragment", "boot " + pem + "--" + nl + value + nl + tail, "boot"));
            cases.add(new Sample("truncated json", "{\"" + key + "\":\"" + value + "\\", key));
            cases.add(new Sample("truncated token", "X-Auth-Token: " + value.substring(0, 7), "X-Auth-Token"));
            cases.add(new Sample("unicode", "服务🚀 " + key + "=\"密钥" + value + " λ" + tail + "\" 終", "服务🚀"));
            cases.add(new Sample("jdbc", "jdbc:postgresql://" + value + ":" + tail + "@[::1]/db", "@[::1]/db"));
        }
        return cases.build();
    }

    @ParameterizedTest(name = "{index} {0}")
    @MethodSource("samples")
    void redactsEveryFragmentAndKeepsEvidence(Sample sample) {
        var engine = new RedactionEngine();
        var result = engine.redactLogText(sample.input());
        String text = result.redactedText();
        assertTrue(result.redactionCount() > 0 && text.contains("[REDACTED:"), text);
        assertFalse(text.contains("Canary") || text.contains("HiddenTail") || text.contains("密钥"), text);
        assertTrue(text.contains(sample.preserved()), text);
        assertEquals(sample.input().lines().count(), text.lines().count());
        assertEquals(result, engine.redactLogText(sample.input()));
    }

    private static String session(int worker) {
        return "session-" + worker % SESSIONS;
    }

    private static String marker(int worker, int round) {
        return "worker-" + worker + "-round-" + round;
    }

    @Test
    void concurrentReadsSearchesAndEvictionsStaySessionScoped() throws Exception {
        long capacity = WORKERS * PAYLOAD_BYTES;
        var store = new EvidenceStore(300, capacity);
        var barrier = new CyclicBarrier(WORKERS);
        var handles = new String[WORKERS];
        try (var pool = Executors.newFixedThreadPool(WORKERS)) {
            var tasks = IntStream.range(0, WORKERS).mapToObj(worker -> pool.submit(() -> {
                String owner = session(worker);
                barrier.await(10, TimeUnit.SECONDS);
                for (int round = 0; round < 128; round++) {
                    // Exactly one generation fits. Only new entries are promoted during writes.
                    String old = handles[worker];
                    String line = marker(worker, round);
                    String payload = line + "\n" + ".".repeat(PAYLOAD_BYTES - line.length() - 1);
                    var saved = store.storeRedacted(owner, "up", "logs", payload);
                    assertEquals(OK, saved.status());
                    handles[worker] = saved.handleId();
                    assertEquals("L1: " + line, store.readChunk(owner, "up", saved.handleId(), 1, 1).content());
                    assertTrue(store.currentBytes() <= capacity);
                    barrier.await(10, TimeUnit.SECONDS);

                    int peer = (worker + SESSIONS) % WORKERS;
                    String expected = "L1: " + marker(peer, round);
                    assertEquals(expected, store.readChunk(owner, "up", handles[peer], 1, 1).content());
                    boolean regex = round % 2 == 0;
                    String query = regex ? "^worker-[0-9]+" : "worker-";
                    var hit = store.search(owner, "up", handles[peer], query, regex, 0, 1);
                    assertEquals(OK, hit.status());
                    assertEquals(1, hit.totalMatches());
                    assertEquals(List.of(new EvidenceStore.SearchMatch(1, expected)), hit.matches());

                    String foreign = handles[(worker + 1 + round % (SESSIONS - 1)) % WORKERS];
                    assertUnavailable(store, owner, foreign, ACCESS_DENIED);
                    if (old != null) assertUnavailable(store, owner, old, HANDLE_EVICTED);
                    barrier.await(10, TimeUnit.SECONDS);
                }
                return null;
            })).toList();
            for (var task : tasks) task.get(60, TimeUnit.SECONDS);
        }
        assertEquals(capacity, store.currentBytes());
    }

    private static void assertUnavailable(EvidenceStore store, String session, String handle, EvidenceStore.Status status) {
        var read = store.readChunk(session, "up", handle, 1, 2);
        assertEquals(status, read.status());
        assertEquals("", read.content());
        assertEquals(0, read.totalLines());
        var search = store.search(session, "up", handle, "worker-", false, 1, 2);
        assertEquals(status, search.status());
        assertEquals(0, search.totalMatches());
        assertTrue(search.matches().isEmpty());
    }
}
