package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.management.HotSpotDiagnosticMXBean;
import io.github.mcpshield.core.EvidenceStore;
import io.github.mcpshield.core.JvmLogCompressor;
import io.github.mcpshield.core.McpProtocolHandler;
import io.github.mcpshield.core.RedactionEngine;
import io.github.mcpshield.core.ShieldConfig;
import io.github.mcpshield.core.StatsLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.io.PrintStream;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(value = 25, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class StdioFramingAndCancellationEdgeTest {
    private static final String SECRET = "OpaqueCanaryT709911";
    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir Path temp;

    /**
     * Pure-JVM fake upstream MCP server (no python3 / shell dependency).
     */
    public static class Peer {
        public static void main(String[] args) throws Exception {
            BufferedReader in = new BufferedReader(new InputStreamReader(System.in, UTF_8));
            String mode = args[0];
            switch (mode) {
                case "record" -> {
                    Path log = Path.of(args[1]);
                    StringBuilder received = new StringBuilder();
                    String line;
                    while ((line = in.readLine()) != null) {
                        received.append(line).append('\n');
                        JsonNode node = JSON.readTree(line);
                        if (node.isObject() && node.has("id") && !node.get("id").isNull() && node.has("method")) {
                            String method = node.get("method").asText();
                            if ("tools/call".equals(method)) {
                                String name = node.path("params").path("name").asText("");
                                if ("deny_me".equals(name)) {
                                    // Should never be reached when policy blocks batch/direct calls.
                                    System.exit(42);
                                }
                                emit("{\"jsonrpc\":\"2.0\",\"id\":" + node.get("id")
                                        + ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok:" + name + "\"}]}}");
                            } else {
                                emit("{\"jsonrpc\":\"2.0\",\"id\":" + node.get("id") + ",\"result\":{\"echo\":true}}");
                            }
                        }
                    }
                    Files.writeString(log, received.toString(), UTF_8);
                }
                case "large_echo" -> {
                    String line;
                    while ((line = in.readLine()) != null) {
                        JsonNode node = JSON.readTree(line);
                        String payload = node.path("params").path("payload").asText("");
                        emit("{\"jsonrpc\":\"2.0\",\"id\":" + node.get("id")
                                + ",\"result\":{\"len\":" + payload.length() + "}}");
                    }
                }
                case "eof_mid_response" -> {
                    String line = in.readLine();
                    if (line != null) {
                        System.out.print("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"secret\":\"" + SECRET);
                        System.out.flush();
                        System.out.close();
                    }
                    // Wait for stdin close so proxy sees EOF mid-response before process exit.
                    in.readLine();
                }
                case "control_burst" -> {
                    String line;
                    while ((line = in.readLine()) != null) {
                        JsonNode node = JSON.readTree(line);
                        if (node.has("id")) {
                            emit("{\"jsonrpc\":\"2.0\",\"id\":" + node.get("id")
                                    + ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ctl\\u0007\\u001bok\"}]}}");
                        }
                    }
                }
                default -> System.exit(9);
            }
        }

        private static void emit(String jsonLine) {
            System.out.print(jsonLine + "\n");
            System.out.flush();
        }
    }

    private List<String> peerCmd(String... args) {
        String java = Path.of(System.getProperty("java.home"), "bin", File.separatorChar == '\\' ? "java.exe" : "java").toString();
        String cp = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        var cmd = new java.util.ArrayList<>(List.of(java, "-cp", cp, Peer.class.getName()));
        cmd.addAll(List.of(args));
        return cmd;
    }

    private record RunResult(int exitCode, List<JsonNode> lines, String stderr) {}

    private RunResult runProxy(ShieldConfig cfg, List<String> cmd, String clientInput, int maxFrameChars, boolean waitWithOpenPipe) throws Exception {
        var runner = new StdioProxyRunner(cfg, cmd, 3000, 1000, maxFrameChars, 512);
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        int code;
        if (!waitWithOpenPipe) {
            code = runner.run(new ByteArrayInputStream(clientInput.getBytes(UTF_8)), out, new PrintStream(err, true, UTF_8));
        } else {
            try (var in = new PipedInputStream(4096);
                 var w = new PipedOutputStream(in)) {
                w.write(clientInput.getBytes(UTF_8));
                w.flush();
                code = runner.run(in, out, new PrintStream(err, true, UTF_8));
            }
        }
        String outText = out.toString(UTF_8);
        String errText = err.toString(UTF_8);
        assertFalse(outText.contains(SECRET), "secret leaked to stdout");
        assertFalse(errText.contains(SECRET), "secret leaked to stderr");
        if (cfg.statsLogPath() != null && Files.exists(Path.of(cfg.statsLogPath()))) {
            assertFalse(Files.readString(Path.of(cfg.statsLogPath()), UTF_8).contains(SECRET), "secret leaked to stats");
        }
        List<JsonNode> parsed = new java.util.ArrayList<>();
        for (String line : outText.split("\\R")) {
            if (!line.isBlank()) {
                parsed.add(JSON.readTree(line));
            }
        }
        Path dump = temp.resolve("threads-" + System.nanoTime() + ".json");
        ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
                .dumpThreads(dump.toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
        for (JsonNode name : JSON.readTree(Files.readString(dump)).findValues("name")) {
            assertFalse(name.asText().startsWith("mcp-shield-"), name::asText);
        }
        return new RunResult(code, parsed, errText);
    }

    private ShieldConfig baseConfig(Path statsPath, Set<String> allow, Set<String> deny) {
        return new ShieldConfig(
                true, false, 4096, allow, deny, Set.of("fetch_log"),
                "shield_", 60L, 1024 * 1024L, List.of("io.github."), statsPath.toString(), 4096
        );
    }

    @Test
    void rejectsBatchBypassAndNonStringMethodAndInvalidIdsAndForwardsNotifications() throws Exception {
        Path log = temp.resolve("upstream.log");
        Path stats = temp.resolve("stats.jsonl");
        ShieldConfig cfg = baseConfig(stats, Set.of("allowed_tool", "shield_unknown"), Set.of("deny_me"));

        // Last frame deliberately has NO trailing newline (EOF boundary).
        String frames = String.join("\n",
                "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"deny_me\",\"arguments\":{}}}]",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":123}",
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}",
                "{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"ping\"}",
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":99}}",
                "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"deny_me\",\"arguments\":{}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"ping\"}",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_unknown\",\"arguments\":{}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"allowed_tool\",\"arguments\":\"not-an-object\"}}",
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"allowed_tool\"}}"
        );

        RunResult res = runProxy(cfg, peerCmd("record", log.toString()), frames, StdioProxyRunner.DEFAULT_MAX_FRAME_CHARS, false);
        assertEquals(0, res.exitCode(), res.stderr());

        // Verify upstream NEVER saw the batch array, denied tool, or id-less tools/call.
        String upstreamSeen = Files.readString(log, UTF_8);
        assertFalse(upstreamSeen.contains("deny_me"), upstreamSeen);
        assertTrue(upstreamSeen.contains("notifications/initialized"), upstreamSeen);
        assertTrue(upstreamSeen.contains("notifications/cancelled"), upstreamSeen);
        assertTrue(upstreamSeen.contains("shield_unknown"), upstreamSeen);

        // Verify distinct errors for batch, non-string method, invalid ids, malformed params.
        var byId = new java.util.ArrayList<>(res.lines());
        long invalidReqCount = byId.stream().filter(n -> n.path("error").path("code").asInt() == -32600).count();
        assertEquals(4, invalidReqCount, byId.toString());
        assertTrue(byId.stream().anyMatch(n -> n.path("id").asInt() == 2 && n.path("error").path("code").asInt() == -32600));
        assertTrue(byId.stream().anyMatch(n -> n.path("id").asInt() == 4 && n.path("error").path("code").asInt() == -32602));
        // Both string "1" and numeric 1 must correlate cleanly.
        assertTrue(byId.stream().anyMatch(n -> n.path("id").isTextual() && "1".equals(n.path("id").asText()) && n.has("result")));
        assertTrue(byId.stream().anyMatch(n -> n.path("id").isInt() && n.path("id").asInt() == 1 && n.has("result")));
        // Unknown virtual tool shield_unknown is forwarded to upstream, not intercepted locally.
        assertTrue(byId.stream().anyMatch(n -> n.path("id").asInt() == 3
                && n.path("result").path("content").get(0).path("text").asText().equals("ok:shield_unknown")));
        // Missing arguments on tools/call is allowed and forwarded.
        assertTrue(byId.stream().anyMatch(n -> n.path("id").asInt() == 5
                && n.path("result").path("content").get(0).path("text").asText().equals("ok:allowed_tool")));
    }

    @Test
    void frameOverOneMibSucceedsUnderDefaultAndOversizedFrameRejectedImmediately() throws Exception {
        Path stats = temp.resolve("stats-large.jsonl");
        ShieldConfig cfg = baseConfig(stats, Set.of(), Set.of());
        String bigPayload = "a".repeat(1_200_000);
        String okFrame = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"payload\":\"" + bigPayload + "\"}}\n";

        RunResult ok = runProxy(cfg, peerCmd("large_echo"), okFrame, StdioProxyRunner.DEFAULT_MAX_FRAME_CHARS, false);
        assertEquals(0, ok.exitCode(), ok.stderr());
        assertEquals(1, ok.lines().size());
        assertEquals(1_200_000, ok.lines().get(0).path("result").path("len").asInt());

        // Under tight maxFrameChars (128), an unterminated oversized frame must be rejected immediately with -32600.
        String oversized = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"payload\":\"" + "z".repeat(400) + SECRET;
        RunResult rej = runProxy(cfg, peerCmd("large_echo"), oversized, 128, false);
        assertTrue(rej.lines().stream().anyMatch(n -> n.path("error").path("code").asInt() == -32600), rej.lines().toString());
    }

    @Test
    void upstreamEofMidResponseFailsPendingCallWithoutLeakingSecret() throws Exception {
        Path stats = temp.resolve("stats-eof.jsonl");
        ShieldConfig cfg = baseConfig(stats, Set.of(), Set.of());
        String req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        RunResult res = runProxy(cfg, peerCmd("eof_mid_response"), req, 1024, true);
        assertTrue(res.lines().stream().anyMatch(n ->
                n.path("id").asInt() == 1 && n.path("error").path("code").asInt() == -32099), res.lines().toString());
    }

    @Test
    void controlCharsRoundTripWithoutUncaughtExceptions() throws Exception {
        Path stats = temp.resolve("stats-ctl.jsonl");
        ShieldConfig cfg = baseConfig(stats, Set.of(), Set.of());
        String req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_log\",\"arguments\":{\"note\":\"a\\u0007b\"}}}\n";
        RunResult res = runProxy(cfg, peerCmd("control_burst"), req, 4096, false);
        assertEquals(0, res.exitCode(), res.stderr());
        assertTrue(res.lines().stream().anyMatch(n ->
                n.path("id").asInt() == 1 && n.path("result").path("content").get(0).path("text").asText().contains("ok")));
    }

    @Test
    void virtualToolMalformedArgsAndAllowDenyPrecedence() throws Exception {
        Path stats = temp.resolve("stats-vtool.jsonl");
        // Denylist must win over allowlist; empty allowlist allows non-denied tools.
        ShieldConfig denyWins = baseConfig(stats, Set.of("tool_a", "tool_b"), Set.of("tool_a"));
        assertFalse(denyWins.isExecutionAllowed("tool_a"));
        assertTrue(denyWins.isExecutionAllowed("tool_b"));
        assertFalse(denyWins.isExecutionAllowed("tool_c"));
        ShieldConfig openAllow = baseConfig(stats, Set.of(), Set.of("tool_x"));
        assertTrue(openAllow.isExecutionAllowed("tool_y"));
        assertFalse(openAllow.isExecutionAllowed("tool_x"));

        var redactor = new RedactionEngine();
        var store = new EvidenceStore(60L, 65536L);
        var handler = new McpProtocolHandler(
                openAllow, redactor, store, new JvmLogCompressor(List.of("io.github."), 4096),
                new StatsLogger(stats), "sess-t70", "peer-t70"
        );
        var stored = store.storeRedacted("sess-t70", "peer-t70", "fetch_log", "line1\nline2\nline3\n" + SECRET);
        assertEquals(EvidenceStore.Status.OK, stored.status());

        List<String> badVirtualCalls = List.of(
                "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":null,\"start_line\":-5,\"limit\":0}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":123,\"start_line\":0,\"limit\":999}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + stored.handleId() + "\",\"start_line\":-1,\"limit\":-10}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":null,\"query\":\"\"}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":\"" + stored.handleId() + "\",\"query\":\"line\",\"max_matches\":-3,\"context_lines\":-1}}}"
        );
        for (String raw : badVirtualCalls) {
            var adm = handler.admitVirtualToolCall(raw);
            assertTrue(adm.isVirtual(), raw);
            String resp = handler.executeVirtualTool(adm.dispatch());
            handler.releaseVirtualToolId(adm.dispatch().idNode());
            assertFalse(resp.contains(SECRET), resp);
            JsonNode parsed = JSON.readTree(resp);
            assertTrue(parsed.has("result"), resp);
        }
        // Invalid non-object arguments for virtual tools return -32602 without executing.
        var badArgs = handler.onClientMessage(
                "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":[]}}");
        assertEquals(-32602, JSON.readTree(badArgs.respondToClient()).path("error").path("code").asInt());
    }
}
