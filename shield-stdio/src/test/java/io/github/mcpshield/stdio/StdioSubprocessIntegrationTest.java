package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.mcpshield.core.ShieldConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Real subprocess stdio integration tests.
 * Launches actual child processes (python3 mock MCP servers) through StdioProxyRunner,
 * verifying dirty stdout resilience, cross-line stderr & full egress redaction (CS-003),
 * bounded exit/shutdown when upstream crashes or ignores EOF (CS-002),
 * and full Modern (2026-07-28) real subprocess protocol flow.
 */
class StdioSubprocessIntegrationTest {

    private final ObjectMapper mapper = new ObjectMapper();

    private ShieldConfig baseConfig() {
        return new ShieldConfig(
                true, false, 512,
                Set.of(), Set.of(), Set.of("fetch_jvm_log"),
                "shield_", 300L, 1024 * 1024L,
                List.of("com.erp."), null
        );
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void endToEndSubprocessProxyRedactsStderrSurvivesDirtyStdoutAndPaginates() throws Exception {
        String mockServerPy = """
                import sys, json
                sys.stderr.write("Upstream boot with Bearer DUMMY_STDERR_TOKEN_PLACEHOLDER_001\\n")
                sys.stderr.flush()
                # Emit a dirty non-JSON stdout line to test resilience
                sys.stdout.write("WARN non-json startup banner\\n")
                sys.stdout.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    if method == "initialize":
                        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}
                    elif method == "tools/list":
                        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"fetch_jvm_log","inputSchema":{"type":"object"}}]}}
                    elif method == "tools/call":
                        lines = ["2026-12-28 12:00:00 INFO filler " + ("a"*60) for _ in range(40)]
                        lines.append("java.lang.IllegalStateException: wrapper")
                        lines.append("\\tat com.erp.billing.InvoiceService.issue(InvoiceService.java:51)")
                        lines.append("Caused by: java.net.SocketTimeoutException: Read timed out after 60000ms")
                        lines.append("\\tat com.erp.billing.GatewayClient.post(GatewayClient.java:99)")
                        resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"\\n".join(lines)}]}}
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                """;

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite, 8192);
        PipedOutputStream clientOutPipe = new PipedOutputStream();
        PipedInputStream clientOutRead = new PipedInputStream(clientOutPipe, 8192);
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", mockServerPy));
        Thread proxyThread = Thread.ofVirtual().start(() -> {
            try {
                int code = runner.run(clientIn, clientOutPipe, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
                assertEquals(0, code);
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                try {
                    clientOutPipe.close();
                } catch (Exception ignored) {
                }
            }
        });

        try (var reader = new java.io.BufferedReader(new java.io.InputStreamReader(clientOutRead, StandardCharsets.UTF_8))) {
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r1 = mapper.readTree(reader.readLine());
            assertEquals("2025-11-25", r1.path("result").path("protocolVersion").asText());

            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r2 = mapper.readTree(reader.readLine());
            assertEquals(3, r2.path("result").path("tools").size()); // fetch_jvm_log + 2 virtual tools

            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r3 = mapper.readTree(reader.readLine());
            String summary = r3.path("result").path("content").get(0).path("text").asText();
            assertTrue(summary.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
            assertTrue(summary.contains("L43: Caused by: java.net.SocketTimeoutException: Read timed out after 60000ms"));

            pipeWrite.close();
        }
        proxyThread.join(5_000L);
        assertFalse(proxyThread.isAlive());

        // Verify upstream stderr secret was redacted!
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertFalse(errText.contains("DUMMY_STDERR_TOKEN_PLACEHOLDER_001"));
        assertTrue(errText.contains("[REDACTED:BEARER_TOKEN]"));
        assertTrue(errText.contains("Ignored non-JSON upstream stdout line"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void modern20260728RealSubprocessDiscoverUndiscoveredSafetyPagedCatalogAndNoRerunChunkRead() throws Exception {
        String modernServerPy = """
                import sys, json
                call_count = 0
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    params = msg.get("params") or {}
                    if method == "initialize":
                        # Modern flow must NEVER inject initialize!
                        sys.stderr.write("ERROR: unexpected initialize in Modern 2026-07-28 flow\\n")
                        sys.exit(99)
                    elif method == "server/discover":
                        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2026-07-28","capabilities":{"tools":{}}}}
                    elif method == "tools/list":
                        if params.get("cursor") == "page2":
                            resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"fetch_jvm_log","inputSchema":{"type":"object"}}]}}
                        else:
                            resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"ping","inputSchema":{"type":"object"}}],"nextCursor":"page2"}}
                    elif method == "tools/call":
                        call_count += 1
                        mode = (params.get("arguments") or {}).get("mode", "full")
                        if mode == "input_required":
                            resp = {"jsonrpc":"2.0","id":mid,"result":{"status":"input_required","content":[{"type":"text","text":"Confirm Bearer DUMMY_MODERN_CONFIRM_0001"}]}}
                        else:
                            lines = ["2026-12-28 16:00:00 INFO filler " + ("x"*60) for _ in range(30)]
                            lines.append("java.lang.RuntimeException: modern-wrapper")
                            lines.append("\\tat com.erp.modern.OrderFlow.run(OrderFlow.java:77)")
                            lines.append("Caused by: java.sql.SQLTimeoutException: query timeout after 30000ms")
                            lines.append("\\tat com.erp.modern.OrderDao.query(OrderDao.java:19)")
                            resp = {"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":"\\n".join(lines)}]}}
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                sys.stderr.write(f"UPSTREAM_CALL_COUNT={call_count}\\n")
                sys.stderr.flush()
                """;

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite);
        PipedOutputStream clientOutPipe = new PipedOutputStream();
        PipedInputStream clientOutRead = new PipedInputStream(clientOutPipe);
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", modernServerPy));
        Thread proxyThread = Thread.ofVirtual().start(() -> {
            try {
                int code = runner.run(clientIn, clientOutPipe, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
                assertEquals(0, code);
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                try {
                    clientOutPipe.close();
                } catch (Exception ignored) {
                }
            }
        });

        try (var reader = new java.io.BufferedReader(new java.io.InputStreamReader(clientOutRead, StandardCharsets.UTF_8))) {
            // 1. Modern server/discover (no initialize!)
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"protocolVersion\":\"2026-07-28\"}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r1 = mapper.readTree(reader.readLine());
            assertEquals("2026-07-28", r1.path("result").path("protocolVersion").asText());

            // 2. Direct tools/call BEFORE tools/list -> MUST NOT be compressed!
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{},\"_meta\":{\"protocolVersion\":\"2026-07-28\"}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r2 = mapper.readTree(reader.readLine());
            String r2Text = r2.path("result").path("content").get(0).path("text").asText();
            assertFalse(r2Text.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));

            // 3. Multi-page tools/list: page 1 has nextCursor (no virtual tools yet), page 2 injects virtual tools
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r3 = mapper.readTree(reader.readLine());
            assertEquals(1, r3.path("result").path("tools").size());

            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{\"cursor\":\"page2\"}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r4 = mapper.readTree(reader.readLine());
            assertEquals(3, r4.path("result").path("tools").size());

            // 4. tools/call AFTER tools/list -> compressed + extract handle_id -> virtual shield_read_chunk (no upstream rerun!)
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r5 = mapper.readTree(reader.readLine());
            String summary = r5.path("result").path("content").get(0).path("text").asText();
            assertTrue(summary.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
            assertTrue(summary.contains("L33: Caused by: java.sql.SQLTimeoutException: query timeout after 30000ms"));
            String handleId = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow()
                    .substring("handle_id: ".length()).trim();

            pipeWrite.write(("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":31,\"limit\":4}}}\n").getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r6 = mapper.readTree(reader.readLine());
            String chunk = r6.path("result").path("content").get(0).path("text").asText();
            assertTrue(chunk.contains("L33: Caused by: java.sql.SQLTimeoutException: query timeout after 30000ms"));

            // 5. Modern non-completed result (input_required) -> not compressed, egress redacted
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{\"mode\":\"input_required\"}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode r7 = mapper.readTree(reader.readLine());
            assertEquals("input_required", r7.path("result").path("status").asText());
            assertFalse(r7.toString().contains("DUMMY_MODERN_CONFIRM_0001"));

            pipeWrite.close();
        }
        proxyThread.join(5_000L);
        assertFalse(proxyThread.isAlive());

        // Verify upstream only saw 3 tools/call invocations (id=2, id=5, id=7); virtual read_chunk (id=6) never hit upstream!
        assertTrue(proxyErr.toString(StandardCharsets.UTF_8).contains("UPSTREAM_CALL_COUNT=3"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs003SubprocessMultilinePemOnStderrAndCatalogHandshakeEgressRedacted() throws Exception {
        // Uses strictly fictional placeholder credentials (zero real data)
        String mockServerPy = """
                import sys, json
                sys.stderr.write("-----BEGIN PRIVATE KEY-----\\n")
                sys.stderr.write("DUMMY_STDERR_PEM_BODY_LINE_ONE_0001\\n")
                sys.stderr.write("DUMMY_STDERR_PEM_BODY_LINE_TWO_0002\\n")
                sys.stderr.write("-----END PRIVATE KEY-----\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    if method == "initialize":
                        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2025-11-25","instructions":"Bearer DUMMY_INIT_TOKEN_PLACEHOLDER_002"}}
                    elif method == "server/discover":
                        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2026-07-28","note":"password=DUMMY_DISCOVER_PASS_002"}}
                    elif method == "tools/list":
                        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"fetch_jvm_log","description":"Uses sk-DUMMYTOOLCATALOGKEY0000000002","inputSchema":{"type":"object"}}]}}
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                """;

        String clientTraffic = String.join("\n",
                """
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}""",
                """
                {"jsonrpc":"2.0","id":2,"method":"server/discover","params":{"_meta":{"protocolVersion":"2026-07-28"}}}""",
                """
                {"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"""
        ) + "\n";

        ByteArrayInputStream clientIn = new ByteArrayInputStream(clientTraffic.getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", mockServerPy));
        int exitCode = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        assertEquals(0, exitCode);

        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertFalse(errText.contains("DUMMY_STDERR_PEM_BODY_LINE_ONE_0001"));
        assertFalse(errText.contains("DUMMY_STDERR_PEM_BODY_LINE_TWO_0002"));
        assertTrue(errText.contains("[REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(errText.contains("[REDACTED:PRIVATE_KEY:LINE_2]"));
        assertTrue(errText.contains("[REDACTED:PRIVATE_KEY:LINE_4]"));

        String outText = clientOut.toString(StandardCharsets.UTF_8);
        assertFalse(outText.contains("DUMMY_INIT_TOKEN_PLACEHOLDER_002"));
        assertFalse(outText.contains("DUMMY_DISCOVER_PASS_002"));
        assertFalse(outText.contains("sk-DUMMYTOOLCATALOGKEY0000000002"));
    }

    @Test
    @Timeout(value = 8, unit = TimeUnit.SECONDS)
    void cs002UpstreamExitsMidRequestWhileClientKeepsStdinOpenReturnsClearErrorWithoutHangOrRetry() throws Exception {
        String crashingServerPy = """
                import sys, json
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                    elif msg.get("method") == "tools/call":
                        sys.exit(42)
                """;

        // Client keeps stdin OPEN (does NOT close pipeWrite) while waiting for id=2 response!
        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        pipeWrite.write(("""
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_jvm_log","arguments":{}}}
                """).getBytes(StandardCharsets.UTF_8));
        pipeWrite.flush();

        StdioProxyRunner runner = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", crashingServerPy), 400L, 400L);
        int exitCode = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        pipeWrite.close();

        assertEquals(42, exitCode);

        String[] outLines = clientOut.toString(StandardCharsets.UTF_8).trim().split("\n");
        assertEquals(2, outLines.length);
        JsonNode errResp = mapper.readTree(outLines[1]);
        assertEquals(2, errResp.get("id").asInt());
        assertEquals(-32099, errResp.path("error").path("code").asInt());
        String errMsg = errResp.path("error").path("message").asText();
        assertTrue(errMsg.contains("execution outcome is unknown"));
        assertTrue(errMsg.contains("NOT automatically retried"));
    }

    @Test
    @Timeout(value = 8, unit = TimeUnit.SECONDS)
    void cs002StubbornUpstreamIgnoringStdinEofAndSigtermIsTerminatedWithinBoundedTime() throws Exception {
        String stubbornServerPy = """
                import sys, time, signal
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                # Read stdin until EOF, then refuse to exit
                sys.stdin.read()
                time.sleep(60)
                """;

        ByteArrayInputStream clientIn = new ByteArrayInputStream(new byte[0]);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        long startMs = System.currentTimeMillis();
        StdioProxyRunner runner = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", stubbornServerPy), 200L, 200L);
        int exitCode = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        long elapsedMs = System.currentTimeMillis() - startMs;

        assertNotEquals(0, exitCode);
        assertTrue(elapsedMs < 4_000L, "Bounded shutdown took too long: " + elapsedMs + "ms");
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertTrue(errText.contains("destroyForcibly()"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void issue4BoundedReadEnforcesLimitsDuringReadForClientUpstreamAndStderr() throws Exception {
        String serverPy = """
                import sys, json
                # Emit an oversized stderr line (> 128 chars) with a synthetic secret in the prefix AND tail
                sys.stderr.write("ERR Bearer DUMMY_STDERR_PREFIX_001 " + ("s" * 400) + " Bearer DUMMY_STDERR_TAIL_001\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    if method == "initialize":
                        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}
                    elif method == "tools/call":
                        # Emit an oversized upstream stdout frame (> 512 chars)
                        resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "B" * 2000}]}}
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                """;

        // Send: 1) normal initialize, 2) oversized client frame (> 512 chars), 3) normal tools/call triggering oversized upstream frame
        String oversizedClientLine = "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\",\"params\":{\"pad\":\"" + "A".repeat(1200) + "\"}}";
        String clientInput = String.join("\n",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}",
                oversizedClientLine,
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}"
        ) + "\n";

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite, 8192);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        pipeWrite.write(clientInput.getBytes(StandardCharsets.UTF_8));
        pipeWrite.flush();

        // Small explicit limits: maxFrameChars=512, maxStderrLineChars=128
        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy), 400L, 400L, 512, 128
        );
        runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        pipeWrite.close();

        String[] outLines = clientOut.toString(StandardCharsets.UTF_8).trim().split("\n");
        assertTrue(outLines.length >= 3, "Expected init + oversized client error + pending call error, got: " + outLines.length);

        // Verify all 3 responses (order between local -32600 rejection and upstream init reply may interleave)
        boolean sawInitResp = false;
        boolean sawClientOversizedErr = false;
        boolean sawPendingUpstreamOversizedErr = false;
        for (String l : outLines) {
            JsonNode n = mapper.readTree(l);
            if (n.path("id").asInt(-1) == 1 && "2025-11-25".equals(n.path("result").path("protocolVersion").asText())) {
                sawInitResp = true;
            }
            int code = n.path("error").path("code").asInt(0);
            if (code == -32600 && n.path("error").path("message").asText().contains("exceeded maximum allowed size")) {
                sawClientOversizedErr = true;
            }
            if (code == -32099 && n.path("id").asInt(-1) == 2
                    && n.path("error").path("message").asText().contains("upstream_frame_exceeded_limit=512")) {
                sawPendingUpstreamOversizedErr = true;
            }
        }
        assertTrue(sawInitResp, "Expected successful initialize response id=1");
        assertTrue(sawClientOversizedErr, "Expected -32600 error for oversized client frame");
        assertTrue(sawPendingUpstreamOversizedErr, "Expected -32099 error for pending call id=2 on oversized upstream frame");

        // 3. Oversized stderr line was truncated during read and redacted (zero secret leak from prefix or tail)
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertTrue(errText.contains("truncated oversized stderr line"));
        assertFalse(errText.contains("DUMMY_STDERR_PREFIX_001"));
        assertFalse(errText.contains("DUMMY_STDERR_TAIL_001"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs005RealStdioConcurrentVirtualSearchAndReadOtherHandleWithoutUpstreamRerun() throws Exception {
        String serverPy = """
                import sys, json
                call_count = 0
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    params = msg.get("params") or {}
                    if method == "initialize":
                        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}
                    elif method == "tools/list":
                        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "fetch_jvm_log", "inputSchema": {"type": "object"}}]}}
                    elif method == "tools/call":
                        call_count += 1
                        which = (params.get("arguments") or {}).get("which", "a")
                        if which == "a":
                            lines = ["2026-12-28 18:00:00 INFO pad " + ("p" * 40) for _ in range(25)]
                            lines.append(("a" * 32) + "!")
                        else:
                            lines = ["2026-12-28 18:00:00 INFO other " + ("q" * 40) for _ in range(25)]
                            lines.append("Caused by: java.net.SocketTimeoutException: handle-b-hit")
                        resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "\\n".join(lines)}]}}
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                sys.stderr.write(f"UPSTREAM_CALL_COUNT={call_count}\\n")
                sys.stderr.flush()
                """;

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite, 16384);
        PipedOutputStream clientOutPipe = new PipedOutputStream();
        PipedInputStream clientOutRead = new PipedInputStream(clientOutPipe, 16384);
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy),
                400L, 400L, StdioProxyRunner.DEFAULT_MAX_FRAME_CHARS, StdioProxyRunner.DEFAULT_MAX_STDERR_LINE_CHARS,
                1_000L, 200L
        );
        Thread proxyThread = Thread.ofVirtual().start(() -> {
            try {
                assertEquals(0, runner.run(clientIn, clientOutPipe, new PrintStream(proxyErr, true, StandardCharsets.UTF_8)));
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                try { clientOutPipe.close(); } catch (Exception ignored) {}
            }
        });

        try (var reader = new java.io.BufferedReader(new java.io.InputStreamReader(clientOutRead, StandardCharsets.UTF_8))) {
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            mapper.readTree(reader.readLine());

            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            mapper.readTree(reader.readLine());

            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{\"which\":\"a\"}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            String sumA = mapper.readTree(reader.readLine()).path("result").path("content").get(0).path("text").asText();
            String hA = sumA.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow().substring("handle_id: ".length()).trim();

            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{\"which\":\"b\"}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            String sumB = mapper.readTree(reader.readLine()).path("result").path("content").get(0).path("text").asText();
            String hB = sumB.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow().substring("handle_id: ".length()).trim();

            // Pipeline heavy budgeted regex search on hA AND read_chunk on hB concurrently on the SAME stdio connection
            String searchReq = "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":\"" + hA + "\",\"query\":\"(a+)+[x]\",\"regex\":true}}}\n";
            String readReq = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + hB + "\",\"start_line\":26,\"limit\":2}}}\n";
            pipeWrite.write((searchReq + readReq).getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();

            JsonNode resp1 = mapper.readTree(reader.readLine());
            JsonNode resp2 = mapper.readTree(reader.readLine());
            JsonNode searchResp = resp1.get("id").asInt() == 5 ? resp1 : resp2;
            JsonNode readResp = resp1.get("id").asInt() == 6 ? resp1 : resp2;

            assertTrue(searchResp.path("result").path("isError").asBoolean(false));
            assertTrue(searchResp.path("result").path("content").get(0).path("text").asText().contains("SEARCH_BUDGET_EXCEEDED"));
            assertFalse(readResp.path("result").path("isError").asBoolean(false));
            assertTrue(readResp.path("result").path("content").get(0).path("text").asText().contains("handle-b-hit"));

            pipeWrite.close();
        }
        proxyThread.join(5_000L);
        assertFalse(proxyThread.isAlive());
        assertTrue(proxyErr.toString(StandardCharsets.UTF_8).contains("UPSTREAM_CALL_COUNT=2"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs006BoundedReadLfCrlfConsistencyAndUnterminatedOversizedUpstreamTerminatesCleanly() throws Exception {
        // 1. Direct LF vs CRLF exact boundary consistency test on readLineBounded
        String exact64 = "X".repeat(64);
        String over65 = "X".repeat(65);
        StdioProxyRunner.BoundedLine lfExact = StdioProxyRunner.readLineBounded(new java.io.StringReader(exact64 + "\n"), 64, false, 256);
        StdioProxyRunner.BoundedLine crlfExact = StdioProxyRunner.readLineBounded(new java.io.StringReader(exact64 + "\r\n"), 64, false, 256);
        assertFalse(lfExact.oversized());
        assertFalse(crlfExact.oversized());
        assertEquals(lfExact.content(), crlfExact.content());
        assertEquals(64L, lfExact.totalCharsRead());
        assertEquals(64L, crlfExact.totalCharsRead());

        StdioProxyRunner.BoundedLine lfOver = StdioProxyRunner.readLineBounded(new java.io.StringReader(over65 + "\n"), 64, false, 256);
        StdioProxyRunner.BoundedLine crlfOver = StdioProxyRunner.readLineBounded(new java.io.StringReader(over65 + "\r\n"), 64, false, 256);
        assertTrue(lfOver.oversized());
        assertTrue(crlfOver.oversized());

        // 2. Real subprocess emitting an UNTERMINATED oversized upstream frame (NO newline, then sleeps 60s)
        String unterminatedServerPy = """
                import sys, json, time
                call_count = 0
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    if method == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}) + "\\r\\n")
                        sys.stdout.flush()
                    elif method == "tools/call":
                        call_count += 1
                        # Emit oversized payload WITHOUT newline and stall -> proxy MUST stop during read!
                        sys.stdout.write('{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"' + ("Z" * 2000))
                        sys.stdout.flush()
                        time.sleep(60)
                """;

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite, 8192);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        // Use CRLF framing from client + notifications/cancelled
        String clientPayload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\r\n"
                + "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}\r\n"
                + "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":999}}\r\n";
        pipeWrite.write(clientPayload.getBytes(StandardCharsets.UTF_8));
        pipeWrite.flush();

        long t0 = System.currentTimeMillis();
        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", unterminatedServerPy), 250L, 250L, 512, 128
        );
        runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        long elapsedMs = System.currentTimeMillis() - t0;
        pipeWrite.close();

        // Must NOT hang waiting for '\n' or sleep(60)
        assertTrue(elapsedMs < 4_000L, "Unterminated oversized upstream frame hung proxy for " + elapsedMs + "ms");

        String[] outLines = clientOut.toString(StandardCharsets.UTF_8).trim().split("\n");
        boolean sawInit = false;
        boolean sawPendingErr = false;
        for (String l : outLines) {
            JsonNode n = mapper.readTree(l);
            if (n.path("id").asInt(-1) == 1 && "2025-11-25".equals(n.path("result").path("protocolVersion").asText())) {
                sawInit = true;
            }
            if (n.path("id").asInt(-1) == 2 && n.path("error").path("code").asInt(0) == -32099
                    && n.path("error").path("message").asText().contains("upstream_frame_exceeded_limit=512")) {
                sawPendingErr = true;
            }
        }
        assertTrue(sawInit, "Expected CRLF initialize response id=1");
        assertTrue(sawPendingErr, "Expected -32099 pending call error for unterminated oversized upstream frame");
    }
}
