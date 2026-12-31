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
                import sys, time, signal, os
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                print("stubborn_pid=" + str(os.getpid()), file=sys.stderr, flush=True)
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
        assertTrue(errText.contains("sending destroy()"));
        if (ProcessHandle.current().supportsNormalTermination()) {
            assertTrue(errText.contains("destroyForcibly()"));
        } else {
            // Windows destroy() already terminates forcibly. Check the actual child.
            String pidLine = errText.lines().filter(s -> s.contains("stubborn_pid=")).findFirst().orElseThrow();
            long pid = Long.parseLong(pidLine.substring(pidLine.indexOf("stubborn_pid=") + "stubborn_pid=".length()));
            assertFalse(ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false));
        }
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

        // Send: 1) normal initialize, 2) normal tools/call triggering oversized upstream frame (> 512 chars)
        String clientInput = String.join("\n",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}",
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
        assertTrue(outLines.length >= 2, "Expected init + pending call error, got: " + outLines.length);

        boolean sawInitResp = false;
        boolean sawPendingUpstreamOversizedErr = false;
        for (String l : outLines) {
            JsonNode n = mapper.readTree(l);
            if (n.path("id").asInt(-1) == 1 && "2025-11-25".equals(n.path("result").path("protocolVersion").asText())) {
                sawInitResp = true;
            }
            int code = n.path("error").path("code").asInt(0);
            if (code == -32099 && n.path("id").asInt(-1) == 2
                    && n.path("error").path("message").asText().contains("upstream_frame_exceeded_limit=512")) {
                sawPendingUpstreamOversizedErr = true;
            }
        }
        assertTrue(sawInitResp, "Expected successful initialize response id=1");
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

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs006UnterminatedOversizedClientFrameResolvesPendingCallsWithoutWaitingForNewline() throws Exception {
        String slowServerPy = """
                import sys, json, time
                call_count = 0
                sys.stderr.write("ERR Bearer DUMMY_CLIENT_OVER_STDERR_1 " + ("x" * 300) + "\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    mid = msg.get("id")
                    method = msg.get("method")
                    if method == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}) + "\\n")
                        sys.stdout.flush()
                    elif method == "tools/call":
                        call_count += 1
                        sys.stderr.write(f"UPSTREAM_CALL_COUNT={call_count}\\n")
                        sys.stderr.flush()
                        # Keep call pending while client sends an unterminated oversized frame
                        time.sleep(60)
                """;

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite, 16384);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        // Client sends init + pending tools/call + notifications/cancelled + UNTERMINATED oversized frame (NO newline, stdin kept open!)
        String clientPayload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\r\n"
                + "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}\r\n"
                + "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":999}}\r\n"
                + "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{\"pad\":\"" + "A".repeat(700);
        pipeWrite.write(clientPayload.getBytes(StandardCharsets.UTF_8));
        pipeWrite.flush();
        // Deliberately DO NOT close pipeWrite and DO NOT write newline!

        long t0 = System.currentTimeMillis();
        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", slowServerPy), 250L, 250L, 512, 128
        );
        runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        long elapsedMs = System.currentTimeMillis() - t0;
        pipeWrite.close();

        assertTrue(elapsedMs < 4_000L, "Proxy hung waiting for client newline/EOF: " + elapsedMs + "ms");
        String[] outLines = clientOut.toString(StandardCharsets.UTF_8).trim().split("\n");
        boolean sawClientOversized = false;
        boolean sawPendingFailed = false;
        for (String l : outLines) {
            if (l.isBlank()) continue;
            JsonNode n = mapper.readTree(l);
            int code = n.path("error").path("code").asInt(0);
            if (code == -32600 && n.path("error").path("message").asText().contains("exceeded maximum allowed size")) {
                sawClientOversized = true;
            }
            if (code == -32099 && n.path("id").asInt(-1) == 2
                    && n.path("error").path("message").asText().contains("client_frame_exceeded_limit=512")) {
                sawPendingFailed = true;
            }
        }
        assertTrue(sawClientOversized, "Expected immediate -32600 on unterminated oversized client frame");
        assertTrue(sawPendingFailed, "Expected -32099 resolution for pending call id=2");
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertFalse(errText.contains("DUMMY_CLIENT_OVER_STDERR_1"));
        assertTrue(errText.contains("truncated oversized stderr line"));
        assertFalse(errText.contains("UPSTREAM_CALL_COUNT=2"), "Upstream must never be retried");
    }

    @Test
    @Timeout(value = 12, unit = TimeUnit.SECONDS)
    void cs005RealStdioControlledBarrierOverlapAndSaturation() throws Exception {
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
                        lines = ["2026-12-28 18:00:00 INFO pad " + ("p" * 40) for _ in range(25)]
                        lines.append("Caused by: java.net.SocketTimeoutException: handle-" + which + "-hit")
                        resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "\\n".join(lines)}]}}
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                sys.stderr.write(f"UPSTREAM_CALL_COUNT={call_count}\\n")
                sys.stderr.flush()
                """;

        // Part A: Controlled barrier proves id=6 (read_chunk on hB) returns BEFORE paused id=5 (search on hA) finishes!
        java.util.concurrent.CountDownLatch searchEntered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch releaseSearch = new java.util.concurrent.CountDownLatch(1);

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite, 16384);
        PipedOutputStream clientOutPipe = new PipedOutputStream();
        PipedInputStream clientOutRead = new PipedInputStream(clientOutPipe, 16384);
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy),
                400L, 400L, StdioProxyRunner.DEFAULT_MAX_FRAME_CHARS, StdioProxyRunner.DEFAULT_MAX_STDERR_LINE_CHARS,
                10_000L, 2_000L, 2,
                dispatch -> {
                    if (dispatch.idNode().asInt(-1) == 5) {
                        searchEntered.countDown();
                        try {
                            releaseSearch.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                }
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

            // Start id=5 (search on hA) and wait until it is actively paused inside the virtual worker
            pipeWrite.write(("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_search_output\",\"arguments\":{\"handle_id\":\"" + hA + "\",\"query\":\"handle-a-hit\"}}}\n").getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            assertTrue(searchEntered.await(3, TimeUnit.SECONDS), "Search worker did not enter barrier");

            // While id=5 is STILL paused, send id=6 (read_chunk on hB) and verify it returns FIRST!
            pipeWrite.write(("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + hB + "\",\"start_line\":26,\"limit\":2}}}\n").getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();

            JsonNode firstResp = mapper.readTree(reader.readLine());
            assertEquals(6, firstResp.get("id").asInt(), "read_chunk on hB MUST return while search on hA is still paused");
            assertTrue(firstResp.path("result").path("content").get(0).path("text").asText().contains("handle-b-hit"));

            // Now release id=5 and verify it completes cleanly
            releaseSearch.countDown();
            JsonNode secondResp = mapper.readTree(reader.readLine());
            assertEquals(5, secondResp.get("id").asInt());
            assertTrue(secondResp.path("result").path("content").get(0).path("text").asText().contains("handle-a-hit"));

            pipeWrite.close();
        }
        proxyThread.join(5_000L);
        assertFalse(proxyThread.isAlive());
        assertTrue(proxyErr.toString(StandardCharsets.UTF_8).contains("UPSTREAM_CALL_COUNT=2"));

        // Part B: Bounded saturation contract (maxConcurrentVirtualTools=1 -> 2nd concurrent virtual call gets immediate -32029)
        java.util.concurrent.CountDownLatch satEntered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch satRelease = new java.util.concurrent.CountDownLatch(1);
        PipedOutputStream satInWrite = new PipedOutputStream();
        PipedInputStream satIn = new PipedInputStream(satInWrite, 16384);
        PipedOutputStream satOutPipe = new PipedOutputStream();
        PipedInputStream satOutRead = new PipedInputStream(satOutPipe, 16384);
        ByteArrayOutputStream satErr = new ByteArrayOutputStream();

        StdioProxyRunner satRunner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy),
                400L, 400L, StdioProxyRunner.DEFAULT_MAX_FRAME_CHARS, StdioProxyRunner.DEFAULT_MAX_STDERR_LINE_CHARS,
                10_000L, 2_000L, 1,
                dispatch -> {
                    if (dispatch.idNode().asInt(-1) == 10) {
                        satEntered.countDown();
                        try {
                            satRelease.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                }
        );
        Thread satThread = Thread.ofVirtual().start(() -> {
            try {
                assertEquals(0, satRunner.run(satIn, satOutPipe, new PrintStream(satErr, true, StandardCharsets.UTF_8)));
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                try { satOutPipe.close(); } catch (Exception ignored) {}
            }
        });

        try (var reader = new java.io.BufferedReader(new java.io.InputStreamReader(satOutRead, StandardCharsets.UTF_8))) {
            satInWrite.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n".getBytes(StandardCharsets.UTF_8));
            satInWrite.flush();
            mapper.readTree(reader.readLine());

            satInWrite.write("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"missing\",\"start_line\":1,\"limit\":2}}}\n".getBytes(StandardCharsets.UTF_8));
            satInWrite.flush();
            assertTrue(satEntered.await(3, TimeUnit.SECONDS));

            // Concurrency limit = 1 is now saturated; id=11 MUST immediately receive -32029 without blocking or hitting upstream
            satInWrite.write("{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"missing\",\"start_line\":1,\"limit\":2}}}\n".getBytes(StandardCharsets.UTF_8));
            satInWrite.flush();

            JsonNode satResp = mapper.readTree(reader.readLine());
            assertEquals(11, satResp.get("id").asInt());
            assertEquals(-32029, satResp.path("error").path("code").asInt());
            assertTrue(satResp.path("error").path("message").asText().contains("max=1"));

            satRelease.countDown();
            JsonNode id10Resp = mapper.readTree(reader.readLine());
            assertEquals(10, id10Resp.get("id").asInt());
            satInWrite.close();
        }
        satThread.join(5_000L);
        assertFalse(satThread.isAlive());
        assertTrue(satErr.toString(StandardCharsets.UTF_8).contains("UPSTREAM_CALL_COUNT=0"));
    }

    @Test
    @Timeout(value = 12, unit = TimeUnit.SECONDS)
    void cs007InFlightVirtualToolAcrossCatalogCollisionRefreshDeliversExactlyOneResponse() throws Exception {
        String collisionServerPy = """
                import sys, json
                list_count = 0
                collision_calls = 0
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
                        list_count += 1
                        if list_count == 1:
                            tools = [{"name": "fetch_jvm_log", "inputSchema": {"type": "object"}}]
                        else:
                            # Second tools/list introduces an upstream tool named shield_read_chunk -> forces rename!
                            tools = [
                                {"name": "fetch_jvm_log", "inputSchema": {"type": "object"}},
                                {"name": "shield_read_chunk", "inputSchema": {"type": "object"}}
                            ]
                        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}
                    elif method == "tools/call":
                        tname = params.get("name", "")
                        if tname == "fetch_jvm_log":
                            lines = ["2026-12-28 18:00:00 INFO pad " + ("p" * 40) for _ in range(25)]
                            lines.append("Caused by: java.lang.IllegalStateException: cs007-evidence-line")
                            resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "\\n".join(lines)}]}}
                        elif tname == "shield_read_chunk":
                            collision_calls += 1
                            resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"UPSTREAM_COLLISION_TOOL_CALLED={collision_calls}"}]}}
                        else:
                            continue
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                sys.stderr.write(f"COLLISION_CALLS={collision_calls}\\n")
                sys.stderr.flush()
                """;

        java.util.concurrent.CountDownLatch vtoolEntered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch vtoolRelease = new java.util.concurrent.CountDownLatch(1);

        PipedOutputStream pipeWrite = new PipedOutputStream();
        PipedInputStream clientIn = new PipedInputStream(pipeWrite, 16384);
        PipedOutputStream clientOutPipe = new PipedOutputStream();
        PipedInputStream clientOutRead = new PipedInputStream(clientOutPipe, 16384);
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", collisionServerPy),
                400L, 400L, StdioProxyRunner.DEFAULT_MAX_FRAME_CHARS, StdioProxyRunner.DEFAULT_MAX_STDERR_LINE_CHARS,
                10_000L, 2_000L, 2,
                dispatch -> {
                    if (dispatch.idNode().asInt(-1) == 5) {
                        vtoolEntered.countDown();
                        try {
                            vtoolRelease.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                }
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

            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_jvm_log\",\"arguments\":{}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            String sum = mapper.readTree(reader.readLine()).path("result").path("content").get(0).path("text").asText();
            String handleId = sum.lines().filter(l -> l.startsWith("handle_id: ")).findFirst().orElseThrow().substring("handle_id: ".length()).trim();

            // 1. Send virtual shield_read_chunk (id=5) and pause it mid-flight BEFORE catalog collision refresh
            pipeWrite.write(("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":26,\"limit\":2}}}\n").getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            assertTrue(vtoolEntered.await(3, TimeUnit.SECONDS));

            // 2. While id=5 is paused in-flight, refresh tools/list (id=6) -> upstream now defines shield_read_chunk, renaming local virtual tool to mcp_shield_v1_read_chunk!
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/list\",\"params\":{}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode list2 = mapper.readTree(reader.readLine());
            assertEquals(6, list2.get("id").asInt());
            assertTrue(list2.toString().contains("mcp_shield_v1_read_chunk"));

            // 3. Release id=5 -> MUST still deliver exactly ONE local response with id=5 (never silently dropped or forwarded to upstream!)
            vtoolRelease.countDown();
            JsonNode id5Resp = mapper.readTree(reader.readLine());
            assertEquals(5, id5Resp.get("id").asInt());
            assertTrue(id5Resp.path("result").path("content").get(0).path("text").asText().contains("cs007-evidence-line"));

            // 4. Post-refresh shield_read_chunk (id=7) MUST forward ONCE to upstream
            pipeWrite.write("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{}}}\n".getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode id7Resp = mapper.readTree(reader.readLine());
            assertEquals(7, id7Resp.get("id").asInt());
            assertTrue(id7Resp.path("result").path("content").get(0).path("text").asText().contains("UPSTREAM_COLLISION_TOOL_CALLED=1"));

            // 5. Post-refresh mcp_shield_v1_read_chunk (id=8) MUST execute locally without calling upstream
            pipeWrite.write(("{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"mcp_shield_v1_read_chunk\",\"arguments\":{\"handle_id\":\"" + handleId + "\",\"start_line\":26,\"limit\":2}}}\n").getBytes(StandardCharsets.UTF_8));
            pipeWrite.flush();
            JsonNode id8Resp = mapper.readTree(reader.readLine());
            assertEquals(8, id8Resp.get("id").asInt());
            assertTrue(id8Resp.path("result").path("content").get(0).path("text").asText().contains("cs007-evidence-line"));

            pipeWrite.close();
        }
        proxyThread.join(5_000L);
        assertFalse(proxyThread.isAlive());
        assertTrue(proxyErr.toString(StandardCharsets.UTF_8).contains("COLLISION_CALLS=1"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs006OversizedStderrDropsRemainderAsSingleLogicalLineAndRecoversNextRealLine() throws Exception {
        // 1. Oversized stderr line (> 128 chars) with synthetic secrets in prefix, straddling 128-char boundary, and in tail,
        //    followed immediately by a real next stderr line containing another synthetic secret.
        String serverPy = """
                import sys, json
                prefix = "ERR Bearer DUMMY_STDERR_PRE_001 " + ("a" * 85) + "Bearer DUMMY_STDERR_STRADDLE_002"
                tail = ("b" * 300) + " password=DUMMY_STDERR_TAIL_003"
                sys.stderr.write(prefix + tail + "\\n")
                sys.stderr.write("NEXT_REAL_DIAG_OK Bearer DUMMY_NEXT_LINE_SECRET_999\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        ByteArrayInputStream clientIn = new ByteArrayInputStream(
                ("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n")
                        .getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy), 400L, 400L, 2048, 128
        );
        int code = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        assertEquals(0, code);

        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertFalse(errText.contains("DUMMY_STDERR_PRE_001"));
        assertFalse(errText.contains("DUMMY_STDERR_STRADDLE_002"));
        assertFalse(errText.contains("DUMMY_STDERR_TAIL_003"));
        assertFalse(errText.contains("DUMMY_NEXT_LINE_SECRET_999"));

        // Exactly ONE [upstream-stderr] line for the oversized logical line (no split tail fragments!)
        // PLUS ONE [upstream-stderr] line for the cleanly recovered next real line.
        List<String> upstreamStderrLines = errText.lines()
                .filter(l -> l.startsWith("[upstream-stderr] "))
                .toList();
        assertEquals(2, upstreamStderrLines.size(), "Expected exactly 2 logical stderr lines, got: " + upstreamStderrLines);
        assertTrue(upstreamStderrLines.get(0).contains("[truncated oversized stderr line:"));
        assertTrue(upstreamStderrLines.get(1).contains("NEXT_REAL_DIAG_OK"));
        assertTrue(upstreamStderrLines.get(1).contains("[REDACTED:BEARER_TOKEN]"));

        // 2. Unterminated stderr flood without newline hits bounded drain cap cleanly without hanging
        String floodServerPy = """
                import sys, json, errno
                try:
                    sys.stderr.write("FLOOD Bearer DUMMY_FLOOD_SECRET_001 " + ("f" * 25000))
                    sys.stderr.flush()
                except OSError as e:
                    # Windows can close the pipe at the drain cap before write finishes.
                    if sys.platform != "win32" or e.errno not in (errno.EPIPE, errno.EINVAL):
                        raise
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;
        ByteArrayInputStream floodIn = new ByteArrayInputStream(
                ("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n")
                        .getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream floodOut = new ByteArrayOutputStream();
        ByteArrayOutputStream floodErr = new ByteArrayOutputStream();

        StdioProxyRunner floodRunner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", floodServerPy), 400L, 400L, 2048, 128
        );
        int floodCode = floodRunner.run(floodIn, floodOut, new PrintStream(floodErr, true, StandardCharsets.UTF_8));
        assertEquals(0, floodCode);
        String floodErrText = floodErr.toString(StandardCharsets.UTF_8);
        assertFalse(floodErrText.contains("DUMMY_FLOOD_SECRET_001"));
        assertTrue(floodErrText.contains("[truncated unterminated oversized stderr line after"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs006TruncatedStderrOmitsPartialBodyPreservesPemStateAndRecoversNextLine() throws Exception {
        // Oversized line starts a PEM block AND contains synthetic secret fragments in prefix, straddling 128-char cutoff, and tail.
        // Subsequent lines verify cross-line PEM redaction state is preserved and the next normal line after END recovers cleanly.
        String serverPy = """
                import sys, json
                prefix = "-----BEGIN PRIVATE KEY----- FRAG_PRE_111 " + ("a" * 68) + "Bearer FRAG_STRAD_HEAD"
                tail = "FRAG_STRAD_TAIL " + ("b" * 200) + " password=FRAG_TAIL_999"
                sys.stderr.write(prefix + tail + "\\n")
                sys.stderr.write("FRAG_PEM_FOLLOW_BODY_222\\n")
                sys.stderr.write("-----END PRIVATE KEY-----\\n")
                sys.stderr.write("NEXT_REAL_AFTER_PEM_OK Bearer FRAG_NEXT_SECRET_333\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        ByteArrayInputStream clientIn = new ByteArrayInputStream(
                ("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n")
                        .getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy), 400L, 400L, 2048, 128
        );
        int code = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        assertEquals(0, code);

        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        // Fragment-level negative assertions: ZERO partial/prefix/straddle/tail/PEM/next-line secret fragments may appear
        for (String frag : List.of(
                "FRAG_PRE_111", "FRAG_STRAD_HEAD", "FRAG_STRAD_TAIL",
                "FRAG_TAIL_999", "FRAG_PEM_FOLLOW_BODY_222", "FRAG_NEXT_SECRET_333"
        )) {
            assertFalse(errText.contains(frag), "proxyErr leaked fragment: " + frag);
        }

        List<String> upstreamStderrLines = errText.lines()
                .filter(l -> l.startsWith("[upstream-stderr] "))
                .toList();
        assertEquals(4, upstreamStderrLines.size(), "Expected 4 logical stderr lines, got: " + upstreamStderrLines);
        assertTrue(upstreamStderrLines.get(0).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(upstreamStderrLines.get(1).contains("[REDACTED:PRIVATE_KEY:LINE_2]"));
        assertTrue(upstreamStderrLines.get(2).contains("[REDACTED:PRIVATE_KEY:LINE_3]"));
        assertTrue(upstreamStderrLines.get(3).contains("NEXT_REAL_AFTER_PEM_OK"));
        assertTrue(upstreamStderrLines.get(3).contains("[REDACTED:BEARER_TOKEN]"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs006OversizedStderrTracksPemTransitionsInDiscardedTailAndRecovers() throws Exception {
        // Tests PEM BEGIN/END transitions occurring INSIDE the discarded tail (> 128 chars) of oversized stderr lines:
        // Line 1: oversized with BEGIN in discarded tail -> Line 2 MUST be redacted as PEM body
        // Line 3: oversized with END in discarded tail -> Line 4 MUST recover cleanly as normal diagnostic
        // Line 5: oversized with BEGIN + END + another BEGIN in discarded tail -> Line 6 MUST be redacted fail-closed
        String serverPy = """
                import sys, json
                sys.stderr.write(("P" * 160) + "-----BEGIN PRIVATE KEY----- FRAG_TAIL_START_001" + ("x" * 100) + "\\n")
                sys.stderr.write("FRAG_BODY_AFTER_TAIL_BEGIN_111\\n")
                sys.stderr.write(("Q" * 160) + "-----END PRIVATE KEY-----" + ("y" * 100) + "\\n")
                sys.stderr.write("RECOVERED_AFTER_TAIL_END_OK Bearer FRAG_AFTER_TAIL_END_222\\n")
                sys.stderr.write(("R" * 150) + "-----BEGIN PRIVATE KEY-----mid-----END PRIVATE KEY-----" + ("z" * 120) + "-----BEGIN PRIVATE KEY-----\\n")
                sys.stderr.write("FRAG_REOPENED_IN_TAIL_333\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        ByteArrayInputStream clientIn = new ByteArrayInputStream(
                ("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n")
                        .getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy), 400L, 400L, 2048, 128
        );
        int code = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        assertEquals(0, code);

        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        for (String frag : List.of(
                "FRAG_TAIL_START_001", "FRAG_BODY_AFTER_TAIL_BEGIN_111",
                "FRAG_AFTER_TAIL_END_222", "FRAG_REOPENED_IN_TAIL_333"
        )) {
            assertFalse(errText.contains(frag), "proxyErr leaked fragment: " + frag);
        }

        List<String> lines = errText.lines().filter(l -> l.startsWith("[upstream-stderr] ")).toList();
        assertEquals(6, lines.size(), "Expected 6 logical stderr lines, got: " + lines);
        assertTrue(lines.get(0).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(1).contains("[REDACTED:PRIVATE_KEY:LINE_2]"));
        assertTrue(lines.get(2).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(3).contains("RECOVERED_AFTER_TAIL_END_OK"));
        assertTrue(lines.get(3).contains("[REDACTED:BEARER_TOKEN]"));
        assertTrue(lines.get(4).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(5).contains("[REDACTED:PRIVATE_KEY:LINE_2]"));
    }

    @Test
    void cs006OversizedStderrChunkBoundaryInvarianceAndSafeNextLineRecovery() throws Exception {
        // Verify real subprocess oversized stderr handling when:
        // 1) Lookalike "-----BEGIN RSA PRIVATE KEYWORD-----" straddles the 128-char prefix/tail boundary -> MUST NOT enter PEM state
        // 2) Next normal diagnostic line passes through intact
        // 3) Oversized line ends at EOL with truncated "-----BEGIN RSA PRIVATE KEY---" -> MUST enter PEM state via finishLine()
        // 4) Next line secret body is redacted, then END marker closes state, and subsequent diagnostic line recovers cleanly
        String serverPy = """
                import sys, json
                # Line 1: oversized with lookalike KEYWORD straddling the 128-char split ("KEY" at 128, "WORD" in tail)
                prefix_pad = "P" * (128 - len("-----BEGIN RSA PRIVATE KEY"))
                sys.stderr.write(prefix_pad + "-----BEGIN RSA PRIVATE KEYWORD-----" + ("Q" * 180) + "\\n")
                # Line 2: normal diagnostic line MUST NOT be falsely redacted
                sys.stderr.write("Caused by: safe-after-keyword-boundary\\n")
                # Line 3: oversized with truncated PEM BEGIN right at EOL in discarded tail
                sys.stderr.write(("R" * 300) + "-----BEGIN RSA PRIVATE KEY---\\n")
                # Line 4: secret body line MUST be redacted
                sys.stderr.write("FAKE_NEXT_LINE_KEY_BODY_999\\n")
                # Line 5: END marker closes PEM block
                sys.stderr.write("-----END RSA PRIVATE KEY-----\\n")
                # Line 6: normal diagnostic line recovers cleanly
                sys.stderr.write("Caused by: recovered-after-eol-begin\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        ByteArrayInputStream clientIn = new ByteArrayInputStream(
                ("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n")
                        .getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy), 400L, 400L, 2048, 128
        );
        int code = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertEquals(0, code, "proxyErr=" + errText);
        assertFalse(errText.contains("FAKE_NEXT_LINE_KEY_BODY_999"), "Secret body after EOL-truncated BEGIN leaked!");

        List<String> lines = errText.lines().filter(l -> l.startsWith("[upstream-stderr] ")).toList();
        assertEquals(6, lines.size(), "Expected 6 logical stderr lines, got: " + lines);
        assertTrue(lines.get(0).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(1).contains("Caused by: safe-after-keyword-boundary"), "False positive trapped line 2: " + lines.get(1));
        assertTrue(lines.get(2).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(3).contains("[REDACTED:PRIVATE_KEY:LINE_2]"), "Expected line 4 redacted: " + lines.get(3));
        assertTrue(lines.get(4).contains("[REDACTED:PRIVATE_KEY:LINE_3]"), "Expected line 5 END redacted: " + lines.get(4));
        assertTrue(lines.get(5).contains("Caused by: recovered-after-eol-begin"), "Expected line 6 recovered: " + lines.get(5));
    }

    @Test
    void cs006OversizedStderrAdjacentMultiTransitionsAndNextLineRecovery() throws Exception {
        // Real subprocess test for zero-gap adjacent multi-transitions inside oversized stderr lines:
        // Line 1: oversized BEGIN1+END1+BEGIN2+END2 (zero gap) -> ends closed; Line 2 normal evidence passes intact
        // Line 3: oversized BEGIN1+END1+BEGIN2 (zero gap) -> ends open; Line 4 secret body redacted as LINE_2
        // Line 5: oversized END2+BEGIN3+END3 (zero gap) -> exits, re-enters, exits -> ends closed; Line 6 normal evidence recovers
        String serverPy = """
                import sys, json
                sys.stderr.write(("A" * 115) + "-----BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY----------BEGIN EC PRIVATE KEY----------END EC PRIVATE KEY-----" + ("B" * 40) + "\\n")
                sys.stderr.write("Caused by: safe-after-four-adjacent-transitions\\n")
                sys.stderr.write(("C" * 115) + "-----BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY----------BEGIN EC PRIVATE KEY-----" + ("D" * 40) + "\\n")
                sys.stderr.write("FAKE_ADJACENT_SECRET_BODY_888\\n")
                sys.stderr.write(("E" * 115) + "-----END EC PRIVATE KEY----------BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY-----" + ("F" * 40) + "\\n")
                sys.stderr.write("Caused by: recovered-after-exit-reenter-exit\\n")
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        ByteArrayInputStream clientIn = new ByteArrayInputStream(
                ("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n")
                        .getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy), 400L, 400L, 2048, 128
        );
        int code = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertEquals(0, code, "proxyErr=" + errText);
        assertFalse(errText.contains("FAKE_ADJACENT_SECRET_BODY_888"), "Secret body leaked after adjacent transitions!");

        List<String> lines = errText.lines().filter(l -> l.startsWith("[upstream-stderr] ")).toList();
        assertEquals(6, lines.size(), "Expected 6 logical stderr lines, got: " + lines);
        assertTrue(lines.get(0).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(1).contains("Caused by: safe-after-four-adjacent-transitions"), "Line 2 should pass intact: " + lines.get(1));
        assertTrue(lines.get(2).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(3).contains("[REDACTED:PRIVATE_KEY:LINE_2]"), "Line 4 should be redacted: " + lines.get(3));
        assertTrue(lines.get(4).contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"));
        assertTrue(lines.get(5).contains("Caused by: recovered-after-exit-reenter-exit"), "Line 6 should recover cleanly: " + lines.get(5));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void cs003ContinuousSubprocessStderrAndDirtyStdoutMultiLineCompoundProtectionAndRecovery() throws Exception {
        // Real continuous diagnostic subprocess emitting multi-record stderr & dirty non-JSON stdout:
        // 1) boot diagnostic record
        // 2) pretty-printed multi-line JSON compound object + nested array -> followed by benign sibling recovery
        // 3) plain KV multi-line compound array/object
        // 4) escaped-JSON multi-line compound object
        // 5) oversized stderr line (>256 chars) INSIDE an open multi-line compound block -> next line still redacted -> clean close -> normal recovery
        // 6) benign empty compound negative control
        // 7) dirty non-JSON stdout multi-line compound -> clean close -> normal non-JSON stdout recovery
        String serverPy = """
                import sys, json
                sys.stderr.write("INFO boot_record_before_compound\\n")
                sys.stderr.write("{\\n")
                sys.stderr.write('  "credentials": {\\n')
                sys.stderr.write('    "user": "svc",\\n')
                sys.stderr.write('    "val": "FAKE_SUBPROC_MULTI_OBJ_401",\\n')
                sys.stderr.write('    "pin": 778899,\\n')
                sys.stderr.write('    "nested": [\\n')
                sys.stderr.write('      "FAKE_SUBPROC_MULTI_ARR_402"\\n')
                sys.stderr.write('    ]\\n')
                sys.stderr.write('  },\\n')
                sys.stderr.write('  "cause": "Caused by: SubprocMultiJsonRecovered_A"\\n')
                sys.stderr.write("}\\n")
                sys.stderr.write("secret=[\\n")
                sys.stderr.write('  "FAKE_SUBPROC_PLAIN_KV_403",\\n')
                sys.stderr.write('  {"inner": "FAKE_SUBPROC_PLAIN_KV_404"}\\n')
                sys.stderr.write("]\\n")
                sys.stderr.write('\\\\"authorization\\\\": {\\n')
                sys.stderr.write('  \\\\"token\\\\": \\\\"FAKE_SUBPROC_ESCAPED_405\\\\"\\n')
                sys.stderr.write("}\\n")
                sys.stderr.write('"credentials": {\\n')
                sys.stderr.write('  "huge": "FAKE_SUBPROC_OVERSIZED_406_' + ('Z' * 360) + '",\\n')
                sys.stderr.write('  "after_oversized": "FAKE_SUBPROC_AFTER_OVER_407"\\n')
                sys.stderr.write("}\\n")
                sys.stderr.write("INFO normal_recovered_after_oversized_compound\\n")
                sys.stderr.write('{"credentials": {}, "secret": [], "status": "EmptyBenignKeep_B"}\\n')
                sys.stderr.flush()

                # Dirty non-JSON stdout multi-line compound followed by normal diagnostic line
                sys.stdout.write('"credentials": {\\n')
                sys.stdout.write('  "stdout_secret": "FAKE_SUBPROC_STDOUT_408"\\n')
                sys.stdout.write('}\\n')
                sys.stdout.write('INFO non_json_stdout_recovered_C\\n')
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
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                """;

        ByteArrayInputStream clientIn = new ByteArrayInputStream((
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n"
                + "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n"
        ).getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(), List.of("python3", "-u", "-c", serverPy), 400L, 400L, 4096, 256
        );
        int code = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        String outText = clientOut.toString(StandardCharsets.UTF_8);
        assertEquals(0, code, "proxyErr=" + errText);

        // Zero synthetic secret fragments may leak on either proxyErr or clientOut
        List<String> forbidden = List.of(
                "FAKE_SUBPROC_MULTI_OBJ_401", "778899", "FAKE_SUBPROC_MULTI_ARR_402",
                "FAKE_SUBPROC_PLAIN_KV_403", "FAKE_SUBPROC_PLAIN_KV_404", "FAKE_SUBPROC_ESCAPED_405",
                "FAKE_SUBPROC_OVERSIZED_406", "FAKE_SUBPROC_AFTER_OVER_407", "FAKE_SUBPROC_STDOUT_408"
        );
        for (String secret : forbidden) {
            assertFalse(errText.contains(secret), "Secret leaked in proxyErr (" + secret + "):\n" + errText);
            assertFalse(outText.contains(secret), "Secret leaked in clientOut (" + secret + "):\n" + outText);
        }

        // All subsequent benign diagnostic records and empty compound negative control must recover cleanly
        assertTrue(errText.contains("INFO boot_record_before_compound"), errText);
        assertTrue(errText.contains("Caused by: SubprocMultiJsonRecovered_A"), errText);
        assertTrue(errText.contains("[REDACTED:OVERSIZED_STDERR_LINE_OMITTED]"), errText);
        assertTrue(errText.contains("INFO normal_recovered_after_oversized_compound"), errText);
        assertTrue(errText.contains("{\"credentials\": {}, \"secret\": [], \"status\": \"EmptyBenignKeep_B\"}"), errText);
        assertTrue(errText.contains("INFO non_json_stdout_recovered_C"), errText);
        assertTrue(outText.contains("fetch_jvm_log"), "Normal MCP JSON-RPC responses must still succeed: " + outText);
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    void cs003ContinuousSubprocessStderrCompoundOverLimitAndUnsupportedShapesFailClosed() throws Exception {
        // 1. Nesting depth > MAX_COMPOUND_NESTING_DEPTH across continuous stderr lines -> explicit DEPTH_EXCEEDED fail-closed
        String deepPy = """
                import sys, json
                sys.stderr.write('"credentials": {\\n')
                sys.stderr.write(('{' * 35) + '\\n')
                sys.stderr.write('  "deep": "FAKE_DEEP_SUBPROC_501"\\n')
                sys.stderr.write(('}' * 36) + '\\n')
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        // 2. Char budget > MAX_COMPOUND_VALUE_CHARS (65536) across multi-line stderr -> explicit LIMIT_EXCEEDED fail-closed in O(1) memory
        String limitPy = """
                import sys, json
                sys.stderr.write('"credentials": {\\n')
                for i in range(400):
                    sys.stderr.write(f'  "k{i}": "' + ('x' * 170) + '",\\n')
                sys.stderr.write('  "over": "FAKE_LIMIT_SUBPROC_502"\\n')
                sys.stderr.write('}\\n')
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        // 3. Mismatched delimiter inside multi-line compound -> explicit UNCLOSED fail-closed, never leaking subsequent lines
        String mismatchPy = """
                import sys, json
                sys.stderr.write('"credentials": {\\n')
                sys.stderr.write('  "k": "FAKE_MISMATCH_SUBPROC_503"\\n')
                sys.stderr.write(']\\n')
                sys.stderr.write('  "after": "FAKE_MISMATCH_AFTER_504"\\n')
                sys.stderr.write('}\\n')
                sys.stderr.flush()
                for line in sys.stdin:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("method") == "initialize":
                        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{}}}) + "\\n")
                        sys.stdout.flush()
                """;

        byte[] initReq = ("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n")
                .getBytes(StandardCharsets.UTF_8);

        // Run Case 1: Depth exceeded
        ByteArrayOutputStream deepOut = new ByteArrayOutputStream();
        ByteArrayOutputStream deepErr = new ByteArrayOutputStream();
        int deepCode = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", deepPy), 400L, 400L, 4096, 512)
                .run(new ByteArrayInputStream(initReq), deepOut, new PrintStream(deepErr, true, StandardCharsets.UTF_8));
        String deepErrText = deepErr.toString(StandardCharsets.UTF_8);
        assertEquals(0, deepCode, deepErrText);
        assertFalse(deepErrText.contains("FAKE_DEEP_SUBPROC_501"), deepErrText);
        assertTrue(deepErrText.contains("[REDACTED:KV_SECRET_COMPOUND_DEPTH_EXCEEDED:LINE_"), deepErrText);

        // Run Case 2: Char limit exceeded
        ByteArrayOutputStream limitOut = new ByteArrayOutputStream();
        ByteArrayOutputStream limitErr = new ByteArrayOutputStream();
        int limitCode = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", limitPy), 400L, 400L, 4096, 512)
                .run(new ByteArrayInputStream(initReq), limitOut, new PrintStream(limitErr, true, StandardCharsets.UTF_8));
        String limitErrText = limitErr.toString(StandardCharsets.UTF_8);
        assertEquals(0, limitCode, limitErrText);
        assertFalse(limitErrText.contains("FAKE_LIMIT_SUBPROC_502"), limitErrText);
        assertTrue(limitErrText.contains("[REDACTED:KV_SECRET_COMPOUND_LIMIT_EXCEEDED:LINE_"), limitErrText);

        // Run Case 3: Mismatched delimiter
        ByteArrayOutputStream mismatchOut = new ByteArrayOutputStream();
        ByteArrayOutputStream mismatchErr = new ByteArrayOutputStream();
        int mismatchCode = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", mismatchPy), 400L, 400L, 4096, 512)
                .run(new ByteArrayInputStream(initReq), mismatchOut, new PrintStream(mismatchErr, true, StandardCharsets.UTF_8));
        String mismatchErrText = mismatchErr.toString(StandardCharsets.UTF_8);
        assertEquals(0, mismatchCode, mismatchErrText);
        assertFalse(mismatchErrText.contains("FAKE_MISMATCH_SUBPROC_503"), mismatchErrText);
        assertFalse(mismatchErrText.contains("FAKE_MISMATCH_AFTER_504"), mismatchErrText);
        assertTrue(mismatchErrText.contains("[REDACTED:KV_SECRET_COMPOUND_UNCLOSED:LINE_"), mismatchErrText);
    }

    @Test
    void cs009ControlledConcurrentShutdownFreezesAdmissionAndGuaranteesExactOnceTerminalOutcome() throws Exception {
        // Upstream replies immediately to initialize & id=2, holds id=3 forever, and crashes on id=4
        String upPy = String.join("\n",
                "import sys, json, time",
                "for line in sys.stdin:",
                "    msg = json.loads(line)",
                "    mid = msg.get('id')",
                "    m = msg.get('method')",
                "    if m == 'initialize':",
                "        print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':'2025-11-25','capabilities':{}}}), flush=True)",
                "    elif m == 'ping' and mid == 2:",
                "        print(json.dumps({'jsonrpc':'2.0','id':2,'result':{'ok':True}}), flush=True)",
                "    elif m == 'ping' and mid == 3:",
                "        # hold in-flight without replying",
                "        pass",
                "    elif m == 'ping' and mid == 4:",
                "        sys.exit(9)"
        );

        java.io.PipedOutputStream clientWriteEnd = new java.io.PipedOutputStream();
        java.io.PipedInputStream clientIn = new java.io.PipedInputStream(clientWriteEnd);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(baseConfig(), List.of("python3", "-u", "-c", upPy), 400L, 400L);
        Thread proxyThread = Thread.ofVirtual().start(() -> {
            try {
                runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
            } catch (Exception ignored) {
            }
        });

        try (java.io.BufferedWriter w = new java.io.BufferedWriter(new java.io.OutputStreamWriter(clientWriteEnd, StandardCharsets.UTF_8))) {
            w.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n");
            w.write("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{}}\n");
            w.write("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{}}\n");
            w.flush();
            Thread.sleep(150);
            // Trigger upstream crash while id=3 is in-flight, and send id=5 right during shutdown
            w.write("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\",\"params\":{}}\n");
            w.flush();
            Thread.sleep(100);
            try {
                w.write("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\",\"params\":{}}\n");
                w.flush();
            } catch (Exception ignored) {
            }
        }

        proxyThread.join(5_000L);
        assertFalse(proxyThread.isAlive(), "Proxy must terminate within bounded shutdown timeout");

        String outText = clientOut.toString(StandardCharsets.UTF_8);
        com.fasterxml.jackson.databind.ObjectMapper om = new com.fasterxml.jackson.databind.ObjectMapper();
        java.util.Map<Integer, Integer> counts = new java.util.HashMap<>();
        java.util.Map<Integer, com.fasterxml.jackson.databind.JsonNode> lastResp = new java.util.HashMap<>();
        for (String line : outText.split("\\R")) {
            if (line.isBlank()) continue;
            var node = om.readTree(line);
            if (node.has("id") && node.get("id").isInt()) {
                int id = node.get("id").asInt();
                counts.merge(id, 1, Integer::sum);
                lastResp.put(id, node);
            }
        }

        // id=1 and id=2 succeeded exactly once; id=3 and id=4 received exactly one deterministic -32099 error
        assertEquals(1, counts.getOrDefault(1, 0), outText);
        assertEquals(1, counts.getOrDefault(2, 0), outText);
        assertTrue(lastResp.get(2).has("result"), outText);
        assertEquals(1, counts.getOrDefault(3, 0), outText);
        assertEquals(-32099, lastResp.get(3).path("error").path("code").asInt(), outText);
        assertEquals(1, counts.getOrDefault(4, 0), outText);
        assertEquals(-32099, lastResp.get(4).path("error").path("code").asInt(), outText);
        // If id=5 reached the proxy during shutdown, it must be rejected with -32099 (never succeed or duplicate)
        if (counts.containsKey(5)) {
            assertEquals(1, counts.get(5), outText);
            assertEquals(-32099, lastResp.get(5).path("error").path("code").asInt(), outText);
        }
    }

    @Test
    void cs009AcceptedVirtualToolAbortedSemanticsDistinctFromLatePostFreezeRejection() throws Exception {
        String upPy = String.join("\n",
                "import sys, json",
                "for line in sys.stdin:",
                "    msg = json.loads(line)",
                "    mid = msg.get('id')",
                "    m = msg.get('method')",
                "    if m == 'initialize':",
                "        print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':'2025-11-25','capabilities':{}}}), flush=True)",
                "    elif m == 'ping' and mid == 99:",
                "        sys.exit(7)"
        );

        java.util.concurrent.CountDownLatch vtoolEntered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch blockVtoolForever = new java.util.concurrent.CountDownLatch(1);

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(),
                List.of("python3", "-u", "-c", upPy),
                200L, 200L, 4096, 512,
                io.github.mcpshield.core.EvidenceStore.DEFAULT_SEARCH_STEP_BUDGET,
                io.github.mcpshield.core.EvidenceStore.DEFAULT_SEARCH_TIMEOUT_MS,
                2,
                dispatch -> {
                    if (dispatch.idNode().asInt() == 10) {
                        vtoolEntered.countDown();
                        try {
                            blockVtoolForever.await(10, java.util.concurrent.TimeUnit.SECONDS);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                }
        );

        java.io.PipedOutputStream clientWriteEnd = new java.io.PipedOutputStream();
        java.io.PipedInputStream clientIn = new java.io.PipedInputStream(clientWriteEnd);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        Thread proxyThread = Thread.ofVirtual().start(() -> {
            try {
                runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
            } catch (Exception ignored) {
            }
        });

        try (java.io.BufferedWriter w = new java.io.BufferedWriter(new java.io.OutputStreamWriter(clientWriteEnd, StandardCharsets.UTF_8))) {
            w.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}\n");
            w.write("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"shield_read_chunk\",\"arguments\":{\"handle_id\":\"ev_missing\"}}}\n");
            w.flush();
            assertTrue(vtoolEntered.await(3, java.util.concurrent.TimeUnit.SECONDS), "Accepted virtual tool did not start");
            // Trigger upstream crash while accepted virtual tool id=10 is still in-flight
            w.write("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\",\"params\":{}}\n");
            w.flush();
            Thread.sleep(600);
        }

        proxyThread.join(5_000L);
        blockVtoolForever.countDown();
        assertFalse(proxyThread.isAlive(), "Proxy must finish within bounded shutdown time");

        String outText = clientOut.toString(StandardCharsets.UTF_8);
        com.fasterxml.jackson.databind.ObjectMapper om = new com.fasterxml.jackson.databind.ObjectMapper();
        int count10 = 0;
        String msg10 = "";
        int code10 = 0;
        for (String line : outText.split("\\R")) {
            if (line.isBlank()) continue;
            var node = om.readTree(line);
            if (node.has("id") && node.get("id").isInt() && node.get("id").asInt() == 10) {
                count10++;
                code10 = node.path("error").path("code").asInt();
                msg10 = node.path("error").path("message").asText();
            }
        }
        assertEquals(1, count10, "Accepted virtual tool id=10 must receive exact-once terminal error: " + outText);
        assertEquals(-32099, code10, outText);
        assertTrue(msg10.contains("outcome is unknown"), "Must report unknown outcome, not 'was not accepted': " + msg10);
        assertFalse(msg10.contains("was not accepted"), "Already-accepted task must NOT say 'was not accepted': " + msg10);
    }

    @Test
    void cs009AliveNonConsumingUpstreamBoundedShutdownNeverBlocksOnStdinClose(@org.junit.jupiter.api.io.TempDir java.nio.file.Path tempDir) throws Exception {
        java.nio.file.Path readyFile = tempDir.resolve("cs009-upstream-ready.pid");
        java.nio.file.Path triggerFile = tempDir.resolve("cs009-shutdown-trigger.flag");

        // Upstream starts, writes its PID to readyFile, NEVER reads stdin, waits for independent triggerFile,
        // emits an oversized stdout frame to trigger proxy shutdown, then stays alive sleeping 30s.
        String upPy = String.join("\n",
                "import os, pathlib, sys, time",
                "ready = pathlib.Path(sys.argv[1])",
                "trigger = pathlib.Path(sys.argv[2])",
                "ready.write_text(str(os.getpid()), encoding='utf-8')",
                "deadline = time.monotonic() + 15.0",
                "while not trigger.exists() and time.monotonic() < deadline:",
                "    time.sleep(0.02)",
                "sys.stdout.write('X' * 20000 + chr(10))",
                "sys.stdout.flush()",
                "time.sleep(30)"
        );

        java.io.PipedOutputStream clientWriteEnd = new java.io.PipedOutputStream();
        java.io.PipedInputStream clientIn = new java.io.PipedInputStream(clientWriteEnd, 65536);
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();
        java.util.concurrent.atomic.AtomicReference<Throwable> runnerError = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicInteger exitCodeRef = new java.util.concurrent.atomic.AtomicInteger(Integer.MIN_VALUE);

        StdioProxyRunner runner = new StdioProxyRunner(
                baseConfig(),
                List.of("python3", "-u", "-c", upPy, readyFile.toString(), triggerFile.toString()),
                250L, 250L, 16_384, 256
        );
        Thread proxyThread = Thread.ofVirtual().start(() -> {
            try {
                exitCodeRef.set(runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8)));
            } catch (Throwable t) {
                runnerError.set(t);
            }
        });

        ProcessHandle upstreamHandle = null;
        Thread feeder = null;
        java.util.concurrent.atomic.AtomicBoolean shutdownTriggered = new java.util.concurrent.atomic.AtomicBoolean(false);
        try {
            // 1. Deterministically prove upstream started without syntax/startup errors and is alive
            long readyDeadline = System.currentTimeMillis() + 5_000L;
            while (!java.nio.file.Files.exists(readyFile) && System.currentTimeMillis() < readyDeadline) {
                Thread.sleep(20L);
            }
            assertTrue(java.nio.file.Files.exists(readyFile), "Upstream must signal readiness via PID file; stderr=" + proxyErr.toString(StandardCharsets.UTF_8));
            long upstreamPid = Long.parseLong(java.nio.file.Files.readString(readyFile, StandardCharsets.UTF_8).trim());
            upstreamHandle = ProcessHandle.of(upstreamPid).orElseThrow(() -> new AssertionError("Upstream PID not found: " + upstreamPid));
            assertTrue(upstreamHandle.isAlive(), "Upstream must be alive before backpressure phase");

            // 2. Flood >256 KB of valid JSON-RPC frames and deterministically prove feeder enters a stable blocking write
            java.util.concurrent.atomic.AtomicInteger writtenFrames = new java.util.concurrent.atomic.AtomicInteger(0);
            java.util.concurrent.atomic.AtomicBoolean inBlockingWrite = new java.util.concurrent.atomic.AtomicBoolean(false);
            java.util.concurrent.atomic.AtomicBoolean feederCompleted = new java.util.concurrent.atomic.AtomicBoolean(false);
            java.util.concurrent.atomic.AtomicReference<Throwable> preTriggerFeederError = new java.util.concurrent.atomic.AtomicReference<>();
            String padding = "P".repeat(4000);
            feeder = Thread.ofVirtual().start(() -> {
                try (java.io.BufferedWriter w = new java.io.BufferedWriter(new java.io.OutputStreamWriter(clientWriteEnd, StandardCharsets.UTF_8))) {
                    // First frame is a tracked request id=1
                    inBlockingWrite.set(true);
                    w.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{}}\n");
                    w.flush();
                    inBlockingWrite.set(false);
                    writtenFrames.incrementAndGet();
                    // Subsequent notifications saturate both client pipe and upstream OS stdin pipe buffer (~64KB)
                    for (int i = 0; i < 120; i++) {
                        inBlockingWrite.set(true);
                        w.write("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"pad\":\"" + padding + "\"}}\n");
                        w.flush();
                        inBlockingWrite.set(false);
                        writtenFrames.incrementAndGet();
                    }
                    feederCompleted.set(true);
                } catch (Throwable t) {
                    if (!shutdownTriggered.get()) {
                        preTriggerFeederError.set(t);
                    }
                }
            });

            // Wait until >=16 frames have been written AND feeder is stably blocked inside write()/flush() for >=200ms
            long bpDeadline = System.currentTimeMillis() + 4_000L;
            boolean stableBackpressure = false;
            int lastCount = -1;
            long stableSinceMs = 0L;
            while (System.currentTimeMillis() < bpDeadline) {
                assertNull(preTriggerFeederError.get(), "Feeder failed unexpectedly before trigger: " + preTriggerFeederError.get());
                int cur = writtenFrames.get();
                if (cur >= 16 && inBlockingWrite.get() && feeder.isAlive()) {
                    if (cur == lastCount) {
                        if (System.currentTimeMillis() - stableSinceMs >= 200L) {
                            stableBackpressure = true;
                            break;
                        }
                    } else {
                        lastCount = cur;
                        stableSinceMs = System.currentTimeMillis();
                    }
                }
                Thread.sleep(20L);
            }
            assertNull(preTriggerFeederError.get(), "Feeder must not error before trigger: " + preTriggerFeederError.get());
            assertTrue(writtenFrames.get() >= 16, "Expected >=16 frames written to saturate pipes, got " + writtenFrames.get());
            assertTrue(stableBackpressure, "Feeder must be stably blocked in write()/flush() due to OS pipe backpressure (inWrite=" + inBlockingWrite.get() + ", alive=" + feeder.isAlive() + ", frames=" + writtenFrames.get() + ")");
            assertFalse(feederCompleted.get(), "Feeder must not complete while upstream ignores stdin");
            assertTrue(feeder.isAlive(), "Feeder thread must still be alive and blocked in write");
            assertTrue(upstreamHandle.isAlive(), "Upstream must still be alive while ignoring stdin");
            assertTrue(proxyThread.isAlive(), "Proxy must still be running before independent shutdown trigger");

            // 3. Independently trigger shutdown via oversized stdout frame while upstreamWriteLock is blocked on full stdin pipe
            long shutdownStartMs = System.currentTimeMillis();
            shutdownTriggered.set(true);
            java.nio.file.Files.writeString(triggerFile, "go", StandardCharsets.UTF_8);

            // Assert proxy exits within bounded time BEFORE ANY client-side cleanup occurs
            proxyThread.join(5_000L);
            long shutdownElapsedMs = System.currentTimeMillis() - shutdownStartMs;
            String errText = proxyErr.toString(StandardCharsets.UTF_8);
            assertFalse(proxyThread.isAlive(), "Proxy must terminate within bounded time purely from trigger before cleanup (elapsed=" + shutdownElapsedMs + "ms, stderr=" + errText + ")");
            assertNull(runnerError.get(), "Runner must not throw uncaught exception: " + runnerError.get());
            assertFalse(errText.contains("SyntaxError") || errText.contains("Traceback"), "Upstream Python script must not fail with syntax/runtime error: " + errText);

            // 4. Verify upstream subprocess is actually terminated within bounded deadline (no orphan left alive)
            long procExitDeadline = System.currentTimeMillis() + 2_000L;
            while (upstreamHandle.isAlive() && System.currentTimeMillis() < procExitDeadline) {
                Thread.sleep(20L);
            }
            assertFalse(upstreamHandle.isAlive(), "Non-consuming upstream subprocess must be terminated on bounded shutdown");

            // 5. Verify tracked request id=1 received exact-once deterministic -32099 terminal error with expected oversized-frame reason
            ObjectMapper om = new ObjectMapper();
            String outText = clientOut.toString(StandardCharsets.UTF_8);
            int count1 = 0;
            int code1 = 0;
            String msg1 = "";
            for (String line : outText.split("\\R")) {
                if (line.isBlank()) continue;
                var node = om.readTree(line);
                if (node.has("id") && node.get("id").isInt() && node.get("id").asInt() == 1) {
                    count1++;
                    code1 = node.path("error").path("code").asInt();
                    msg1 = node.path("error").path("message").asText();
                }
            }
            assertEquals(1, count1, "Tracked request id=1 must receive exact-once terminal error: " + outText);
            assertEquals(-32099, code1, outText);
            assertTrue(msg1.contains("upstream_frame_exceeded_limit=16384"), "Expected oversized upstream frame shutdown reason, got: " + msg1);
        } finally {
            shutdownTriggered.set(true);
            try {
                clientWriteEnd.close();
            } catch (java.io.IOException ignored) {
            }
            if (feeder != null) {
                feeder.interrupt();
                feeder.join(1_000L);
            }
            if (upstreamHandle != null && upstreamHandle.isAlive()) {
                upstreamHandle.destroyForcibly();
            }
        }
    }
}
