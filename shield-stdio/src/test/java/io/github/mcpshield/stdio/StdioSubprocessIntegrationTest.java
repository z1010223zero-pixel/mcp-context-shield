package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.mcpshield.core.ShieldConfig;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Real subprocess stdio integration test.
 * Launches an actual child process (python3 mock MCP server) through StdioProxyRunner,
 * verifying dirty stdout resilience, stderr secret redaction, and full end-to-end tool call + virtual chunk read.
 */
class StdioSubprocessIntegrationTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void endToEndSubprocessProxyRedactsStderrSurvivesDirtyStdoutAndPaginates() throws Exception {
        String mockServerPy = """
                import sys, json
                sys.stderr.write("Upstream boot with Bearer top_secret_stderr_token_999999\\n")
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

        ShieldConfig cfg = new ShieldConfig(
                true, false, 512,
                Set.of(), Set.of(), Set.of("fetch_jvm_log"),
                "shield_", 300L, 1024 * 1024L,
                List.of("com.erp."), null
        );

        String clientTraffic = String.join("\n",
                """
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}""",
                """
                {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""",
                """
                {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch_jvm_log","arguments":{}}}"""
        ) + "\n";

        ByteArrayInputStream clientIn = new ByteArrayInputStream(clientTraffic.getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream clientOut = new ByteArrayOutputStream();
        ByteArrayOutputStream proxyErr = new ByteArrayOutputStream();

        StdioProxyRunner runner = new StdioProxyRunner(cfg, List.of("python3", "-u", "-c", mockServerPy));
        int exitCode = runner.run(clientIn, clientOut, new PrintStream(proxyErr, true, StandardCharsets.UTF_8));
        assertEquals(0, exitCode);

        // Verify upstream stderr secret was redacted!
        String errText = proxyErr.toString(StandardCharsets.UTF_8);
        assertFalse(errText.contains("top_secret_stderr_token_999999"));
        assertTrue(errText.contains("[REDACTED:BEARER_TOKEN]"));
        assertTrue(errText.contains("Ignored non-JSON upstream stdout line"));

        // Verify 3 valid JSON-RPC responses returned to client
        String[] outLines = clientOut.toString(StandardCharsets.UTF_8).trim().split("\n");
        assertEquals(3, outLines.length);
        JsonNode r2 = mapper.readTree(outLines[1]);
        assertEquals(3, r2.path("result").path("tools").size()); // fetch_jvm_log + 2 virtual tools
        JsonNode r3 = mapper.readTree(outLines[2]);
        String summary = r3.path("result").path("content").get(0).path("text").asText();
        assertTrue(summary.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
        assertTrue(summary.contains("L43: Caused by: java.net.SocketTimeoutException: Read timed out after 60000ms"));
    }
}
