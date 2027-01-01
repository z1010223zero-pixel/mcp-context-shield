package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end integration test using the REAL official MCP Java SDK 2.2.1 client
 * (McpSyncClient + StdioClientTransport) talking to a real JVM subprocess running ShieldStdioMain,
 * which in turn proxies a real Python mock MCP server subprocess.
 * Uses strictly fictional placeholder credentials (zero real data).
 */
class OfficialSdkClientE2eTest {

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    void officialMcpJavaSdkClientEndToEndThroughShieldCliProcess(@TempDir Path tmp) throws Exception {
        Path cfgFile = tmp.resolve("shield-e2e.yaml");
        Files.writeString(cfgFile, """
                strictMode: true
                failClosedOnUnsupportedContent: false
                thresholdBytes: 512
                virtualToolPrefix: "shield_"
                cacheTtlSeconds: 120
                cacheMaxBytes: 1048576
                compressAllowlist:
                  - fetch_jvm_log
                businessPackagePrefixes:
                  - com.erp.
                """);

        Path upstreamPy = tmp.resolve("mock_upstream.py");
        Files.writeString(upstreamPy, """
                import sys, json
                sys.stderr.write("-----BEGIN PRIVATE KEY-----\\n")
                sys.stderr.write("DUMMY_E2E_SDK_STDERR_PEM_LINE_001\\n")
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
                        resp = {
                            "jsonrpc": "2.0",
                            "id": mid,
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "mock-jvm-mcp", "version": "0.1.0"},
                                "instructions": "Demo note Bearer DUMMY_E2E_SDK_INIT_TOKEN_001"
                            }
                        }
                    elif method == "notifications/initialized":
                        continue
                    elif method == "tools/list":
                        resp = {
                            "jsonrpc": "2.0",
                            "id": mid,
                            "result": {
                                "tools": [
                                    {
                                        "name": "fetch_jvm_log",
                                        "description": "Returns JVM logs (password=DUMMY_E2E_SDK_DESC_PASS_001)",
                                        "inputSchema": {"type": "object", "properties": {}}
                                    }
                                ]
                            }
                        }
                    elif method == "tools/call":
                        lines = ["2026-12-28 16:40:00 INFO filler " + ("z" * 60) for _ in range(40)]
                        lines.append("java.lang.IllegalStateException: e2e-outer")
                        lines.append("\\tat com.erp.payment.PayService.charge(PayService.java:64)")
                        lines.append("Caused by: java.net.SocketTimeoutException: Read timed out after 45000ms")
                        lines.append("\\tat com.erp.payment.BankClient.send(BankClient.java:118)")
                        resp = {
                            "jsonrpc": "2.0",
                            "id": mid,
                            "result": {
                                "content": [{"type": "text", "text": "\\n".join(lines)}]
                            }
                        }
                    else:
                        continue
                    sys.stdout.write(json.dumps(resp) + "\\n")
                    sys.stdout.flush()
                """);

        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("java.class.path");

        ServerParameters params = ServerParameters.builder(javaBin)
                .args(
                        "-cp", classpath,
                        "io.github.mcpshield.stdio.ShieldStdioMain",
                        "--config", cfgFile.toString(),
                        "--",
                        "python3", "-u", upstreamPy.toString()
                )
                .build();

        StdioClientTransport transport = new StdioClientTransport(params, new JacksonMcpJsonMapper(new ObjectMapper()));
        List<String> capturedStderr = new CopyOnWriteArrayList<>();
        transport.setStdErrorHandler(capturedStderr::add);

        try (McpSyncClient client = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(10))
                .build()) {
            // 1. Official SDK handshake
            McpSchema.InitializeResult init = client.initialize();
            assertEquals("2025-11-25", init.protocolVersion());
            assertNotNull(init.instructions());
            assertFalse(init.instructions().contains("DUMMY_E2E_SDK_INIT_TOKEN_001"));
            assertTrue(init.instructions().contains("[REDACTED:BEARER_TOKEN]"));

            // 2. Official SDK tools/list -> upstream tool + 2 virtual tools, catalog redacted
            McpSchema.ListToolsResult tools = client.listTools();
            assertEquals(3, tools.tools().size());
            McpSchema.Tool fetchTool = tools.tools().stream()
                    .filter(t -> "fetch_jvm_log".equals(t.name()))
                    .findFirst().orElseThrow();
            assertFalse(fetchTool.description().contains("DUMMY_E2E_SDK_DESC_PASS_001"));
            assertTrue(tools.tools().stream().anyMatch(t -> "shield_read_chunk".equals(t.name())));
            assertTrue(tools.tools().stream().anyMatch(t -> "shield_search_output".equals(t.name())));

            // 3. Official SDK tools/call -> compressed JVM evidence summary
            McpSchema.CallToolResult callRes = client.callTool(new McpSchema.CallToolRequest("fetch_jvm_log", Map.of()));
            assertFalse(Boolean.TRUE.equals(callRes.isError()));
            String summary = ((McpSchema.TextContent) callRes.content().get(0)).text();
            assertTrue(summary.contains("[MCP-SHIELD JVM EVIDENCE SUMMARY]"));
            assertTrue(summary.contains("L43: Caused by: java.net.SocketTimeoutException: Read timed out after 45000ms"));

            String handleId = summary.lines()
                    .filter(l -> l.startsWith("handle_id: "))
                    .findFirst().orElseThrow()
                    .substring("handle_id: ".length()).trim();

            // 4. Official SDK virtual shield_read_chunk -> exact original line numbers
            McpSchema.CallToolResult chunkRes = client.callTool(new McpSchema.CallToolRequest(
                    "shield_read_chunk",
                    Map.of("handle_id", handleId, "start_line", 41, "limit", 5)
            ));
            assertFalse(Boolean.TRUE.equals(chunkRes.isError()),
                    "shield_read_chunk returned error for handle_id=" + handleId);
            String chunkText = ((McpSchema.TextContent) chunkRes.content().get(0)).text();
            String chunkStatus = "isError=" + chunkRes.isError() + ", len=" + chunkText.length()
                    + ", handle=" + handleId + ", head=" + chunkText.substring(0, Math.min(48, chunkText.length())).replace("\n", " ");
            assertTrue(chunkText.contains("L41: java.lang.IllegalStateException: e2e-outer"), chunkStatus);
            assertTrue(chunkText.contains("L43: Caused by: java.net.SocketTimeoutException: Read timed out after 45000ms"), chunkStatus);

            // 5. Official SDK virtual shield_search_output -> exact match at L43
            McpSchema.CallToolResult searchRes = client.callTool(new McpSchema.CallToolRequest(
                    "shield_search_output",
                    Map.of("handle_id", handleId, "query", "SocketTimeoutException")
            ));
            assertFalse(Boolean.TRUE.equals(searchRes.isError()),
                    "shield_search_output returned error for handle_id=" + handleId);
            String searchText = ((McpSchema.TextContent) searchRes.content().get(0)).text();
            assertTrue(searchText.contains("Match at L43"),
                    "isError=" + searchRes.isError() + ", len=" + searchText.length() + ", handle=" + handleId);
        }

        // 6. Verify cross-line PEM private key on upstream stderr was redacted before reaching client
        String allStderr = String.join("\n", capturedStderr);
        assertFalse(allStderr.contains("DUMMY_E2E_SDK_STDERR_PEM_LINE_001"));
        assertTrue(allStderr.contains("[REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(allStderr.contains("[REDACTED:PRIVATE_KEY:LINE_2]"));
    }
}
