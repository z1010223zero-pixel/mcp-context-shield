package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * CS-019 protocol-level regression suite verifying that RedactionEngine, EvidenceStore, and
 * JvmLogCompressor share an identical physical line-number contract across LF, CRLF, CR-only,
 * and mixed-EOL logs with trailing blank lines while preserving original UTF-8 byte counts.
 */
class SharedLineNumberContractTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern HANDLE_PATTERN = Pattern.compile("handle_id:\\s*(ev_[a-z]+)");
    private static final Pattern TOTAL_LINES_PATTERN = Pattern.compile("total_lines=(\\d+)");
    private static final Pattern RAW_BYTES_PATTERN = Pattern.compile("redacted_bytes=(\\d+)");
    private static final Pattern READ_HEADER_PATTERN = Pattern.compile("lines=L(\\d+)-L(\\d+) of (\\d+)");

    private static McpProtocolHandler newHandler() throws Exception {
        McpProtocolHandler handler = new McpProtocolHandler(
                new ShieldConfig(
                        true,
                        false,
                        512,
                        Set.of(),
                        Set.of(),
                        Set.of("fetch_log"),
                        "shield_",
                        300,
                        65536,
                        List.of(),
                        null
                ),
                new RedactionEngine(),
                new EvidenceStore(300L, 65536L),
                new JvmLogCompressor(List.of()),
                new StatsLogger(null),
                "session-eol-test",
                "upstream-eol-test"
        );
        // Observe tools/list declaration (no outputSchema) so fetch_log satisfies the strict compressibility contract.
        assertNotNull(handler.onClientMessage("""
                {"jsonrpc":"2.0","id":100,"method":"tools/list","params":{}}
                """).forwardToUpstream());
        assertNotNull(handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":100,"result":{"tools":[{"name":"fetch_log","description":"log","inputSchema":{"type":"object"}}]}}
                """).respondToClient());
        return handler;
    }

    private static String sendUpstreamLogCall(McpProtocolHandler handler, int id, String upstreamLog) throws Exception {
        ObjectNode req = MAPPER.createObjectNode();
        req.put("jsonrpc", "2.0");
        req.put("id", id);
        req.put("method", "tools/call");
        ObjectNode params = req.putObject("params");
        params.put("name", "fetch_log");
        params.putObject("arguments");
        var clientAction = handler.onClientMessage(MAPPER.writeValueAsString(req));
        assertNotNull(clientAction.forwardToUpstream(), "fetch_log call must forward to upstream");

        ObjectNode upstreamResp = MAPPER.createObjectNode();
        upstreamResp.put("jsonrpc", "2.0");
        upstreamResp.put("id", id);
        ObjectNode res = upstreamResp.putObject("result");
        ObjectNode textContent = res.putArray("content").addObject();
        textContent.put("type", "text");
        textContent.put("text", upstreamLog);

        var upstreamAction = handler.onUpstreamMessage(MAPPER.writeValueAsString(upstreamResp));
        assertNotNull(upstreamAction.respondToClient());
        JsonNode clientResp = MAPPER.readTree(upstreamAction.respondToClient());
        assertFalse(clientResp.has("error"), "tools/call should succeed: " + clientResp);
        return clientResp.at("/result/content/0/text").asText();
    }

    private static String callVirtualTool(McpProtocolHandler handler, int id, String toolName, ObjectNode args) throws Exception {
        ObjectNode req = MAPPER.createObjectNode();
        req.put("jsonrpc", "2.0");
        req.put("id", id);
        req.put("method", "tools/call");
        ObjectNode params = req.putObject("params");
        params.put("name", toolName);
        params.set("arguments", args);
        var action = handler.onClientMessage(MAPPER.writeValueAsString(req));
        assertNull(action.forwardToUpstream(), "virtual tool must not forward to upstream");
        assertNotNull(action.respondToClient());
        JsonNode resp = MAPPER.readTree(action.respondToClient());
        assertFalse(resp.has("error"), toolName + " should succeed: " + resp);
        assertFalse(resp.at("/result/isError").asBoolean(false), toolName + " should not set isError: " + resp);
        return resp.at("/result/content/0/text").asText();
    }

    private static void verifyEndToEndLineContract(
            String payload,
            int expectedTotalLines,
            int expectedOomLine,
            String searchNeedle
    ) throws Exception {
        assertTrue(payload.getBytes(StandardCharsets.UTF_8).length > 512, "Test payload must exceed 512-byte threshold");
        McpProtocolHandler handler = newHandler();

        // 1. tools/call -> compressed summary + cached handle
        String summary = sendUpstreamLogCall(handler, 1, payload);

        Matcher hMatcher = HANDLE_PATTERN.matcher(summary);
        assertTrue(hMatcher.find(), "Summary must expose handle_id: " + summary);
        String handleId = hMatcher.group(1);

        Matcher linesMatcher = TOTAL_LINES_PATTERN.matcher(summary);
        assertTrue(linesMatcher.find(), "Summary must expose Total lines: " + summary);
        assertEquals(expectedTotalLines, Integer.parseInt(linesMatcher.group(1)),
                "Summary total lines mismatch: " + summary);

        Matcher bytesMatcher = RAW_BYTES_PATTERN.matcher(summary);
        assertTrue(bytesMatcher.find(), "Summary must expose Raw bytes: " + summary);
        int expectedUtf8Bytes = payload.getBytes(StandardCharsets.UTF_8).length;
        assertEquals(expectedUtf8Bytes, Integer.parseInt(bytesMatcher.group(1)),
                "Summary Raw bytes must preserve exact UTF-8 byte length: " + summary);

        assertTrue(summary.contains("L" + expectedOomLine + ":"),
                "Summary must cite OOM anchor at L" + expectedOomLine + ": " + summary);

        // 2. shield_search_output -> must find anchor on exact same line number
        ObjectNode searchArgs = MAPPER.createObjectNode();
        searchArgs.put("handle_id", handleId);
        searchArgs.put("query", searchNeedle);
        String searchText = callVirtualTool(handler, 2, "shield_search_output", searchArgs);
        assertTrue(searchText.contains("L" + expectedOomLine + ":"),
                "search must locate anchor at exact line L" + expectedOomLine + ": " + searchText);
        assertTrue(searchText.contains(searchNeedle), "search snippet must contain needle: " + searchText);

        // 3. shield_read_chunk at exact summary anchor line -> must return same totalLines & OOM line
        ObjectNode readArgs = MAPPER.createObjectNode();
        readArgs.put("handle_id", handleId);
        readArgs.put("start_line", expectedOomLine);
        readArgs.put("limit", 1);
        String readText = callVirtualTool(handler, 3, "shield_read_chunk", readArgs);
        Matcher readHeader = READ_HEADER_PATTERN.matcher(readText);
        assertTrue(readHeader.find(), "read_chunk must include Lines header: " + readText);
        assertEquals(expectedOomLine, Integer.parseInt(readHeader.group(1)));
        assertEquals(expectedOomLine, Integer.parseInt(readHeader.group(2)));
        assertEquals(expectedTotalLines, Integer.parseInt(readHeader.group(3)),
                "read_chunk totalLines must match summary totalLines: " + readText);
        assertTrue(readText.contains("L" + expectedOomLine + ": ") && readText.contains(searchNeedle),
                "read_chunk must return the exact anchor line L" + expectedOomLine + ": " + readText);
    }

    @Test
    void mixedTerminatorsWithTrailingBlankLineAlignAcrossToolsCallSearchAndReadChunk() throws Exception {
        String pad = "info-padding-".repeat(120);
        // L1 (CRLF), L2 (CR-only), L3 (CR-only), L4 (LF -> OOM), L5 (trailing empty line after LF)
        String payload = "2027-01-02T01:00:01Z INFO boot " + pad + "\r\n"
                + "2027-01-02T01:00:02Z INFO step-two " + pad + "\r"
                + "2027-01-02T01:00:03Z INFO step-three " + pad + "\r"
                + "2027-01-02T01:00:04Z ERROR java.lang.OutOfMemoryError: Java heap space\n";
        verifyEndToEndLineContract(payload, 5, 4, "OutOfMemoryError");
    }

    @Test
    void crOnlyTerminatorsAlignAcrossToolsCallSearchAndReadChunk() throws Exception {
        String pad = "cr-only-padding-".repeat(120);
        // 4 lines, no trailing terminator
        String payload = "2027-01-02T01:01:01Z INFO init " + pad + "\r"
                + "2027-01-02T01:01:02Z INFO middle " + pad + "\r"
                + "2027-01-02T01:01:03Z ERROR java.lang.OutOfMemoryError: Metaspace\r"
                + "2027-01-02T01:01:04Z INFO tail";
        verifyEndToEndLineContract(payload, 4, 3, "OutOfMemoryError");
    }

    @Test
    void crlfTerminatorsWithTrailingBlankLineAlignAcrossToolsCallSearchAndReadChunk() throws Exception {
        String pad = "crlf-padding-".repeat(120);
        // 4 lines (L4 is trailing empty line after final CRLF)
        String payload = "2027-01-02T01:02:01Z INFO boot " + pad + "\r\n"
                + "2027-01-02T01:02:02Z INFO ready " + pad + "\r\n"
                + "2027-01-02T01:02:03Z ERROR java.lang.OutOfMemoryError: Direct buffer memory\r\n";
        verifyEndToEndLineContract(payload, 4, 3, "OutOfMemoryError");
    }

    @Test
    void lfTerminatorsAlignAcrossToolsCallSearchAndReadChunk() throws Exception {
        String pad = "lf-padding-".repeat(120);
        // 4 lines (L4 is trailing empty line after final LF)
        String payload = "2027-01-02T01:03:01Z INFO boot " + pad + "\n"
                + "2027-01-02T01:03:02Z INFO warm " + pad + "\n"
                + "2027-01-02T01:03:03Z ERROR java.lang.OutOfMemoryError: GC overhead limit exceeded\n";
        verifyEndToEndLineContract(payload, 4, 3, "OutOfMemoryError");
    }

    @Test
    void crOnlyMultilineRedactionPreservesPhysicalLineNumbersEndToEnd() throws Exception {
        String pad = "pem-pad-".repeat(200);
        // Synthetic placeholder PEM block separated by CR-only (3 lines: L2, L3, L4), followed by OOM on L5, trailing empty L6
        String payload = "2027-01-02T01:04:01Z INFO start " + pad + "\r"
                + "-----BEGIN PRIVATE KEY-----\r"
                + "SYNTHETICPLACEHOLDERKEYBODY00000000000000000000\r"
                + "-----END PRIVATE KEY-----\r"
                + "2027-01-02T01:04:05Z ERROR java.lang.OutOfMemoryError: Java heap space\r";
        McpProtocolHandler handler = newHandler();

        String summary = sendUpstreamLogCall(handler, 1, payload);
        assertFalse(summary.contains("SYNTHETICPLACEHOLDERKEYBODY"));

        Matcher hMatcher = HANDLE_PATTERN.matcher(summary);
        assertTrue(hMatcher.find(), "Summary must expose handle_id: " + summary);
        String handleId = hMatcher.group(1);

        Matcher linesMatcher = TOTAL_LINES_PATTERN.matcher(summary);
        assertTrue(linesMatcher.find(), "Summary must expose Total lines: " + summary);
        assertEquals(6, Integer.parseInt(linesMatcher.group(1)), "Total lines must remain 6: " + summary);
        assertTrue(summary.contains("L5:"), "OOM anchor must remain on L5: " + summary);

        ObjectNode searchArgs = MAPPER.createObjectNode();
        searchArgs.put("handle_id", handleId);
        searchArgs.put("query", "OutOfMemoryError");
        String searchText = callVirtualTool(handler, 2, "shield_search_output", searchArgs);
        assertTrue(searchText.contains("L5:"), "search must locate OOM at L5: " + searchText);

        ObjectNode readArgs = MAPPER.createObjectNode();
        readArgs.put("handle_id", handleId);
        readArgs.put("start_line", 5);
        readArgs.put("limit", 1);
        String readText = callVirtualTool(handler, 3, "shield_read_chunk", readArgs);
        Matcher readHeader = READ_HEADER_PATTERN.matcher(readText);
        assertTrue(readHeader.find(), "read_chunk must include Lines header: " + readText);
        assertEquals(5, Integer.parseInt(readHeader.group(1)));
        assertEquals(5, Integer.parseInt(readHeader.group(2)));
        assertEquals(6, Integer.parseInt(readHeader.group(3)));
        assertTrue(readText.contains("L5: ") && readText.contains("OutOfMemoryError"),
                "L5 must contain OutOfMemoryError: " + readText);
    }
}
