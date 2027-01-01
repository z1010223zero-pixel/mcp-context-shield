package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class Stage2RedactionTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final EvidenceStore store = new EvidenceStore(60, 65536);
    private final McpProtocolHandler handler = new McpProtocolHandler(
            new ShieldConfig(true, false, 1, Set.of(), Set.of(), Set.of("logs"),
                    "shield_", 60, 65536, List.of("com.erp."), null),
            new RedactionEngine(), store, new JvmLogCompressor(List.of("com.erp.")),
            new StatsLogger(null), "session", "up");

    private void requestLogs() {
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
                """);
        handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"logs","inputSchema":{"type":"object"}}]}}
                """);
        handler.onClientMessage("""
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"logs","arguments":{}}}
                """);
    }

    private String compress(String log) throws Exception {
        requestLogs();
        var response = handler.onUpstreamMessage("""
                {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":%s}]}}
                """.formatted(mapper.writeValueAsString(log)));
        return mapper.readTree(response.respondToClient()).at("/result/content/0/text").asText();
    }

    private String handle(String summary) {
        return summary.lines().filter(s -> s.startsWith("handle_id: ")).findFirst()
                .orElseThrow().substring("handle_id: ".length());
    }

    static Stream<Arguments> extractorCases() {
        return Stream.of(
                Arguments.of("java.lang.OutOfMemoryError: heap", "GC(7) Pause Full 850ms", "GC Pause Spikes"),
                Arguments.of("BeanCreationException: startup", "Caused by: java.io.IOException: password=CanaryCause",
                        "Application.boot"),
                Arguments.of("Found one Java-level deadlock:\n\"worker\" BLOCKED",
                        "- waiting to lock <0x1>\n\"other\" BLOCKED\n- waiting to lock <0x2>",
                        "Java-level Deadlock Evidence"),
                Arguments.of("HTTP 503 Service Unavailable",
                        "Caused by: java.net.SocketTimeoutException: Authorization: Bearer CanaryBearer",
                        "Downstream HTTP / RPC Failures"));
    }

    @ParameterizedTest
    @MethodSource("extractorCases")
    void secretsNeverReachExtractorsOrIndexedLines(String trigger, String tail, String expected) throws Exception {
        String log = trigger + " https://CanaryLogin:CanaryPass@host/pay?token=CanaryToken&contact=a@CanaryDomain\n"
                + "    at com.erp.Application.boot(App.java:12) password=CanaryFrame\n"
                + tail + "\nGET /pay?api_key=CanaryApi\nGET /charge?sig=CanarySig\n"
                + "Authorization: Bearer CanaryHeader\n";
        String summary = compress(log);
        assertTrue(summary.contains(expected), summary);
        assertTrue(summary.contains(trigger.lines().findFirst().orElseThrow()), summary);
        var chunk = store.readChunk("session", "up", handle(summary), 1, 200);
        assertEquals(EvidenceStore.Status.OK, chunk.status());
        assertTrue(summary.contains("Application.boot"), summary);
        assertTrue(chunk.content().contains("@host/pay?[REDACTED:QUERY]"));
        assertTrue(chunk.content().contains("Application.boot"));
        assertAll(() -> assertFalse(summary.contains("Canary"), summary),
                () -> assertFalse(chunk.content().contains("Canary"), chunk.content()));
    }

    @Test
    void jdbcIpv6UserInfoAndSemicolonProperties() throws Exception {
        String summary = compress("""
                APPLICATION FAILED TO START
                Description: jdbc:postgresql://CanaryUser:p@CanaryTail:$!%40@[2001:db8::1]:5432/db
                Action: jdbc:sqlserver://[::1]:1433;user=CanaryLogin;password=p@ss!CanaryPwd;encrypt=true
                Caused by: java.sql.SQLException: jdbc:mysql://[::2]/db?user=CanaryName;password=CanaryPass
                """);
        var chunk = store.readChunk("session", "up", handle(summary), 1, 4);
        for (String text : List.of(chunk.content(), summary)) {
            assertTrue(text.contains("[2001:db8::1]:5432/db"), text);
            assertTrue(text.contains("encrypt=true"), text);
            assertFalse(text.contains("Canary"), text);
        }
    }

    @Test
    void jdbcPropertiesStayScopedAndUriPunctuationDoesNotExposeSuffixes() {
        String text = new RedactionEngine().redactText("""
                jdbc:sqlserver://db:1433;user=CanaryOne;password=a@b,CanaryTail;user=CanaryTwo;encrypt=true
                jdbc:mysql://alice:p#CanaryPart@host/db
                https://CanaryName:p@CanarySuffix@host/api
                user=operator [Times: user=0.80 sys=0.02] https://host:443/path?user=public
                """).redactedText();
        assertFalse(text.contains("Canary"), text);
        assertTrue(text.contains("db:1433;user=[REDACTED:"), text);
        assertTrue(text.contains(";encrypt=true"));
        assertTrue(text.contains("@host/db"));
        assertTrue(text.contains("@host/api"));
        assertTrue(text.contains("user=operator [Times: user=0.80 sys=0.02] https://host:443/path?user=public"));
    }

    @Test
    void pemBodyAcrossChunkBoundaryCannotSupplyFakeCause() throws Exception {
        String summary = compress("noise\r\n".repeat(198) + "APPLICATION FAILED TO START\r\n"
                + "Description: -----BEGIN RSA PRIVATE KEY-----\r\n"
                + "CanaryBody\r\nCaused by: java.io.IOException: CanaryFake\r\n"
                + "-----END RSA PRIVATE KEY-----\r\nAction: check config");
        assertTrue(summary.contains("L200: Description: [REDACTED:PRIVATE_KEY:LINE_1]"), summary);
        assertTrue(summary.contains("L204: Action: check config"));
        assertTrue(summary.contains("INSUFFICIENT_EVIDENCE_WARNING"));
        assertFalse(summary.contains("Canary"));
        String id = handle(summary);
        var first = store.readChunk("session", "up", id, 1, 200);
        var second = store.readChunk("session", "up", id, 201, 4);
        assertTrue(first.content().contains("L200: Description: [REDACTED:PRIVATE_KEY:LINE_1]"));
        assertTrue(second.content().startsWith("L201: [REDACTED:PRIVATE_KEY:LINE_2]"));
        assertTrue(second.content().contains("L203: [REDACTED:PRIVATE_KEY:LINE_4]"));
        var search = store.search("session", "up", id, "Canary", false, 0, 1);
        assertEquals(EvidenceStore.Status.OK, search.status());
        assertEquals(0, search.totalMatches());
    }

    @Test
    void escapedJsonInErrorAndMetadataPreservesAdjacentEvidence() throws Exception {
        requestLogs();
        String nested = "{\\\"password\\\":\\\"CanaryStart\\\\\\\"CanaryEnd\\\",\\\"code\\\":503}";
        var envelope = mapper.createObjectNode().put("jsonrpc", "2.0").put("id", 2);
        envelope.putObject("_meta").put("trace", nested);
        var error = envelope.putObject("error").put("code", -32000).put("message", nested);
        error.putObject("data").put("detail", nested).put("api_key", "CanaryKey");
        String out = handler.onUpstreamMessage(envelope.toString()).respondToClient();
        var tree = mapper.readTree(out);
        for (String path : List.of("/_meta/trace", "/error/message", "/error/data/detail")) {
            assertTrue(tree.at(path).asText().contains("503"), out);
        }
        assertFalse(out.contains("Canary"), out);
    }
}
