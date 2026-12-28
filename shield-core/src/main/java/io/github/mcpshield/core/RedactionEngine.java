package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic egress redaction engine.
 * Guarantees 1-to-1 line number preservation even when redacting multi-line secrets (e.g. PEM private keys),
 * and provides a stateful streaming line redactor for line-oriented streams such as upstream stderr.
 */
public final class RedactionEngine {

    public record RedactionResult(String redactedText, int redactionCount) {}

    private record Rule(String name, Pattern pattern, boolean multilinePreserve) {}

    private static final Pattern PEM_BEGIN_LINE = Pattern.compile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----");
    private static final Pattern PEM_END_LINE = Pattern.compile("-----END [A-Z0-9 ]*PRIVATE KEY-----");

    private static final List<Rule> RULES = List.of(
            // Multi-line PEM private keys MUST run first and preserve exact newline count.
            new Rule(
                    "PRIVATE_KEY",
                    Pattern.compile(
                            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                            Pattern.MULTILINE
                    ),
                    true
            ),
            new Rule(
                    "BEARER_TOKEN",
                    Pattern.compile("(?i)(Bearer\\s+)[A-Za-z0-9._~+/=-]{12,}"),
                    false
            ),
            new Rule(
                    "BASIC_AUTH",
                    Pattern.compile("(?i)(Basic\\s+)[A-Za-z0-9+/=]{12,}"),
                    false
            ),
            new Rule(
                    "AWS_ACCESS_KEY",
                    Pattern.compile("\\b(AKIA|ASIA)[0-9A-Z]{16}\\b"),
                    false
            ),
            new Rule(
                    "GITHUB_TOKEN",
                    Pattern.compile("\\bgh[pousr]_[A-Za-z0-9_]{20,}\\b"),
                    false
            ),
            new Rule(
                    "API_KEY_SK",
                    Pattern.compile("\\bsk-[A-Za-z0-9_-]{20,}\\b"),
                    false
            ),
            new Rule(
                    "JDBC_URL_CREDENTIAL",
                    Pattern.compile("(?i)(jdbc:[a-z0-9:]+//[^\\s:/@]+:)([^\\s@]+)(@)"),
                    false
            ),
            new Rule(
                    "URI_CREDENTIAL",
                    Pattern.compile("(?i)([a-z][a-z0-9+.-]*://[^\\s:/@]+:)([^\\s@]+)(@)"),
                    false
            ),
            new Rule(
                    "KV_SECRET",
                    Pattern.compile("(?i)(?<!REDACTED:)\\b(password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|private_key|client_secret)(\\s*[:=]\\s*['\"]?)(?!\\[REDACTED:)([^\\s'\",;}\\]]{4,})(['\"]?)"),
                    false
            ),
            new Rule(
                    "CN_ID_CARD",
                    Pattern.compile("(?<!\\d)[1-9]\\d{5}(19|20)\\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\\d|3[01])\\d{3}[\\dXx](?!\\d)"),
                    false
            ),
            new Rule(
                    "CN_MOBILE",
                    Pattern.compile("(?<!\\d)1[3-9]\\d{9}(?!\\d)"),
                    false
            )
    );

    /**
     * Stateful line-by-line redactor for streaming outputs (e.g. upstream stderr or non-JSON stdout).
     * Tracks multi-line PEM private key blocks across line boundaries in O(1) memory and fails closed
     * if a BEGIN marker is not yet closed, while still applying all single-line rules.
     */
    public final class StreamingLineRedactor {
        private boolean inPrivateKeyBlock = false;
        private int privateKeyLineIndex = 0;

        public synchronized String redactStreamLine(String line) {
            if (line == null || line.isEmpty()) {
                if (inPrivateKeyBlock) {
                    privateKeyLineIndex++;
                    return "[REDACTED:PRIVATE_KEY:LINE_" + privateKeyLineIndex + "]";
                }
                return line == null ? "" : "";
            }

            if (inPrivateKeyBlock) {
                privateKeyLineIndex++;
                Matcher endMatcher = PEM_END_LINE.matcher(line);
                if (endMatcher.find()) {
                    String replacement = "[REDACTED:PRIVATE_KEY:LINE_" + privateKeyLineIndex + "]";
                    inPrivateKeyBlock = false;
                    privateKeyLineIndex = 0;
                    String suffix = line.substring(endMatcher.end());
                    if (suffix.isEmpty()) {
                        return replacement;
                    }
                    return replacement + redactStreamLine(suffix);
                }
                return "[REDACTED:PRIVATE_KEY:LINE_" + privateKeyLineIndex + "]";
            }

            // First redact any complete single-line PEM blocks + single-line secrets
            String singlePass = redactText(line).redactedText();

            // Check for an unclosed multi-line PEM BEGIN marker starting on this line
            Matcher beginMatcher = PEM_BEGIN_LINE.matcher(singlePass);
            if (beginMatcher.find()) {
                String prefix = singlePass.substring(0, beginMatcher.start());
                inPrivateKeyBlock = true;
                privateKeyLineIndex = 1;
                return prefix + "[REDACTED:PRIVATE_KEY:LINE_1]";
            }
            return singlePass;
        }
    }

    public StreamingLineRedactor newStreamingLineRedactor() {
        return new StreamingLineRedactor();
    }

    public RedactionResult redactText(String input) {
        if (input == null || input.isEmpty()) {
            return new RedactionResult(input == null ? "" : input, 0);
        }
        String current = input;
        int totalCount = 0;

        for (Rule rule : RULES) {
            Matcher matcher = rule.pattern().matcher(current);
            StringBuilder sb = new StringBuilder(current.length());
            int lastEnd = 0;
            boolean matched = false;
            while (matcher.find()) {
                matched = true;
                totalCount++;
                sb.append(current, lastEnd, matcher.start());
                sb.append(buildReplacement(rule, matcher));
                lastEnd = matcher.end();
            }
            if (matched) {
                sb.append(current, lastEnd, current.length());
                current = sb.toString();
            }
        }
        return new RedactionResult(current, totalCount);
    }

    public String redactLine(String line) {
        return redactText(line).redactedText();
    }

    /**
     * Recursively redacts all string values in a JSON tree (used for unified egress inspection).
     */
    public int redactJsonTree(JsonNode node) {
        AtomicInteger count = new AtomicInteger(0);
        redactJsonNodeRecursive(node, count);
        return count.get();
    }

    private void redactJsonNodeRecursive(JsonNode node, AtomicInteger count) {
        if (node == null) {
            return;
        }
        if (node instanceof ObjectNode obj) {
            for (Map.Entry<String, JsonNode> entry : obj.properties()) {
                JsonNode val = entry.getValue();
                if (val != null && val.isTextual()) {
                    RedactionResult res = redactText(val.asText());
                    if (res.redactionCount() > 0) {
                        count.addAndGet(res.redactionCount());
                        obj.set(entry.getKey(), TextNode.valueOf(res.redactedText()));
                    }
                } else {
                    redactJsonNodeRecursive(val, count);
                }
            }
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) {
                JsonNode val = arr.get(i);
                if (val != null && val.isTextual()) {
                    RedactionResult res = redactText(val.asText());
                    if (res.redactionCount() > 0) {
                        count.addAndGet(res.redactionCount());
                        arr.set(i, TextNode.valueOf(res.redactedText()));
                    }
                } else {
                    redactJsonNodeRecursive(val, count);
                }
            }
        }
    }

    private String buildReplacement(Rule rule, Matcher matcher) {
        if (rule.multilinePreserve()) {
            String raw = matcher.group(0);
            String[] lines = raw.split("\n", -1);
            StringBuilder preserved = new StringBuilder();
            for (int i = 0; i < lines.length; i++) {
                if (i > 0) {
                    preserved.append('\n');
                }
                boolean hasCr = lines[i].endsWith("\r");
                preserved.append("[REDACTED:").append(rule.name()).append(":LINE_").append(i + 1).append(']');
                if (hasCr) {
                    preserved.append('\r');
                }
            }
            return preserved.toString();
        }
        return switch (rule.name()) {
            case "BEARER_TOKEN", "BASIC_AUTH" -> matcher.group(1) + "[REDACTED:" + rule.name() + "]";
            case "JDBC_URL_CREDENTIAL", "URI_CREDENTIAL" ->
                    matcher.group(1) + "[REDACTED:" + rule.name() + "]" + matcher.group(3);
            case "KV_SECRET" ->
                    matcher.group(1) + matcher.group(2) + "[REDACTED:" + rule.name() + "]" + matcher.group(4);
            default -> "[REDACTED:" + rule.name() + "]";
        };
    }
}
