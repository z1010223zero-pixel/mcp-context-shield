package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic egress redaction engine.
 * Guarantees 1-to-1 line number preservation even when redacting multi-line secrets (including
 * complete and unclosed/truncated PEM private keys), recursively redacts BOTH JSON keys and string
 * values, and provides a stateful streaming line redactor for line-oriented streams such as stderr.
 */
public final class RedactionEngine {

    public record RedactionResult(String redactedText, int redactionCount) {}

    private record Rule(String name, Pattern pattern, boolean multilinePreserve) {}

    /**
     * Explicit upper bound on the PEM label prefix before "PRIVATE KEY" (RFC 7468 labels are <= 25 chars).
     * Bounding the prefix to 64 chars bounds total BEGIN/END marker length to <= 97 chars, strictly smaller
     * than {@link StreamingLineRedactor.OversizedLinePemTracker#OVERLAP_CHARS} (128), guaranteeing identical
     * state transitions regardless of how an oversized logical line is chunked (CS-006).
     */
    public static final int MAX_PEM_LABEL_PREFIX_CHARS = 64;
    private static final Pattern PEM_BEGIN_STREAM = Pattern.compile(
            "(?i)-----BEGIN (?:[A-Z0-9 _]|-(?!-)){0," + MAX_PEM_LABEL_PREFIX_CHARS + "}?PRIVATE KEY(?: BLOCK)?(?:-----|\\s)"
    );
    private static final Pattern PEM_BEGIN_LINE = Pattern.compile(
            "(?i)-----BEGIN (?:[A-Z0-9 _]|-(?!-)){0," + MAX_PEM_LABEL_PREFIX_CHARS + "}?PRIVATE KEY(?: BLOCK)?(?:-----|-*(?:$)|\\s)"
    );
    private static final Pattern PEM_END_LINE = Pattern.compile(
            "(?i)-----END (?:[A-Z0-9 _]|-(?!-)){0," + MAX_PEM_LABEL_PREFIX_CHARS + "}?PRIVATE KEY(?: BLOCK)?-----"
    );
    /**
     * Unified sensitive key vocabulary shared identically across structured JSON tree redaction,
     * raw/escaped nested JSON text, URL/percent-encoded KV pairs, and plain/quoted KV text (CS-003).
     */
    private static final String SENSITIVE_KEY_ALT =
            "password|passwd|pwd|secret|authorization|cookie|set[-_]?cookie|"
                    + "api[-_]?key|apikey|auth[-_]?token|access[-_]?token|refresh[-_]?token|"
                    + "private[-_]?key|client[-_]?secret|secret[-_]?key|session[-_]?token|"
                    + "id[-_]?token|bearer[-_]?token|csrf[-_]?token|oauth[-_]?token|"
                    + "x[-_]?api[-_]?key|x[-_]?auth[-_]?token|credentials?|token";

    private static final Pattern SENSITIVE_JSON_KEY = Pattern.compile(
            "(?i)^(?:" + SENSITIVE_KEY_ALT + ")$"
    );

    /**
     * Explicit conservative bounds for deterministic compound-value ({...} / [...]) redaction in text (CS-003).
     * Shapes exceeding these bounds or lacking a balanced closing delimiter fail closed rather than silently degrading.
     */
    public static final int MAX_COMPOUND_NESTING_DEPTH = 32;
    public static final int MAX_COMPOUND_VALUE_CHARS = 65_536;

    private static final Pattern COMPOUND_SENSITIVE_HEADER = Pattern.compile(
            "(?i)(?<!REDACTED:)(?:"
                    + "(\\\\\"(?:" + SENSITIVE_KEY_ALT + ")\\\\\"\\s*:\\s*)"
                    + "|((?<!\\\\)\"(?:" + SENSITIVE_KEY_ALT + ")\"\\s*:\\s*)"
                    + "|(\\b(?:" + SENSITIVE_KEY_ALT + ")\\s*[:=]\\s*)"
                    + ")(?!\\[REDACTED:[A-Z0-9_]+(?::LINE_\\d+)?\\])(?=[{\\[])"
    );

    private static final Pattern URLENCODED_COMPOUND_HEADER = Pattern.compile(
            "(?i)(?<!REDACTED:)(?:"
                    + "(%22(?:" + SENSITIVE_KEY_ALT + ")%22(?:%20|\\+)*+%3A(?:%20|\\+)*+)"
                    + "|(\\b(?:" + SENSITIVE_KEY_ALT + ")(?:%3D|%3A))"
                    + ")(?=%7B|%5B)"
    );

    // Prefer the last @ within the authority. Keep the fallback for raw delimiters
    // in logged passwords, but don't mistake host:port or an IPv6 literal for userinfo.
    private static final String USER_CHAR = "[^\\s:/@?#;\\[\\]\"]";
    private static final String USER_INFO =
            // Password-only Redis URLs use an empty username before the colon.
            "((?:(?!%3A)" + USER_CHAR + ")*+(?::(?!\\d+[;/?#])|%3A)"
                    + "(?:[^\\s/?#\"]+|[^\\s\"]+))(@)";
    // Scope user= to JDBC URLs so GC timing fields and ordinary user names survive.
    private static final String JDBC_PROPERTY_VALUE =
            "(?i)([?;&](?:user|password)=)(?!\\[REDACTED:|['\"])[^\\s\"<>&;]+";
    private static final Pattern JDBC_PROPERTY = Pattern.compile(JDBC_PROPERTY_VALUE);

    // An embedded quote in once-escaped JSON has three backslashes, a delimiter has one.
    private static final String ESCAPED_VALUE_UNIT =
            "(?:\\x5c{3}\"|[^\"\\\\\\r\\n]|\\\\[^\"\\r\\n])";

    private static final List<Rule> RULES = List.of(
            // 1. Complete multi-line PEM private keys MUST run first and preserve exact newline count.
            new Rule(
                    "PRIVATE_KEY",
                    Pattern.compile(
                            "(?i)-----BEGIN (?:[A-Z0-9 _]|-(?!-)){0," + MAX_PEM_LABEL_PREFIX_CHARS + "}?PRIVATE KEY(?: BLOCK)?-----[\\s\\S]*?-----END (?:[A-Z0-9 _]|-(?!-)){0," + MAX_PEM_LABEL_PREFIX_CHARS + "}?PRIVATE KEY(?: BLOCK)?-----",
                            Pattern.MULTILINE
                    ),
                    true
            ),
            // 2. Unclosed / truncated / malformed PEM private key header: fail closed to end of text while preserving line count.
            new Rule(
                    "PRIVATE_KEY",
                    Pattern.compile(
                            "(?i)-----BEGIN (?:[A-Z0-9 _]|-(?!-)){0," + MAX_PEM_LABEL_PREFIX_CHARS + "}?PRIVATE KEY(?: BLOCK)?(?:-----|-*(?:\\r|\\n|$)|\\s)[\\s\\S]*$",
                            Pattern.MULTILINE
                    ),
                    true
            ),
            new Rule(
                    "BEARER_TOKEN",
                    Pattern.compile("(?i)(Bearer\\s+)(?!\\[REDACTED:|(?:null|none|true|false|token|bearer)(?:[\\s,.;}\\]\\)>&]|$))[A-Za-z0-9._~+/=-]{6,}"),
                    false
            ),
            new Rule(
                    "BASIC_AUTH",
                    Pattern.compile("(?i)(Basic\\s+)(?!\\[REDACTED:|(?:null|none|true|false|auth|basic)(?:[\\s,.;}\\]\\)>&]|$))[A-Za-z0-9+/=]{6,}"),
                    false
            ),
            new Rule(
                    "JWT_TOKEN",
                    // An empty JSON claims object encodes to just three base64url characters.
                    Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{3,}\\.[A-Za-z0-9_-]{8,}+"),
                    false
            ),
            new Rule(
                    "HTTP_SECRET_HEADER",
                    Pattern.compile("(?i)(\\b(?:Authorization|Cookie|Set-Cookie|X-Api-Key|X-Auth-Token)\\s*:\\s*+)(?!\\[REDACTED:)([^\\r\\n]{4,})"),
                    false
            ),
            new Rule(
                    "AWS_ACCESS_KEY",
                    Pattern.compile("\\b(AKIA|ASIA)[0-9A-Z]{16}\\b"),
                    false
            ),
            new Rule(
                    "GITHUB_TOKEN",
                    Pattern.compile("\\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\\b"),
                    false
            ),
            new Rule(
                    "SLACK_TOKEN",
                    Pattern.compile("\\bxox[baprs]-[A-Za-z0-9-]{10,}\\b"),
                    false
            ),
            new Rule(
                    "API_KEY_SK",
                    Pattern.compile("\\bsk-[A-Za-z0-9_-]{20,}\\b"),
                    false
            ),
            new Rule(
                    "JDBC_URL_CREDENTIAL",
                    Pattern.compile("(?i)(jdbc:[a-z0-9:]+//)" + USER_INFO),
                    false
            ),
            new Rule(
                    "URI_CREDENTIAL",
                    // Scan each run once, retaining punctuation or digits before the scheme.
                    Pattern.compile("(?i)(?<![a-z0-9+.-])([0-9+.-]*+[a-z][a-z0-9+.-]*+://)" + USER_INFO),
                    false
            ),
            new Rule(
                    "JDBC_PROPERTIES",
                    Pattern.compile("(?i)\\bjdbc:[^\\s\"<>]*?" + JDBC_PROPERTY_VALUE + "[^\\s\"<>]*"),
                    false
            ),
            new Rule(
                    "KV_SECRET_ESCAPED_JSON",
                    Pattern.compile("(?i)(?<!REDACTED:)(\\\\\"(?:" + SENSITIVE_KEY_ALT + ")\\\\\")(\\s*:\\s*\\\\\")(?!\\[REDACTED:|(?:null|true|false|none|empty)\\\\\")(" + ESCAPED_VALUE_UNIT + "{4,}+)(\\\\\")"),
                    false
            ),
            // Quoted units exclude the closing delimiter. Possessive repetition keeps
            // long escaped values off the regex engine's recursive backtracking path.
            new Rule(
                    "KV_SECRET_JSON_LITERAL",
                    Pattern.compile("(?i)(?<!REDACTED:)((?<!\\\\)\"(?:" + SENSITIVE_KEY_ALT + ")\")(\\s*:\\s*(?<!\\\\)\")(?!\\[REDACTED:|(?:null|true|false|none|empty)\")((?:[^\"\\\\\\r\\n]|\\\\.){4,}+)(\")"),
                    false
            ),
            new Rule(
                    "KV_SECRET_URLENCODED_QUOTED",
                    Pattern.compile("(?i)(?<!REDACTED:)(%22(?:" + SENSITIVE_KEY_ALT + ")%22)((?:%20|\\+)*+%3A(?:%20|\\+)*+%22)(?!\\[REDACTED:|(?:null|true|false|none|empty)%22)((?:[^%\\r\\n]|%(?!22)){4,}+)(%22)"),
                    false
            ),
            new Rule(
                    "KV_SECRET_QUOTED_DQ",
                    Pattern.compile("(?i)(?<!REDACTED:)\\b(" + SENSITIVE_KEY_ALT + ")(\\s*[:=]\\s*(?<!\\\\)\")(?!\\[REDACTED:|(?:null|true|false|none|empty)\")((?:[^\"\\\\\\r\\n]|\\\\.){4,}+)(\")"),
                    false
            ),
            // YAML doubles embedded apostrophes. Consume each pair as one unit, even at EOF.
            new Rule(
                    "KV_SECRET_QUOTED_SQ",
                    Pattern.compile("(?i)(?<!REDACTED:)\\b(" + SENSITIVE_KEY_ALT + ")(\\s*[:=]\\s*(?<!\\\\)')(?!\\[REDACTED:|(?:null|true|false|none|empty)'(?!'))((?:''|[^'\\\\\\r\\n]|\\\\.){4,}+)(')"),
                    false
            ),
            // Malformed / genuinely unclosed escaped-JSON, nested JSON literal, URL-encoded JSON, or quoted secrets
            // (zero unescaped closing quote before EOL, including partial encoding units such as trailing '\' or '%2'):
            // fail closed to end of line without ever swallowing legitimate closed fields or adjacent business evidence.
            new Rule(
                    "KV_SECRET_ESCAPED_JSON_UNCLOSED",
                    Pattern.compile("(?i)(?<!REDACTED:)(\\\\\"(?:" + SENSITIVE_KEY_ALT + ")\\\\\")(\\s*:\\s*\\\\\")(?!\\[REDACTED:)(" + ESCAPED_VALUE_UNIT + "++\\\\?|\\\\)(?=\\r|\\n|$)()"),
                    false
            ),
            new Rule(
                    "KV_SECRET_JSON_LITERAL_UNCLOSED",
                    Pattern.compile("(?i)(?<!REDACTED:)((?<!\\\\)\"(?:" + SENSITIVE_KEY_ALT + ")\")(\\s*:\\s*(?<!\\\\)\")(?!\\[REDACTED:)((?:[^\"\\\\\\r\\n]|\\\\.)++\\\\?|\\\\)(?=\\r|\\n|$)()"),
                    false
            ),
            new Rule(
                    "KV_SECRET_URLENCODED_QUOTED_UNCLOSED",
                    Pattern.compile("(?i)(?<!REDACTED:)(%22(?:" + SENSITIVE_KEY_ALT + ")%22)((?:%20|\\+)*+%3A(?:%20|\\+)*+%22)(?!\\[REDACTED:)((?:[^%\\r\\n]|%(?!22))++)(?=\\r|\\n|$)()"),
                    false
            ),
            new Rule(
                    "KV_SECRET_UNCLOSED_DQ",
                    Pattern.compile("(?i)(?<!REDACTED:)\\b(" + SENSITIVE_KEY_ALT + ")(\\s*[:=]\\s*(?<!\\\\)\")(?!\\[REDACTED:)((?:[^\"\\\\\\r\\n]|\\\\.)++\\\\?|\\\\)(?=\\r|\\n|$)()"),
                    false
            ),
            new Rule(
                    "KV_SECRET_UNCLOSED_SQ",
                    Pattern.compile("(?i)(?<!REDACTED:)\\b(" + SENSITIVE_KEY_ALT + ")(\\s*[:=]\\s*(?<!\\\\)')(?!\\[REDACTED:)((?:''|[^'\\\\\\r\\n]|\\\\.)++\\\\?|\\\\)(?=\\r|\\n|$)()"),
                    false
            ),
            new Rule(
                    "KV_SECRET_URLENCODED",
                    Pattern.compile("(?i)(?<!REDACTED:)\\b(" + SENSITIVE_KEY_ALT + ")(%3D|%3A)(?!%22|\\[REDACTED:|(?:null|true|false|none|empty)(?:[&\\s,.;}\\]\\)>]|%26|$))((?:[^%&\\s'\",;}\\]\\)>]|%(?!26|22)){4,}+)()"),
                    false
            ),
            new Rule(
                    "KV_SECRET",
                    Pattern.compile("(?i)(?<!REDACTED:)\\b(" + SENSITIVE_KEY_ALT + ")(\\s*[:=]\\s*)(?!['\"]|\\[REDACTED:|(?:null|true|false|none|empty)(?:[\\s,.;}\\]\\)>&]|$))([^\\s'\",;}\\]\\)>&]{4,})()"),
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
     * Tracks BOTH multi-line PEM private key blocks AND multi-line compound sensitive values ({...} / [...])
     * across line boundaries in O(1) memory, enforcing explicit depth ({@link #MAX_COMPOUND_NESTING_DEPTH})
     * and char ({@link #MAX_COMPOUND_VALUE_CHARS}) bounds, failing closed on unclosed/over-limit/mismatched
     * shapes, and recovering cleanly for subsequent normal diagnostic records once balanced blocks close.
     */
    public final class StreamingLineRedactor {
        private boolean inPrivateKeyBlock = false;
        private int privateKeyLineIndex = 0;
        private Consumer<Boolean> stateTransitionObserver;

        // O(1)-memory cross-line state for multi-line compound sensitive values (CS-003)
        private final char[] compoundStack = new char[MAX_COMPOUND_NESTING_DEPTH];
        private int compoundDepth = 0;
        private boolean compoundEscapedJson = false;
        private int compoundCharsConsumed = 0;
        private int compoundLineIndex = 0;
        private String compoundFailClosedTag = null;

        private enum CompoundStepKind { CLOSED, STILL_OPEN, FAILED_CLOSED }
        private record CompoundStep(CompoundStepKind kind, int endExclusive, String tag, boolean emptyBenign) {}

        public synchronized boolean isInPrivateKeyBlock() {
            return inPrivateKeyBlock;
        }

        public synchronized int getPrivateKeyLineIndex() {
            return privateKeyLineIndex;
        }

        public synchronized boolean isInCompoundBlock() {
            return compoundDepth > 0 || compoundFailClosedTag != null;
        }

        public synchronized int getCompoundDepth() {
            return compoundDepth;
        }

        public synchronized String getCompoundFailClosedTag() {
            return compoundFailClosedTag;
        }

        synchronized void setStateTransitionObserver(Consumer<Boolean> observer) {
            this.stateTransitionObserver = observer;
        }

        private void enterPrivateKeyBlock() {
            inPrivateKeyBlock = true;
            privateKeyLineIndex = 1;
            if (stateTransitionObserver != null) {
                stateTransitionObserver.accept(true);
            }
        }

        private void exitPrivateKeyBlock() {
            inPrivateKeyBlock = false;
            privateKeyLineIndex = 0;
            if (stateTransitionObserver != null) {
                stateTransitionObserver.accept(false);
            }
        }

        private void resetCompoundState() {
            compoundDepth = 0;
            compoundEscapedJson = false;
            compoundCharsConsumed = 0;
            compoundLineIndex = 0;
        }

        private void latchCompoundFailClosed(String tag) {
            compoundDepth = 0;
            compoundEscapedJson = false;
            compoundFailClosedTag = tag;
        }

        private CompoundStep advanceCompoundInLine(String s, int startPos) {
            boolean inString = false;
            boolean hasNonWsContent = false;
            int backslashCount = 0;
            int len = s.length();

            for (int i = startPos; i < len; i++) {
                compoundCharsConsumed++;
                if (compoundCharsConsumed > MAX_COMPOUND_VALUE_CHARS) {
                    latchCompoundFailClosed("KV_SECRET_COMPOUND_LIMIT_EXCEEDED");
                    return new CompoundStep(CompoundStepKind.FAILED_CLOSED, len, compoundFailClosedTag, false);
                }
                char c = s.charAt(i);
                if (c == '\\') {
                    backslashCount++;
                    if (compoundDepth > 0) {
                        hasNonWsContent = true;
                    }
                    continue;
                }
                boolean quoteDelimiter = (c == '"') && (compoundEscapedJson ? (backslashCount == 1) : ((backslashCount & 1) == 0));
                backslashCount = 0;

                if (inString) {
                    if (quoteDelimiter) {
                        inString = false;
                    }
                    continue;
                }
                if (quoteDelimiter) {
                    inString = true;
                    hasNonWsContent = true;
                    continue;
                }
                if (c == '{' || c == '[') {
                    if (compoundDepth > 0) {
                        hasNonWsContent = true;
                    }
                    if (compoundDepth >= MAX_COMPOUND_NESTING_DEPTH) {
                        latchCompoundFailClosed("KV_SECRET_COMPOUND_DEPTH_EXCEEDED");
                        return new CompoundStep(CompoundStepKind.FAILED_CLOSED, len, compoundFailClosedTag, false);
                    }
                    compoundStack[compoundDepth++] = (c == '{') ? '}' : ']';
                    continue;
                }
                if (c == '}' || c == ']') {
                    if (compoundDepth == 0 || compoundStack[compoundDepth - 1] != c) {
                        latchCompoundFailClosed("KV_SECRET_COMPOUND_UNCLOSED");
                        return new CompoundStep(CompoundStepKind.FAILED_CLOSED, len, compoundFailClosedTag, false);
                    }
                    compoundDepth--;
                    if (compoundDepth == 0) {
                        resetCompoundState();
                        return new CompoundStep(CompoundStepKind.CLOSED, i + 1, "KV_SECRET_COMPOUND", !hasNonWsContent);
                    }
                    continue;
                }
                if (!Character.isWhitespace(c)) {
                    hasNonWsContent = true;
                }
            }

            if (inString) {
                latchCompoundFailClosed("KV_SECRET_COMPOUND_UNCLOSED");
                return new CompoundStep(CompoundStepKind.FAILED_CLOSED, len, compoundFailClosedTag, false);
            }
            // Account for line terminator in cross-line char budget
            compoundCharsConsumed++;
            if (compoundCharsConsumed > MAX_COMPOUND_VALUE_CHARS) {
                latchCompoundFailClosed("KV_SECRET_COMPOUND_LIMIT_EXCEEDED");
                return new CompoundStep(CompoundStepKind.FAILED_CLOSED, len, compoundFailClosedTag, false);
            }
            return new CompoundStep(CompoundStepKind.STILL_OPEN, len, "KV_SECRET_COMPOUND", false);
        }

        public synchronized String redactStreamLine(String line) {
            String normalized = line == null ? "" : stripDisplayControls(line);
            if (normalized.isEmpty()) {
                if (inPrivateKeyBlock) {
                    privateKeyLineIndex++;
                    return "[REDACTED:PRIVATE_KEY:LINE_" + privateKeyLineIndex + "]";
                }
                if (compoundFailClosedTag != null) {
                    compoundLineIndex++;
                    return "[REDACTED:" + compoundFailClosedTag + ":LINE_" + compoundLineIndex + "]";
                }
                if (compoundDepth > 0) {
                    compoundLineIndex++;
                    compoundCharsConsumed++;
                    if (compoundCharsConsumed > MAX_COMPOUND_VALUE_CHARS) {
                        latchCompoundFailClosed("KV_SECRET_COMPOUND_LIMIT_EXCEEDED");
                        return "[REDACTED:" + compoundFailClosedTag + ":LINE_" + compoundLineIndex + "]";
                    }
                    return "[REDACTED:KV_SECRET_COMPOUND:LINE_" + compoundLineIndex + "]";
                }
                return "";
            }

            StringBuilder out = new StringBuilder(normalized.length());
            String remaining = normalized;
            while (!remaining.isEmpty()) {
                if (inPrivateKeyBlock) {
                    privateKeyLineIndex++;
                    Matcher endMatcher = PEM_END_LINE.matcher(remaining);
                    if (endMatcher.find()) {
                        out.append("[REDACTED:PRIVATE_KEY:LINE_").append(privateKeyLineIndex).append(']');
                        exitPrivateKeyBlock();
                        remaining = remaining.substring(endMatcher.end());
                        continue;
                    }
                    out.append("[REDACTED:PRIVATE_KEY:LINE_").append(privateKeyLineIndex).append(']');
                    return out.toString();
                }

                if (compoundFailClosedTag != null) {
                    compoundLineIndex++;
                    out.append("[REDACTED:").append(compoundFailClosedTag).append(":LINE_").append(compoundLineIndex).append(']');
                    return out.toString();
                }

                if (compoundDepth > 0) {
                    int currentLineIdx = ++compoundLineIndex;
                    CompoundStep step = advanceCompoundInLine(remaining, 0);
                    if (step.kind == CompoundStepKind.CLOSED) {
                        out.append("[REDACTED:KV_SECRET_COMPOUND:LINE_").append(currentLineIdx).append(']');
                        remaining = remaining.substring(step.endExclusive);
                        continue;
                    }
                    out.append("[REDACTED:").append(step.tag).append(":LINE_").append(currentLineIdx).append(']');
                    return out.toString();
                }

                Matcher beginMatcher = PEM_BEGIN_LINE.matcher(remaining);
                boolean hasPem = beginMatcher.find();
                Matcher compoundMatcher = COMPOUND_SENSITIVE_HEADER.matcher(remaining);
                boolean hasCompound = compoundMatcher.find();

                if (!hasPem && !hasCompound) {
                    out.append(redactText(remaining).redactedText());
                    return out.toString();
                }

                if (hasPem && (!hasCompound || beginMatcher.start() <= compoundMatcher.start())) {
                    if (beginMatcher.start() > 0) {
                        out.append(redactText(remaining.substring(0, beginMatcher.start())).redactedText());
                    }
                    enterPrivateKeyBlock();
                    Matcher endMatcher = PEM_END_LINE.matcher(remaining);
                    if (endMatcher.find(beginMatcher.end())) {
                        out.append("[REDACTED:PRIVATE_KEY:LINE_1]");
                        exitPrivateKeyBlock();
                        remaining = remaining.substring(endMatcher.end());
                        continue;
                    }
                    out.append("[REDACTED:PRIVATE_KEY:LINE_1]");
                    return out.toString();
                }

                // Compound sensitive header starts earliest on this line
                int headerStart = compoundMatcher.start();
                int openPos = compoundMatcher.end();
                if (headerStart > 0) {
                    out.append(redactText(remaining.substring(0, headerStart)).redactedText());
                }
                out.append(remaining, headerStart, openPos);
                resetCompoundState();
                compoundEscapedJson = (compoundMatcher.group(1) != null);
                compoundLineIndex = 1;
                CompoundStep step = advanceCompoundInLine(remaining, openPos);
                if (step.kind == CompoundStepKind.CLOSED) {
                    if (step.emptyBenign) {
                        out.append(remaining, openPos, step.endExclusive);
                    } else {
                        out.append("[REDACTED:KV_SECRET_COMPOUND]");
                    }
                    remaining = remaining.substring(step.endExclusive);
                    continue;
                }
                out.append("[REDACTED:").append(step.tag).append(":LINE_1]");
                return out.toString();
            }
            return out.toString();
        }

        /**
         * O(1)-memory incremental PEM and compound-value state scanner for oversized/discarded logical lines (CS-006, CS-003).
         * Uses a 128-char sliding overlap strictly larger than the bounded 97-char max PEM marker length
         * ({@link #MAX_PEM_LABEL_PREFIX_CHARS} = 64) and defers EOL-only matching to {@link OversizedLinePemTracker#finishLine()},
         * guaranteeing chunk-split-invariant state transitions identical to whole-line scanning.
         */
        public synchronized OversizedLinePemTracker beginOversizedLineScan() {
            return new OversizedLinePemTracker();
        }

        public final class OversizedLinePemTracker {
            static final int OVERLAP_CHARS = 128;
            private final StringBuilder window = new StringBuilder(384);
            private final boolean startedInPrivateKeyBlock = inPrivateKeyBlock;
            private final boolean startedInCompoundBlock = (compoundDepth > 0 || compoundFailClosedTag != null);
            private boolean transitioned = false;
            private boolean compoundInString = false;
            private int compoundBackslashCount = 0;

            public void acceptChunk(String chunk) {
                if (chunk == null || chunk.isEmpty()) {
                    return;
                }
                synchronized (StreamingLineRedactor.this) {
                    int chunkPos = 0;
                    if (!inPrivateKeyBlock && compoundFailClosedTag == null && compoundDepth > 0) {
                        chunkPos = advanceOversizedCompoundChars(chunk, 0);
                        if (chunkPos >= chunk.length()) {
                            return;
                        }
                    }
                    if (!inPrivateKeyBlock && compoundFailClosedTag != null) {
                        return;
                    }
                    window.append(chunk, chunkPos, chunk.length());
                    advanceState(PEM_BEGIN_STREAM, true);
                }
            }

            public void finishLine() {
                synchronized (StreamingLineRedactor.this) {
                    if (!window.isEmpty()) {
                        advanceState(PEM_BEGIN_LINE, false);
                        window.setLength(0);
                    }
                    if (startedInPrivateKeyBlock && !transitioned && inPrivateKeyBlock) {
                        privateKeyLineIndex++;
                    }
                    if (!inPrivateKeyBlock) {
                        if (compoundFailClosedTag != null) {
                            if (startedInCompoundBlock) {
                                compoundLineIndex++;
                            }
                        } else if (compoundDepth > 0) {
                            if (compoundInString) {
                                latchCompoundFailClosed("KV_SECRET_COMPOUND_UNCLOSED");
                            } else {
                                compoundCharsConsumed++;
                                if (compoundCharsConsumed > MAX_COMPOUND_VALUE_CHARS) {
                                    latchCompoundFailClosed("KV_SECRET_COMPOUND_LIMIT_EXCEEDED");
                                }
                            }
                            if (startedInCompoundBlock) {
                                compoundLineIndex++;
                            }
                        }
                    }
                    compoundInString = false;
                    compoundBackslashCount = 0;
                }
            }

            private int advanceOversizedCompoundChars(String text, int startPos) {
                int len = text.length();
                for (int i = startPos; i < len; i++) {
                    compoundCharsConsumed++;
                    if (compoundCharsConsumed > MAX_COMPOUND_VALUE_CHARS) {
                        latchCompoundFailClosed("KV_SECRET_COMPOUND_LIMIT_EXCEEDED");
                        return len;
                    }
                    char c = text.charAt(i);
                    if (c == '\\') {
                        compoundBackslashCount++;
                        continue;
                    }
                    boolean quoteDelimiter = (c == '"') && (compoundEscapedJson ? (compoundBackslashCount == 1) : ((compoundBackslashCount & 1) == 0));
                    compoundBackslashCount = 0;

                    if (compoundInString) {
                        if (quoteDelimiter) {
                            compoundInString = false;
                        }
                        continue;
                    }
                    if (quoteDelimiter) {
                        compoundInString = true;
                        continue;
                    }
                    if (c == '{' || c == '[') {
                        if (compoundDepth >= MAX_COMPOUND_NESTING_DEPTH) {
                            latchCompoundFailClosed("KV_SECRET_COMPOUND_DEPTH_EXCEEDED");
                            return len;
                        }
                        compoundStack[compoundDepth++] = (c == '{') ? '}' : ']';
                        continue;
                    }
                    if (c == '}' || c == ']') {
                        if (compoundDepth == 0 || compoundStack[compoundDepth - 1] != c) {
                            latchCompoundFailClosed("KV_SECRET_COMPOUND_UNCLOSED");
                            return len;
                        }
                        compoundDepth--;
                        if (compoundDepth == 0) {
                            resetCompoundState();
                            compoundInString = false;
                            compoundBackslashCount = 0;
                            return i + 1;
                        }
                    }
                }
                return len;
            }

            private void advanceState(Pattern beginPattern, boolean retainOverlap) {
                String text = window.toString();
                int pos = 0;
                while (pos < text.length()) {
                    if (inPrivateKeyBlock) {
                        Matcher m = PEM_END_LINE.matcher(text);
                        if (m.find(pos)) {
                            exitPrivateKeyBlock();
                            transitioned = true;
                            pos = m.end();
                            continue;
                        }
                        break;
                    }
                    if (compoundFailClosedTag != null) {
                        pos = text.length();
                        break;
                    }
                    if (compoundDepth > 0) {
                        pos = advanceOversizedCompoundChars(text, pos);
                        if (compoundDepth > 0 || compoundFailClosedTag != null) {
                            // Consumed entire remaining window while inside compound block; clear window to avoid double-scanning overlap
                            window.setLength(0);
                            return;
                        }
                        continue;
                    }
                    Matcher pemMatcher = beginPattern.matcher(text);
                    boolean hasPem = pemMatcher.find(pos);
                    Matcher compMatcher = COMPOUND_SENSITIVE_HEADER.matcher(text);
                    boolean hasComp = compMatcher.find(pos);
                    if (!hasPem && !hasComp) {
                        break;
                    }
                    if (hasPem && (!hasComp || pemMatcher.start() <= compMatcher.start())) {
                        enterPrivateKeyBlock();
                        transitioned = true;
                        pos = pemMatcher.end();
                        continue;
                    }
                    // Enter compound block from oversized line
                    resetCompoundState();
                    compoundEscapedJson = (compMatcher.group(1) != null);
                    compoundLineIndex = 1;
                    compoundInString = false;
                    compoundBackslashCount = 0;
                    pos = advanceOversizedCompoundChars(text, compMatcher.end());
                    if (compoundDepth > 0 || compoundFailClosedTag != null) {
                        window.setLength(0);
                        return;
                    }
                }
                if (retainOverlap) {
                    int keepFrom = Math.max(pos, text.length() - OVERLAP_CHARS);
                    if (keepFrom > 0) {
                        window.delete(0, keepFrom);
                    }
                }
            }
        }
    }

    public StreamingLineRedactor newStreamingLineRedactor() {
        return new StreamingLineRedactor();
    }

    // Strip ANSI CSI sequences and C0/C1 binary controls while preserving \t, \n, and \r
    // so all output surfaces share one safe representation without shifting physical line numbers (CS-021).
    private static final Pattern DISPLAY_CONTROLS = Pattern.compile(
            "(?:\\x1b\\[|\\x9b)[0-?]*+[ -/]*+[@-~]|[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f]"
    );

    public static String stripDisplayControls(String input) {
        if (input == null || input.isEmpty()) {
            return input == null ? "" : input;
        }
        return DISPLAY_CONTROLS.matcher(input).replaceAll("");
    }

    public record JsonRedactionResult(int redactionCount, boolean modified) {}

    // Apply only to log tools. General passthrough retains benign query fields.
    private static final Pattern LOG_QUERY = Pattern.compile(
            "(?<![^\\s\"<>])([^\\s?\"<>/]*+/[^\\s?\"<>]*+\\?)(?!\\[REDACTED:QUERY\\](?=[\\s\"<>]|$))[^\\s\"<>]+");
    private static final Pattern LOG_AUTH = Pattern.compile(
            "(?i)(\\b(?:Authorization|X-Api-Key|X-Auth-Token)\\h*[:=]\\h*+)"
                    + "(?!\\[REDACTED:HTTP_SECRET_HEADER\\]\\h*$)[^\\r\\n]+", Pattern.MULTILINE);

    public RedactionResult redactLogText(String input) {
        RedactionResult base = redactText(input);
        AtomicInteger count = new AtomicInteger(base.redactionCount());
        String masked = LOG_AUTH.matcher(base.redactedText()).replaceAll(match -> {
            count.incrementAndGet();
            return "$1[REDACTED:HTTP_SECRET_HEADER]";
        });
        String result = LOG_QUERY.matcher(masked).replaceAll(match -> {
            count.incrementAndGet();
            return "$1[REDACTED:QUERY]";
        });
        return new RedactionResult(result, count.get());
    }

    public RedactionResult redactText(String input) {
        if (input == null || input.isEmpty()) {
            return new RedactionResult(input == null ? "" : input, 0);
        }
        String current = stripDisplayControls(input);
        int totalCount = 0;

        // 0. Deterministic balanced-delimiter redaction for compound sensitive values ({...} / [...],
        //    including raw nested JSON, escaped JSON, plain KV, and URL-encoded %7B/%5B forms) with
        //    explicit depth/length caps and fail-closed handling for unclosed or unsupported shapes (CS-003).
        RedactionResult compoundRes = redactCompoundSensitiveValues(current);
        if (compoundRes.redactionCount() > 0) {
            current = compoundRes.redactedText();
            totalCount += compoundRes.redactionCount();
        }
        RedactionResult urlCompoundRes = redactUrlEncodedCompoundValues(current);
        if (urlCompoundRes.redactionCount() > 0) {
            current = urlCompoundRes.redactedText();
            totalCount += urlCompoundRes.redactionCount();
        }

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
     * Recursively redacts all object keys AND string values in a JSON tree (used for unified egress inspection).
     */
    public int redactJsonTree(JsonNode node) {
        return redactJsonTreeDetailed(node).redactionCount();
    }

    public JsonRedactionResult redactJsonTreeDetailed(JsonNode node) {
        AtomicInteger count = new AtomicInteger(0);
        boolean[] modified = new boolean[1];
        redactJsonNodeRecursive(node, count, modified, false);
        return new JsonRedactionResult(count.get(), modified[0]);
    }

    private void redactJsonNodeRecursive(JsonNode node, AtomicInteger count, boolean[] modified, boolean parentKeySensitive) {
        if (node == null) {
            return;
        }
        if (node instanceof ObjectNode obj) {
            List<Map.Entry<String, JsonNode>> snapshot = new ArrayList<>(obj.properties());
            for (Map.Entry<String, JsonNode> entry : snapshot) {
                String origKey = entry.getKey();
                String cleanKey = stripDisplayControls(origKey);
                JsonNode val = entry.getValue();
                boolean keySensitive = parentKeySensitive || SENSITIVE_JSON_KEY.matcher(cleanKey).matches();
                if (val != null && val.isNumber() && keySensitive) {
                    count.incrementAndGet();
                    modified[0] = true;
                    val = TextNode.valueOf("[REDACTED:JSON_SECRET_FIELD]");
                    obj.set(origKey, val);
                } else if (val != null && val.isTextual()) {
                    String rawVal = val.asText();
                    String cleanVal = stripDisplayControls(rawVal);
                    if (keySensitive
                            && !cleanVal.isEmpty()
                            && !cleanVal.startsWith("[REDACTED:")) {
                        count.incrementAndGet();
                        modified[0] = true;
                        val = TextNode.valueOf("[REDACTED:JSON_SECRET_FIELD]");
                        obj.set(origKey, val);
                    } else {
                        RedactionResult valRes = redactText(rawVal);
                        if (valRes.redactionCount() > 0 || !valRes.redactedText().equals(rawVal)) {
                            count.addAndGet(valRes.redactionCount());
                            modified[0] = true;
                            val = TextNode.valueOf(valRes.redactedText());
                            obj.set(origKey, val);
                        }
                    }
                } else {
                    redactJsonNodeRecursive(val, count, modified, keySensitive);
                }

                RedactionResult keyRes = redactText(origKey);
                if (keyRes.redactionCount() > 0 || !keyRes.redactedText().equals(origKey)) {
                    count.addAndGet(keyRes.redactionCount());
                    modified[0] = true;
                    obj.remove(origKey);
                    obj.set(keyRes.redactedText(), val);
                }
            }
        } else if (node instanceof ArrayNode arr) {
            for (int i = 0; i < arr.size(); i++) {
                JsonNode val = arr.get(i);
                if (val != null && val.isNumber() && parentKeySensitive) {
                    count.incrementAndGet();
                    modified[0] = true;
                    arr.set(i, TextNode.valueOf("[REDACTED:JSON_SECRET_FIELD]"));
                } else if (val != null && val.isTextual()) {
                    String rawVal = val.asText();
                    String cleanVal = stripDisplayControls(rawVal);
                    if (parentKeySensitive && !cleanVal.isEmpty() && !cleanVal.startsWith("[REDACTED:")) {
                        count.incrementAndGet();
                        modified[0] = true;
                        arr.set(i, TextNode.valueOf("[REDACTED:JSON_SECRET_FIELD]"));
                    } else {
                        RedactionResult res = redactText(rawVal);
                        if (res.redactionCount() > 0 || !res.redactedText().equals(rawVal)) {
                            count.addAndGet(res.redactionCount());
                            modified[0] = true;
                            arr.set(i, TextNode.valueOf(res.redactedText()));
                        }
                    }
                } else {
                    redactJsonNodeRecursive(val, count, modified, parentKeySensitive);
                }
            }
        }
    }

    private RedactionResult redactCompoundSensitiveValues(String input) {
        Matcher m = COMPOUND_SENSITIVE_HEADER.matcher(input);
        if (!m.find()) {
            return new RedactionResult(input, 0);
        }
        StringBuilder out = new StringBuilder(input.length());
        int lastEnd = 0;
        int count = 0;
        int searchFrom = 0;
        while (searchFrom < input.length() && m.find(searchFrom)) {
            boolean escapedJson = (m.group(1) != null);
            int openPos = m.end();
            CompoundScan scan = scanBalancedCompound(input, openPos, escapedJson);
            if (scan.emptyBenign) {
                searchFrom = scan.endExclusive;
                continue;
            }
            out.append(input, lastEnd, openPos);
            out.append(formatLinePreservingTag(input.substring(openPos, scan.endExclusive), scan.tag));
            lastEnd = scan.endExclusive;
            searchFrom = scan.endExclusive;
            count++;
        }
        if (count == 0) {
            return new RedactionResult(input, 0);
        }
        out.append(input, lastEnd, input.length());
        return new RedactionResult(out.toString(), count);
    }

    private record CompoundScan(int endExclusive, String tag, boolean emptyBenign) {}

    private CompoundScan scanBalancedCompound(String s, int openPos, boolean escapedJson) {
        char[] stack = new char[MAX_COMPOUND_NESTING_DEPTH];
        int depth = 0;
        int len = s.length();
        int scanLimit = Math.min(len, openPos + MAX_COMPOUND_VALUE_CHARS);
        boolean inString = false;
        boolean hasNonWsContent = false;
        int firstLineEnd = findLineEnd(s, openPos);

        int i = openPos;
        while (i < scanLimit) {
            char c = s.charAt(i);
            if (inString) {
                if (c == '\n' || c == '\r') {
                    // Unclosed JSON string hit EOL: fail closed to end of current line so subsequent log lines stay intact
                    return new CompoundScan(i, "KV_SECRET_COMPOUND_UNCLOSED", false);
                }
                if (escapedJson) {
                    if (c == '\\' && i + 1 < scanLimit) {
                        char next = s.charAt(i + 1);
                        if (next == '"') {
                            inString = false;
                            i += 2;
                            continue;
                        }
                        if (next == '\\' && i + 2 < scanLimit && s.charAt(i + 2) == '"') {
                            // Double-escaped quote inside escaped JSON string (\\")
                            i += 3;
                            continue;
                        }
                        i += 2;
                        continue;
                    }
                    i++;
                    continue;
                } else {
                    if (c == '\\' && i + 1 < scanLimit) {
                        i += 2;
                        continue;
                    }
                    if (c == '"') {
                        inString = false;
                    }
                    i++;
                    continue;
                }
            }

            if (escapedJson && c == '\\' && i + 1 < scanLimit && s.charAt(i + 1) == '"') {
                inString = true;
                hasNonWsContent = true;
                i += 2;
                continue;
            }
            if (!escapedJson && c == '"') {
                inString = true;
                hasNonWsContent = true;
                i++;
                continue;
            }
            if (c == '{' || c == '[') {
                if (depth > 0) {
                    hasNonWsContent = true;
                }
                if (depth >= MAX_COMPOUND_NESTING_DEPTH) {
                    int failEnd = (i <= firstLineEnd) ? firstLineEnd : len;
                    return new CompoundScan(failEnd, "KV_SECRET_COMPOUND_DEPTH_EXCEEDED", false);
                }
                stack[depth++] = (c == '{') ? '}' : ']';
                i++;
                continue;
            }
            if (c == '}' || c == ']') {
                if (depth == 0 || stack[depth - 1] != c) {
                    int failEnd = (i <= firstLineEnd) ? firstLineEnd : len;
                    return new CompoundScan(failEnd, "KV_SECRET_COMPOUND_UNCLOSED", false);
                }
                depth--;
                i++;
                if (depth == 0) {
                    return new CompoundScan(i, "KV_SECRET_COMPOUND", !hasNonWsContent);
                }
                continue;
            }
            if (!Character.isWhitespace(c)) {
                hasNonWsContent = true;
            }
            i++;
        }

        // Unclosed or exceeded MAX_COMPOUND_VALUE_CHARS: fail closed conservatively
        String tag = (i >= openPos + MAX_COMPOUND_VALUE_CHARS)
                ? "KV_SECRET_COMPOUND_LIMIT_EXCEEDED"
                : "KV_SECRET_COMPOUND_UNCLOSED";
        return new CompoundScan(len, tag, false);
    }

    private RedactionResult redactUrlEncodedCompoundValues(String input) {
        Matcher m = URLENCODED_COMPOUND_HEADER.matcher(input);
        if (!m.find()) {
            return new RedactionResult(input, 0);
        }
        StringBuilder out = new StringBuilder(input.length());
        int lastEnd = 0;
        int count = 0;
        int searchFrom = 0;
        while (searchFrom < input.length() && m.find(searchFrom)) {
            int openPos = m.end();
            CompoundScan scan = scanUrlEncodedCompound(input, openPos);
            if (scan.emptyBenign) {
                searchFrom = scan.endExclusive;
                continue;
            }
            out.append(input, lastEnd, openPos);
            out.append(formatLinePreservingTag(input.substring(openPos, scan.endExclusive), scan.tag));
            lastEnd = scan.endExclusive;
            searchFrom = scan.endExclusive;
            count++;
        }
        if (count == 0) {
            return new RedactionResult(input, 0);
        }
        out.append(input, lastEnd, input.length());
        return new RedactionResult(out.toString(), count);
    }

    private CompoundScan scanUrlEncodedCompound(String s, int openPos) {
        char[] stack = new char[MAX_COMPOUND_NESTING_DEPTH];
        int depth = 0;
        int len = s.length();
        int lineEnd = findLineEnd(s, openPos);
        int scanLimit = Math.min(lineEnd, openPos + MAX_COMPOUND_VALUE_CHARS);
        boolean inString = false;
        boolean hasContent = false;

        int i = openPos;
        while (i < scanLimit) {
            if (s.charAt(i) == '%' && i + 2 < scanLimit) {
                String hex = s.substring(i + 1, i + 3).toUpperCase();
                if ("22".equals(hex)) {
                    inString = !inString;
                    hasContent = true;
                    i += 3;
                    continue;
                }
                if (!inString) {
                    if ("7B".equals(hex) || "5B".equals(hex)) {
                        if (depth > 0) {
                            hasContent = true;
                        }
                        if (depth >= MAX_COMPOUND_NESTING_DEPTH) {
                            return new CompoundScan(lineEnd, "KV_SECRET_COMPOUND_DEPTH_EXCEEDED", false);
                        }
                        stack[depth++] = "7B".equals(hex) ? '}' : ']';
                        i += 3;
                        continue;
                    }
                    if ("7D".equals(hex) || "5D".equals(hex)) {
                        char expected = "7D".equals(hex) ? '}' : ']';
                        if (depth == 0 || stack[depth - 1] != expected) {
                            return new CompoundScan(lineEnd, "KV_SECRET_COMPOUND_UNCLOSED", false);
                        }
                        depth--;
                        i += 3;
                        if (depth == 0) {
                            return new CompoundScan(i, "KV_SECRET_COMPOUND", !hasContent);
                        }
                        continue;
                    }
                    if ("20".equals(hex)) {
                        i += 3;
                        continue;
                    }
                }
                hasContent = true;
                i += 3;
                continue;
            }
            if (!inString && Character.isWhitespace(s.charAt(i))) {
                i++;
                continue;
            }
            hasContent = true;
            i++;
        }
        String tag = (i >= openPos + MAX_COMPOUND_VALUE_CHARS)
                ? "KV_SECRET_COMPOUND_LIMIT_EXCEEDED"
                : "KV_SECRET_COMPOUND_UNCLOSED";
        return new CompoundScan(lineEnd, tag, false);
    }

    private static int findLineEnd(String s, int from) {
        for (int i = from; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\r') {
                return i;
            }
        }
        return s.length();
    }

    private static String formatLinePreservingTag(String raw, String tag) {
        if (raw.indexOf('\n') < 0 && raw.indexOf('\r') < 0) {
            return "[REDACTED:" + tag + "]";
        }
        StringBuilder preserved = new StringBuilder();
        int lineNum = 1;
        int len = raw.length();
        preserved.append("[REDACTED:").append(tag).append(":LINE_").append(lineNum).append(']');
        for (int i = 0; i < len; i++) {
            char c = raw.charAt(i);
            if (c == '\r') {
                if (i + 1 < len && raw.charAt(i + 1) == '\n') {
                    preserved.append("\r\n");
                    i++;
                } else {
                    preserved.append('\r');
                }
                lineNum++;
                preserved.append("[REDACTED:").append(tag).append(":LINE_").append(lineNum).append(']');
            } else if (c == '\n') {
                preserved.append('\n');
                lineNum++;
                preserved.append("[REDACTED:").append(tag).append(":LINE_").append(lineNum).append(']');
            }
        }
        return preserved.toString();
    }

    private String buildReplacement(Rule rule, Matcher matcher) {
        if (rule.multilinePreserve()) {
            return formatLinePreservingTag(matcher.group(0), rule.name());
        }
        return switch (rule.name()) {
            case "JDBC_PROPERTIES" -> JDBC_PROPERTY.matcher(matcher.group()).replaceAll("$1[REDACTED:KV_SECRET]");
            case "BEARER_TOKEN", "BASIC_AUTH", "HTTP_SECRET_HEADER" ->
                    matcher.group(1) + "[REDACTED:" + rule.name() + "]";
            case "JDBC_URL_CREDENTIAL", "URI_CREDENTIAL" ->
                    matcher.group(1) + "[REDACTED:" + rule.name() + "]" + matcher.group(3);
            case "KV_SECRET", "KV_SECRET_QUOTED_DQ", "KV_SECRET_QUOTED_SQ", "KV_SECRET_ESCAPED_JSON",
                    "KV_SECRET_JSON_LITERAL", "KV_SECRET_URLENCODED_QUOTED", "KV_SECRET_ESCAPED_JSON_UNCLOSED",
                    "KV_SECRET_JSON_LITERAL_UNCLOSED", "KV_SECRET_URLENCODED_QUOTED_UNCLOSED",
                    "KV_SECRET_UNCLOSED_DQ", "KV_SECRET_UNCLOSED_SQ", "KV_SECRET_URLENCODED" ->
                    matcher.group(1) + matcher.group(2) + "[REDACTED:KV_SECRET]" + matcher.group(4);
            default -> "[REDACTED:" + rule.name() + "]";
        };
    }
}
