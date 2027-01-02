package io.github.mcpshield.core;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import io.modelcontextprotocol.spec.ProtocolVersions;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Protocol-strict MCP JSON-RPC 2.0 proxy handler.
 * Enforces:
 * - Same-version in/out (Classic 2025-11-25 or Modern 2026-07-28); NO cross-version translation.
 * - Separate client-initiated vs server-initiated pending ID tables (prevents bidirectional ID collision).
 * - Catalog generation, per-chain cursor-validated pagination, and send-time call contract binding (CS-004):
 *   orphan continuations, duplicate/expired cursors, interleaved incomplete chains, and cross-generation
 *   in-flight calls default to non-compression.
 * - Strict single-text contract check (no outputSchema, no structuredContent, no extra item or result metadata, completed only).
 * - Strict order: redact FIRST -> summarize/index -> cache; unified full-tree egress redaction across ALL
 *   server->client paths (initialize, server/discover, tools/list, tools/call, requests, notifications, errors).
 */
public final class McpProtocolHandler {

    public static final String PROTOCOL_CLASSIC = ProtocolVersions.MCP_2025_11_25;
    public static final String PROTOCOL_MODERN = "2026-07-28";

    private static final Set<String> ALLOWED_COMPRESSIBLE_RESULT_KEYS = Set.of(
            "content", "_meta", "isError", "status"
    );

    public record Action(
            String forwardToUpstream,
            String respondToClient
    ) {
        public static Action toUpstream(String json) {
            return new Action(json, null);
        }

        public static Action toClient(String json) {
            return new Action(null, json);
        }
    }

    private record ToolMeta(String name, boolean hasOutputSchema) {}

    private record PendingClientCall(
            JsonNode idNode,
            String method,
            String toolName,
            long startedNanos,
            long catalogGeneration,
            String listRequestCursor,
            ToolMeta sendTimeToolMeta,
            PaginationChain boundPaginationChain
    ) {}

    public enum VirtualToolKind {
        READ_CHUNK,
        SEARCH_OUTPUT
    }

    /**
     * Receive-time frozen local virtual tool dispatch (CS-007).
     * Once accepted, execution is pinned to the local virtual tool and never silently dropped
     * or re-routed to upstream even if a concurrent tools/list refresh renames virtual tools.
     */
    public record VirtualToolDispatch(
            JsonNode idNode,
            VirtualToolKind kind,
            String boundToolName,
            JsonNode params
    ) {}

    /**
     * Unified client-direction virtual tool admission outcome (CS-009 / CS-010).
     * Ensures virtual tool calls share the exact same in-flight ID & capacity invariants
     * as upstream-forwarded client requests regardless of arrival order.
     */
    public record VirtualToolAdmission(
            VirtualToolDispatch dispatch,
            String immediateErrorJson
    ) {
        public static VirtualToolAdmission notVirtual() {
            return new VirtualToolAdmission(null, null);
        }

        public static VirtualToolAdmission admitted(VirtualToolDispatch dispatch) {
            return new VirtualToolAdmission(dispatch, null);
        }

        public static VirtualToolAdmission rejected(String errorJson) {
            return new VirtualToolAdmission(null, errorJson);
        }

        public boolean isVirtual() {
            return dispatch != null || immediateErrorJson != null;
        }
    }

    private static final class PaginationChain {
        final long chainId;
        final long generation;
        final Map<String, ToolMeta> tools = new HashMap<>();
        final Set<String> upstreamNames = new HashSet<>();
        boolean invalidated = false;

        PaginationChain(long chainId, long generation) {
            this.chainId = chainId;
            this.generation = generation;
        }
    }

    // A verbatim forward must not let another parser select a different tool or ID.
    private final ObjectMapper mapper = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(256).build())
            .build()).enable(
            DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY);
    private final ShieldConfig config;
    private final RedactionEngine redactor;
    private final EvidenceStore store;
    private final JvmLogCompressor compressor;
    private final StatsLogger stats;
    private final String sessionId;
    private final String upstreamId;

    // Client-initiated pending table (server-initiated requests are forwarded without storing unbounded state,
    // preserving strict bidirectional same-ID isolation). Guarded by lifecycleLock for atomic admission/drain (CS-009/CS-010).
    public static final int DEFAULT_MAX_PENDING_CLIENT_CALLS = 256;
    private final Object lifecycleLock = new Object();
    private volatile boolean acceptingClientRequests = true;
    private final int maxPendingClientCalls;
    private final Map<String, PendingClientCall> clientPending = new ConcurrentHashMap<>();
    private final Set<String> activeVirtualToolIds = new HashSet<>();

    // Catalog generation & per-chain cursor state (synchronized by catalogLock for atomic full-refresh transitions;
    // lock ordering invariant: always acquire lifecycleLock before catalogLock when both are needed)
    private final Object catalogLock = new Object();
    private final AtomicLong catalogGeneration = new AtomicLong(1L);
    private final AtomicLong nextChainId = new AtomicLong(1L);
    private final Map<String, ToolMeta> knownTools = new ConcurrentHashMap<>();
    private final Set<String> observedUpstreamToolNames = ConcurrentHashMap.newKeySet();
    static final int DEFAULT_MAX_ACTIVE_PAGINATION_CHAINS = 64;
    private final int maxActivePaginationChains;
    private final Map<String, PaginationChain> activePaginationChains = new HashMap<>();
    private final Map<String, PaginationChain> inFlightCursorOwners = new HashMap<>();
    private final Set<String> ambiguousCursors = new HashSet<>();
    private boolean paginationCapacityExhausted = false;

    private volatile String detectedProtocol = "unknown";
    private volatile String readChunkToolName;
    private volatile String searchToolName;

    public McpProtocolHandler(
            ShieldConfig config,
            RedactionEngine redactor,
            EvidenceStore store,
            JvmLogCompressor compressor,
            StatsLogger stats,
            String sessionId,
            String upstreamId
    ) {
        this(config, redactor, store, compressor, stats, sessionId, upstreamId,
                DEFAULT_MAX_ACTIVE_PAGINATION_CHAINS, DEFAULT_MAX_PENDING_CLIENT_CALLS);
    }

    McpProtocolHandler(
            ShieldConfig config,
            RedactionEngine redactor,
            EvidenceStore store,
            JvmLogCompressor compressor,
            StatsLogger stats,
            String sessionId,
            String upstreamId,
            int maxActivePaginationChains
    ) {
        this(config, redactor, store, compressor, stats, sessionId, upstreamId,
                maxActivePaginationChains, DEFAULT_MAX_PENDING_CLIENT_CALLS);
    }

    McpProtocolHandler(
            ShieldConfig config,
            RedactionEngine redactor,
            EvidenceStore store,
            JvmLogCompressor compressor,
            StatsLogger stats,
            String sessionId,
            String upstreamId,
            int maxActivePaginationChains,
            int maxPendingClientCalls
    ) {
        this.config = config;
        this.redactor = redactor;
        this.store = store;
        this.compressor = compressor;
        this.stats = stats;
        this.sessionId = sessionId;
        this.upstreamId = upstreamId;
        this.maxActivePaginationChains = Math.max(1, maxActivePaginationChains);
        this.maxPendingClientCalls = Math.max(1, maxPendingClientCalls);
        this.readChunkToolName = config.virtualToolPrefix() + "read_chunk";
        this.searchToolName = config.virtualToolPrefix() + "search_output";
    }

    public boolean isAcceptingClientRequests() {
        return acceptingClientRequests;
    }

    /**
     * Atomically freezes admission of any new client requests or virtual tool calls during shutdown (CS-009).
     */
    public void freezeAdmission() {
        synchronized (lifecycleLock) {
            acceptingClientRequests = false;
        }
    }

    /**
     * Error for requests arriving AFTER shutdown freeze (never accepted).
     */
    public String shuttingDownError(JsonNode idNode) {
        return errorJson(
                isValidRequestId(idNode) ? idNode : null,
                -32099,
                "Session is shutting down; request was not accepted and will not be retried"
        );
    }

    /**
     * Error for already-accepted local virtual tool calls aborted during shutdown before completion (CS-009).
     */
    public String acceptedVirtualToolAbortedError(JsonNode idNode) {
        return errorJson(
                isValidRequestId(idNode) ? idNode : null,
                -32099,
                "Session shut down while accepted virtual tool call was in flight; execution outcome is unknown and the request was NOT automatically retried"
        );
    }

    public void releaseVirtualToolId(JsonNode idNode) {
        if (!isValidRequestId(idNode)) {
            return;
        }
        String key = idKey(idNode);
        synchronized (lifecycleLock) {
            activeVirtualToolIds.remove(key);
        }
    }

    int totalInFlightClientCount() {
        synchronized (lifecycleLock) {
            return clientPending.size() + activeVirtualToolIds.size();
        }
    }

    public String getDetectedProtocol() {
        return detectedProtocol;
    }

    public String getReadChunkToolName() {
        return readChunkToolName;
    }

    public String getSearchToolName() {
        return searchToolName;
    }

    public long getCatalogGeneration() {
        return catalogGeneration.get();
    }

    /**
     * Atomic receive-time check & binding for local virtual tool calls (CS-007).
     * Snapshots the active virtual tool name under catalogLock so the dispatched task always
     * executes locally with its matching JSON-RPC id even across a concurrent catalog collision rename.
     */
    public Optional<VirtualToolDispatch> prepareVirtualToolCall(String rawJson) {
        VirtualToolAdmission admission = admitVirtualToolCall(rawJson);
        return Optional.ofNullable(admission.dispatch());
    }

    /**
     * Atomically checks virtual-tool routing AND enforces the exact same client-direction
     * admission freeze, duplicate-ID, and pending-capacity invariants as upstream requests (CS-009/CS-010).
     * When admitted, reserves the request ID in activeVirtualToolIds until releaseVirtualToolId() is called.
     */
    public VirtualToolAdmission admitVirtualToolCall(String rawJson) {
        try {
            JsonNode root = mapper.readTree(rawJson);
            if (!(root instanceof ObjectNode obj)) {
                return VirtualToolAdmission.notVirtual();
            }
            if (!obj.has("id") || obj.get("id").isNull() || !isValidRequestId(obj.get("id"))) {
                return VirtualToolAdmission.notVirtual();
            }
            if (obj.has("result") || obj.has("error") || !"tools/call".equals(obj.get("method").asText())) {
                return VirtualToolAdmission.notVirtual();
            }
            JsonNode params = obj.get("params");
            if (!validToolParams(params)) {
                return VirtualToolAdmission.notVirtual();
            }
            String toolName = params.get("name").asText();
            JsonNode idNode = obj.get("id");
            String idKey = idKey(idNode);
            VirtualToolKind kind;
            synchronized (lifecycleLock) {
                synchronized (catalogLock) {
                    if (toolName.equals(readChunkToolName)) {
                        kind = VirtualToolKind.READ_CHUNK;
                    } else if (toolName.equals(searchToolName)) {
                        kind = VirtualToolKind.SEARCH_OUTPUT;
                    } else {
                        return VirtualToolAdmission.notVirtual();
                    }
                }
                if (!acceptingClientRequests) {
                    return VirtualToolAdmission.rejected(shuttingDownError(idNode));
                }
                if (clientPending.containsKey(idKey) || activeVirtualToolIds.contains(idKey)) {
                    return VirtualToolAdmission.rejected(errorJson(idNode, -32600,
                            "Duplicate in-flight request id; original correlation preserved"));
                }
                if (clientPending.size() + activeVirtualToolIds.size() >= maxPendingClientCalls) {
                    stats.record(sessionId, safeProtocol(), redactor.redactLine(toolName), "PENDING_CAPACITY_REJECTED",
                            0, 0, 0, 0, 0, 0L);
                    return VirtualToolAdmission.rejected(errorJson(idNode, -32029,
                            "In-flight client request capacity reached (max=" + maxPendingClientCalls + "); retry later"));
                }
                activeVirtualToolIds.add(idKey);
            }
            return VirtualToolAdmission.admitted(new VirtualToolDispatch(
                    idNode.deepCopy(), kind, toolName, params.deepCopy()
            ));
        } catch (Exception e) {
            return VirtualToolAdmission.notVirtual();
        }
    }

    /**
     * Executes a receive-time-bound local virtual tool call deterministically without re-routing.
     */
    public String executeVirtualTool(VirtualToolDispatch dispatch) {
        return switch (dispatch.kind()) {
            case READ_CHUNK -> handleVirtualReadChunk(dispatch.idNode(), dispatch.params(), dispatch.boundToolName());
            case SEARCH_OUTPUT -> handleVirtualSearch(dispatch.idNode(), dispatch.params(), dispatch.boundToolName());
        };
    }

    /**
     * Explicit bounded saturation response when all concurrent virtual-tool worker permits are busy (CS-005).
     */
    public String virtualToolSaturatedError(JsonNode idNode, int maxConcurrent) {
        stats.record(sessionId, safeProtocol(), "virtual_tool", "VIRTUAL_TOOL_SATURATED",
                0, 0, 0, 0, 0, 0L);
        return errorJson(idNode, -32029,
                "Virtual tool concurrency limit reached (max=" + maxConcurrent + "); retry later");
    }

    private String safeProtocol() {
        return redactor.redactLine(detectedProtocol);
    }

    private static boolean validToolParams(JsonNode params) {
        return params != null && params.path("name").isTextual() && !params.get("name").textValue().isBlank()
                && (!params.has("arguments") || params.get("arguments").isObject());
    }

    public Action onClientMessage(String rawJson) {
        JsonNode root;
        try {
            root = mapper.readTree(rawJson);
        } catch (StreamConstraintsException e) {
            return Action.toClient(errorJson(null, -32600, "JSON-RPC message exceeds parser limits"));
        } catch (Exception e) {
            return Action.toClient(errorJson(null, -32700, "Parse error from client"));
        }
        if (!(root instanceof ObjectNode obj)) {
            return Action.toClient(errorJson(null, -32600,
                    "Invalid Request: JSON-RPC message must be a single JSON object (batching unsupported)"));
        }

        // Client responses to server requests share the wire but never own a client pending ID.
        if (!obj.has("method") && isValidRequestId(obj.get("id")) && isResponse(obj)) {
            return Action.toUpstream(rawJson);
        }
        if (!obj.path("method").isTextual() || obj.path("method").asText().isBlank()
                || obj.has("result") || obj.has("error")) {
            JsonNode id = obj.get("id");
            return Action.toClient(errorJson(isValidRequestId(id) ? id : null, -32600, "Invalid Request"));
        }

        String method = obj.get("method").asText();
        if (!obj.has("id")) {
            // Tool calls require correlation. Never forward them around execution policy.
            if ("tools/call".equals(method)) {
                return new Action(null, null);
            }
            return Action.toUpstream(rawJson);
        }

        JsonNode idNode = obj.get("id");
        if (!isValidRequestId(idNode)) {
            return Action.toClient(errorJson(null, -32600,
                    "Invalid Request: JSON-RPC id must be a string or number"));
        }
        String idKey = idKey(idNode);

        if ("tools/call".equals(method) && !validToolParams(obj.get("params"))) {
            return Action.toClient(errorJson(idNode, -32602, "Expected a tool name and optional arguments object"));
        }
        if ("tools/call".equals(method)) {
            JsonNode params = obj.get("params");
            String toolName = params.get("name").textValue();

            VirtualToolKind localKind = null;
            synchronized (lifecycleLock) {
                if (!acceptingClientRequests) {
                    return Action.toClient(shuttingDownError(idNode));
                }
                if (clientPending.containsKey(idKey) || activeVirtualToolIds.contains(idKey)) {
                    return Action.toClient(errorJson(idNode, -32600,
                            "Duplicate in-flight request id; original correlation preserved"));
                }
                synchronized (catalogLock) {
                    if (toolName.equals(readChunkToolName)) {
                        localKind = VirtualToolKind.READ_CHUNK;
                    } else if (toolName.equals(searchToolName)) {
                        localKind = VirtualToolKind.SEARCH_OUTPUT;
                    }
                }
                if (localKind == null) {
                    // Enforce execution policy (allow verbatim or reject explicitly; never mutate arguments)
                    if (!config.isExecutionAllowed(toolName)) {
                        stats.record(sessionId, safeProtocol(), redactor.redactLine(toolName), "EXECUTION_DENIED",
                                0, 0, 0, 0, 0, 0L);
                        return Action.toClient(errorJson(idNode, -32001,
                                "Execution denied by policy"));
                    }
                    if (clientPending.size() + activeVirtualToolIds.size() >= maxPendingClientCalls) {
                        stats.record(sessionId, safeProtocol(), redactor.redactLine(toolName), "PENDING_CAPACITY_REJECTED",
                                0, 0, 0, 0, 0, 0L);
                        return Action.toClient(errorJson(idNode, -32029,
                                "In-flight client request capacity reached (max=" + maxPendingClientCalls + "); retry later"));
                    }
                    detectProtocolFromClientRequest(method, obj);
                    long sendGen;
                    ToolMeta sendMeta;
                    synchronized (catalogLock) {
                        sendGen = catalogGeneration.get();
                        sendMeta = knownTools.get(toolName);
                    }
                    clientPending.put(idKey, new PendingClientCall(
                            idNode.deepCopy(), method, toolName, System.nanoTime(), sendGen, null, sendMeta, null
                    ));
                    return Action.toUpstream(rawJson);
                }
                if (clientPending.size() + activeVirtualToolIds.size() >= maxPendingClientCalls) {
                    return Action.toClient(errorJson(idNode, -32029, "In-flight client request capacity reached"));
                }
                detectProtocolFromClientRequest(method, obj);
                activeVirtualToolIds.add(idKey);
            }
            try {
                return Action.toClient(executeVirtualTool(new VirtualToolDispatch(idNode, localKind, toolName, params)));
            } finally {
                releaseVirtualToolId(idNode);
            }
        }

        String requestCursor = null;
        if ("tools/list".equals(method)) {
            JsonNode params = obj.get("params");
            JsonNode cursor = params != null ? params.get("cursor") : null;
            if (cursor != null && cursor.isTextual() && !cursor.asText().isEmpty()) {
                requestCursor = cursor.asText();
            }
        }

        synchronized (lifecycleLock) {
            if (!acceptingClientRequests) {
                return Action.toClient(shuttingDownError(idNode));
            }
            if (clientPending.containsKey(idKey) || activeVirtualToolIds.contains(idKey)) {
                return Action.toClient(errorJson(idNode, -32600,
                        "Duplicate in-flight request id; original correlation preserved"));
            }
            if (clientPending.size() + activeVirtualToolIds.size() >= maxPendingClientCalls) {
                stats.record(sessionId, safeProtocol(), redactor.redactLine(method), "PENDING_CAPACITY_REJECTED",
                        0, 0, 0, 0, 0, 0L);
                return Action.toClient(errorJson(idNode, -32029,
                        "In-flight client request capacity reached (max=" + maxPendingClientCalls + "); retry later"));
            }
            detectProtocolFromClientRequest(method, obj);
            long sendGen;
            PaginationChain boundChain = null;
            if ("tools/list".equals(method)) {
                synchronized (catalogLock) {
                    sendGen = catalogGeneration.get();
                    if (requestCursor == null) {
                        // Fresh page-1 starts its own uniquely identified chain at send time
                        boundChain = new PaginationChain(nextChainId.getAndIncrement(), sendGen);
                    } else if (!ambiguousCursors.contains(requestCursor)) {
                        // Continuation MUST claim an already-active chain at SEND TIME (strict single-use)
                        PaginationChain claimed = activePaginationChains.remove(requestCursor);
                        if (claimed != null && !claimed.invalidated) {
                            boundChain = claimed;
                            inFlightCursorOwners.put(requestCursor, claimed);
                        }
                    }
                }
            } else {
                sendGen = catalogGeneration.get();
            }
            clientPending.put(idKey, new PendingClientCall(
                    idNode.deepCopy(), method, "", System.nanoTime(), sendGen, requestCursor, null, boundChain
            ));
        }
        return Action.toUpstream(rawJson);
    }

    private static boolean isResponse(ObjectNode obj) {
        return obj.has("result") ? !obj.has("error") : obj.path("error").isObject();
    }

    public Action onUpstreamMessage(String rawJson) {
        JsonNode root;
        try {
            root = mapper.readTree(rawJson);
        } catch (Exception e) {
            // Dirty non-JSON stdout line from upstream: never crash proxy
            return new Action(null, null);
        }
        if (!(root instanceof ObjectNode obj)) {
            return finalizeNonObjectEgress(root, rawJson);
        }

        boolean hasMethod = obj.has("method") && obj.get("method").isTextual();
        boolean hasId = obj.has("id") && !obj.get("id").isNull();

        // Server -> Client REQUEST (Classic bidirectional request, e.g. roots/list, sampling/createMessage):
        // never touches clientPending and stores no unbounded server-side state.
        // Only an absent id denotes a notification. Explicit null must not mutate the catalog.
        if (hasMethod && obj.has("id")) {
            return finalizeClientEgress(obj, rawJson, false);
        }

        // Server -> Client NOTIFICATION
        if (hasMethod) {
            String notifMethod = obj.get("method").asText();
            if ("notifications/tools/list_changed".equals(notifMethod)) {
                invalidateToolCatalog();
            }
            return finalizeClientEgress(obj, rawJson, false);
        }

        // Server -> Client RESPONSE without valid id
        if (!hasId || !isValidRequestId(obj.get("id"))) {
            return finalizeClientEgress(obj, rawJson, false);
        }

        // Only a terminal response can consume a pending request.
        if (obj.has("method") || !isResponse(obj)) {
            return new Action(null, null);
        }
        String idKey = idKey(obj.get("id"));
        PendingClientCall pending;
        synchronized (lifecycleLock) {
            pending = clientPending.remove(idKey);
        }
        if (pending == null) {
            return new Action(null, null);
        }

        // Full egress redaction on JSON-RPC error responses (error.message + error.data + _meta)
        if (obj.has("error") && obj.get("error").isObject()) {
            releaseInFlightPaginationChain(pending, true);
            int redactions = redactor.redactJsonTree(obj);
            long ms = (System.nanoTime() - pending.startedNanos()) / 1_000_000L;
            stats.record(sessionId, safeProtocol(), redactor.redactLine(pending.toolName()), "UPSTREAM_ERROR",
                    rawJson.length(), rawJson.length(), 0, 0, redactions, ms);
            // Standard protocol errors may contain upstream diagnostics and filesystem paths.
            int code = obj.at("/error/code").asInt();
            String message = switch (code) {
                case -32600 -> "Invalid Request";
                case -32601 -> "Method not found";
                case -32602 -> "Invalid params";
                default -> null;
            };
            if (message != null) {
                return Action.toClient(errorJson(pending.idNode(), code, message));
            }
            return Action.toClient(toJson(obj));
        }

        if ("initialize".equals(pending.method()) && obj.has("result")) {
            JsonNode pv = obj.get("result").get("protocolVersion");
            if (pv != null && pv.isTextual()) {
                detectedProtocol = pv.asText();
            }
            return finalizeClientEgress(obj, rawJson, false);
        }

        if ("server/discover".equals(pending.method())) {
            detectedProtocol = PROTOCOL_MODERN;
            return finalizeClientEgress(obj, rawJson, false);
        }

        if ("tools/list".equals(pending.method())) {
            if (obj.has("result") && obj.get("result") instanceof ObjectNode resultObj) {
                return handleToolsListResponse(obj, resultObj, pending);
            }
            releaseInFlightPaginationChain(pending, true);
            return finalizeClientEgress(obj, rawJson, false);
        }

        if ("tools/call".equals(pending.method()) && obj.has("result") && obj.get("result") instanceof ObjectNode resultObj) {
            return Action.toClient(handleToolCallResponse(obj, resultObj, pending));
        }

        return finalizeClientEgress(obj, rawJson, false);
    }

    /**
     * Immediately invalidates all cached tool contracts and active pagination chains when upstream
     * signals tools/list_changed. Any in-flight tools/list or tools/call from an older generation
     * will never populate contracts or trigger compression.
     */
    private void invalidateToolCatalog() {
        synchronized (catalogLock) {
            catalogGeneration.incrementAndGet();
            knownTools.clear();
            activePaginationChains.clear();
            inFlightCursorOwners.clear();
            ambiguousCursors.clear();
            paginationCapacityExhausted = false;
        }
    }

    /**
     * Releases any in-flight pagination cursor ownership when a tools/list request terminates
     * via JSON-RPC error, malformed/non-array result, or unexpected upstream exit (CS-004).
     */
    private void releaseInFlightPaginationChain(PendingClientCall pending, boolean invalidateChain) {
        if (pending == null || !"tools/list".equals(pending.method())) {
            return;
        }
        PaginationChain chain = pending.boundPaginationChain();
        String reqCursor = pending.listRequestCursor();
        if (reqCursor == null && chain == null) {
            return;
        }
        synchronized (catalogLock) {
            if (reqCursor != null && inFlightCursorOwners.get(reqCursor) == chain) {
                inFlightCursorOwners.remove(reqCursor);
            }
            if (invalidateChain && chain != null) {
                chain.invalidated = true;
            }
        }
    }

    /**
     * Drains all unresolved client requests when the upstream process terminates unexpectedly,
     * emitting explicit JSON-RPC error responses without claiming non-execution and without retrying.
     */
    /**
     * Fails and removes a single pending client request (e.g., if writing to upstream stdin fails
     * immediately after admission), guaranteeing exact-once terminal outcome and zero leaked pagination state.
     */
    public Optional<String> failSinglePendingClientCall(String rawClientJson, String reason) {
        try {
            JsonNode root = mapper.readTree(rawClientJson);
            if (!(root instanceof ObjectNode obj) || !obj.path("method").isTextual() || !isValidRequestId(obj.get("id"))) {
                return Optional.empty();
            }
            String key = idKey(obj.get("id"));
            PendingClientCall pending;
            synchronized (lifecycleLock) {
                pending = clientPending.get(key);
                if (pending == null || !pending.method().equals(obj.get("method").textValue())) {
                    return Optional.empty();
                }
                clientPending.remove(key);
            }
            releaseInFlightPaginationChain(pending, true);
            long ms = (System.nanoTime() - pending.startedNanos()) / 1_000_000L;
            stats.record(sessionId, safeProtocol(), redactor.redactLine(pending.toolName()), "UPSTREAM_WRITE_FAILED",
                    0, 0, 0, 0, 0, ms);
            return Optional.of(errorJson(
                    pending.idNode(),
                    -32099,
                    "Upstream write failed; execution outcome is unknown and the request was NOT automatically retried"
            ));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    public List<String> failAllPendingClientCalls(String reason) {
        List<PendingClientCall> drained = new ArrayList<>();
        synchronized (lifecycleLock) {
            acceptingClientRequests = false;
            for (String key : new ArrayList<>(clientPending.keySet())) {
                PendingClientCall pending = clientPending.remove(key);
                if (pending != null) {
                    drained.add(pending);
                }
            }
            synchronized (catalogLock) {
                for (PaginationChain c : activePaginationChains.values()) {
                    if (c != null) {
                        c.invalidated = true;
                    }
                }
                for (PaginationChain c : inFlightCursorOwners.values()) {
                    if (c != null) {
                        c.invalidated = true;
                    }
                }
                activePaginationChains.clear();
                inFlightCursorOwners.clear();
                ambiguousCursors.clear();
                paginationCapacityExhausted = false;
            }
            activeVirtualToolIds.clear();
        }
        List<String> errors = new ArrayList<>();
        String exitDetail = reason != null
                && reason.matches("(exitCode=-?[0-9]{1,10}|(upstream|client)_frame_exceeded_limit=[0-9]{1,10})")
                ? " (" + reason + ")" : "";
        for (PendingClientCall pending : drained) {
            long ms = (System.nanoTime() - pending.startedNanos()) / 1_000_000L;
            stats.record(sessionId, safeProtocol(), redactor.redactLine(pending.toolName()), "UPSTREAM_EXITED_PENDING",
                    0, 0, 0, 0, 0, ms);
            errors.add(errorJson(
                    pending.idNode(),
                    -32099,
                    "Upstream process exited unexpectedly" + exitDetail
                            + "; execution outcome is unknown and the request was NOT automatically retried"
            ));
        }
        return errors;
    }

    /**
     * Unified egress inspection gate for all server->client JSON-RPC objects.
     * In strictMode, recursively redacts every textual node AND object key in the entire envelope.
     */
    private Action finalizeClientEgress(ObjectNode envelope, String originalRawJson, boolean mutated) {
        boolean modified = false;
        int redactions = 0;
        if (config.strictMode()) {
            RedactionEngine.JsonRedactionResult res = redactor.redactJsonTreeDetailed(envelope);
            redactions = res.redactionCount();
            modified = res.modified();
        }
        if (mutated || modified || redactions > 0 || originalRawJson == null) {
            return Action.toClient(toJson(envelope));
        }
        return Action.toClient(originalRawJson);
    }

    private Action finalizeNonObjectEgress(JsonNode root, String originalRawJson) {
        if (!config.strictMode()) {
            return Action.toClient(originalRawJson);
        }
        if (root.isTextual()) {
            String raw = root.asText();
            RedactionEngine.RedactionResult res = redactor.redactText(raw);
            if (res.redactionCount() > 0 || !res.redactedText().equals(raw)) {
                return Action.toClient(toJson(TextNode.valueOf(res.redactedText())));
            }
            return Action.toClient(originalRawJson);
        }
        RedactionEngine.JsonRedactionResult res = redactor.redactJsonTreeDetailed(root);
        return (res.modified() || res.redactionCount() > 0) ? Action.toClient(toJson(root)) : Action.toClient(originalRawJson);
    }

    private void detectProtocolFromClientRequest(String method, ObjectNode obj) {
        if ("server/discover".equals(method)) {
            detectedProtocol = PROTOCOL_MODERN;
            return;
        }
        if ("initialize".equals(method)) {
            JsonNode params = obj.get("params");
            if (params != null && params.has("protocolVersion") && params.get("protocolVersion").isTextual()) {
                detectedProtocol = params.get("protocolVersion").asText();
            } else {
                detectedProtocol = PROTOCOL_CLASSIC;
            }
            return;
        }
        // Modern 2026-07-28 per-request version declaration in _meta or protocolVersion
        if (obj.has("protocolVersion") && obj.get("protocolVersion").isTextual()) {
            detectedProtocol = obj.get("protocolVersion").asText();
        } else if (obj.has("params") && obj.get("params").has("_meta")) {
            JsonNode pv = obj.get("params").get("_meta").get("protocolVersion");
            if (pv != null && pv.isTextual()) {
                detectedProtocol = pv.asText();
            }
        }
    }

    private Action handleToolsListResponse(ObjectNode envelope, ObjectNode resultObj, PendingClientCall pending) {
        JsonNode toolsNode = resultObj.get("tools");
        if (toolsNode instanceof ArrayNode toolsArr) {
            String nextCursor = (resultObj.has("nextCursor") && resultObj.get("nextCursor").isTextual()
                    && !resultObj.get("nextCursor").asText().isEmpty())
                    ? resultObj.get("nextCursor").asText() : null;
            boolean hasMorePages = nextCursor != null;

            synchronized (catalogLock) {
                long currentGen = catalogGeneration.get();
                PaginationChain chain = pending.boundPaginationChain();
                if (pending.listRequestCursor() != null
                        && inFlightCursorOwners.get(pending.listRequestCursor()) == chain) {
                    inFlightCursorOwners.remove(pending.listRequestCursor());
                }
                if (pending.catalogGeneration() == currentGen
                        && chain != null
                        && chain.generation == currentGen
                        && !chain.invalidated) {
                    for (JsonNode tool : toolsArr) {
                        if (tool.isObject() && tool.has("name") && tool.get("name").isTextual()) {
                            String name = tool.get("name").asText();
                            boolean hasOutputSchema = tool.has("outputSchema") && !tool.get("outputSchema").isNull();
                            chain.tools.put(name, new ToolMeta(name, hasOutputSchema));
                            chain.upstreamNames.add(name);
                        }
                    }

                    if (hasMorePages) {
                        if (paginationCapacityExhausted
                                || ambiguousCursors.contains(nextCursor)
                                || activePaginationChains.containsKey(nextCursor)
                                || inFlightCursorOwners.containsKey(nextCursor)) {
                            // Cursor ambiguity across active/in-flight/evicted chains -> conservatively invalidate all
                            chain.invalidated = true;
                            PaginationChain existingActive = activePaginationChains.remove(nextCursor);
                            if (existingActive != null) {
                                existingActive.invalidated = true;
                            }
                            PaginationChain existingInFlight = inFlightCursorOwners.get(nextCursor);
                            if (existingInFlight != null) {
                                existingInFlight.invalidated = true;
                            }
                            if (ambiguousCursors.size() < maxActivePaginationChains * 4) {
                                ambiguousCursors.add(nextCursor);
                            } else {
                                paginationCapacityExhausted = true;
                            }
                        } else {
                            // Conservative capacity reclamation: invalidate all evicted chains and preserve their
                            // cursors as ambiguous so evicted cursors can never be hijacked to publish mixed catalogs.
                            if (activePaginationChains.size() >= maxActivePaginationChains) {
                                for (Map.Entry<String, PaginationChain> evicted : activePaginationChains.entrySet()) {
                                    evicted.getValue().invalidated = true;
                                    if (ambiguousCursors.size() < maxActivePaginationChains * 4) {
                                        ambiguousCursors.add(evicted.getKey());
                                    } else {
                                        paginationCapacityExhausted = true;
                                    }
                                }
                                activePaginationChains.clear();
                            }
                            if (paginationCapacityExhausted) {
                                chain.invalidated = true;
                                for (PaginationChain inFlight : inFlightCursorOwners.values()) {
                                    if (inFlight != null) {
                                        inFlight.invalidated = true;
                                    }
                                }
                            } else {
                                activePaginationChains.put(nextCursor, chain);
                            }
                        }
                    } else {
                        boolean singlePageCleanRefresh = (pending.listRequestCursor() == null);
                        if (singlePageCleanRefresh || !paginationCapacityExhausted) {
                            if (singlePageCleanRefresh && paginationCapacityExhausted) {
                                // Establish a brand-new safe catalog generation when recovering from saturation so
                                // zero earlier in-flight discoveries or calls from the saturated generation can mix.
                                catalogGeneration.incrementAndGet();
                                for (PaginationChain c : activePaginationChains.values()) {
                                    if (c != null) {
                                        c.invalidated = true;
                                    }
                                }
                                for (PaginationChain c : inFlightCursorOwners.values()) {
                                    if (c != null) {
                                        c.invalidated = true;
                                    }
                                }
                                activePaginationChains.clear();
                                inFlightCursorOwners.clear();
                                ambiguousCursors.clear();
                                paginationCapacityExhausted = false;
                            }
                            // Atomically publish ONLY a verified, non-invalidated complete send-time-bound chain
                            knownTools.clear();
                            knownTools.putAll(chain.tools);
                            observedUpstreamToolNames.clear();
                            observedUpstreamToolNames.addAll(chain.upstreamNames);
                            resolveVirtualToolCollision();
                        }
                    }
                }
                // Inject virtual tools ONLY on the final page (when nextCursor is absent/null)
                if (!hasMorePages) {
                    toolsArr.add(buildReadChunkSchema());
                    toolsArr.add(buildSearchSchema());
                }
            }
        } else {
            // Malformed or missing tools array -> release in-flight cursor ownership cleanly
            releaseInFlightPaginationChain(pending, true);
        }
        return finalizeClientEgress(envelope, null, true);
    }

    private void resolveVirtualToolCollision() {
        String basePrefix = config.virtualToolPrefix();
        String candidateRead = basePrefix + "read_chunk";
        String candidateSearch = basePrefix + "search_output";
        int attempt = 1;
        while (observedUpstreamToolNames.contains(candidateRead) || observedUpstreamToolNames.contains(candidateSearch)) {
            String altPrefix = "mcp_shield_v" + attempt + "_";
            candidateRead = altPrefix + "read_chunk";
            candidateSearch = altPrefix + "search_output";
            attempt++;
        }
        this.readChunkToolName = candidateRead;
        this.searchToolName = candidateSearch;
    }

    private String handleToolCallResponse(ObjectNode envelope, ObjectNode resultObj, PendingClientCall pending) {
        long latencyMs = (System.nanoTime() - pending.startedNanos()) / 1_000_000L;
        String toolName = pending.toolName();
        String safeToolName = redactor.redactLine(toolName);

        // Always scrub _meta on egress
        int metaRedactions = 0;
        if (resultObj.has("_meta")) {
            metaRedactions += redactor.redactJsonTree(resultObj.get("_meta"));
        }
        if (envelope.has("_meta")) {
            metaRedactions += redactor.redactJsonTree(envelope.get("_meta"));
        }

        // Modern non-completed states (e.g. input_required / elicitation): never compress!
        if (isNonCompletedModernResult(resultObj)) {
            int r = metaRedactions + (config.strictMode() ? redactor.redactJsonTree(envelope) : 0);
            stats.record(sessionId, safeProtocol(), safeToolName, "PASSTHROUGH_NON_COMPLETED",
                    0, 0, 0, 0, r, latencyMs);
            return toJson(envelope);
        }

        // Check strict compressibility contract bound to send-time contract AND current generation
        String contractViolation = checkCompressibilityContract(pending, resultObj);
        if (contractViolation != null) {
            if (config.strictMode() && config.failClosedOnUnsupportedContent()
                    && config.isCompressionAllowed(toolName)
                    && !"TOOL_NOT_IN_COMPRESS_ALLOWLIST".equals(contractViolation)
                    && !"TOOL_DECLARATION_UNOBSERVED".equals(contractViolation)
                    && !"CATALOG_GENERATION_MISMATCH".equals(contractViolation)) {
                stats.record(sessionId, safeProtocol(), safeToolName, "STRICT_REJECT_" + contractViolation,
                        0, 0, 0, 0, metaRedactions, latencyMs);
                return errorJson(envelope.get("id"), -32010,
                        "Strict mode rejected unsupported content contract (" + contractViolation + ")");
            }
            int bodyRedactions = config.strictMode() ? redactor.redactJsonTree(envelope) : 0;
            stats.record(sessionId, safeProtocol(), safeToolName, "PASSTHROUGH_" + contractViolation,
                    0, 0, 0, 0, metaRedactions + bodyRedactions, latencyMs);
            return toJson(envelope);
        }

        // Eligible single plain-text result!
        ArrayNode contentArr = (ArrayNode) resultObj.get("content");
        ObjectNode textItem = (ObjectNode) contentArr.get(0);
        String originalText = textItem.get("text").asText();
        int rawBytes = originalText.getBytes(StandardCharsets.UTF_8).length;

        // STRICT ORDER: Redact FIRST before threshold check (in strictMode) and BEFORE caching/indexing
        RedactionEngine.RedactionResult redacted = redactor.redactLogText(originalText);
        String scrubbedText = redacted.redactedText();
        int totalRedactions = metaRedactions + redacted.redactionCount();
        int scrubbedBytes = scrubbedText.getBytes(StandardCharsets.UTF_8).length;

        if (scrubbedBytes <= config.thresholdBytes()) {
            // Below threshold: always emit the unified display-clean redacted text when modified or in strictMode.
            if (config.strictMode() || redacted.redactionCount() > 0 || !scrubbedText.equals(originalText)) {
                textItem.set("text", TextNode.valueOf(scrubbedText));
            }
            if (config.strictMode()) {
                totalRedactions += redactor.redactJsonTree(envelope);
            }
            int tok = StatsLogger.estimateTokens(scrubbedText);
            stats.record(sessionId, safeProtocol(), safeToolName, "PASSTHROUGH_BELOW_THRESHOLD",
                    rawBytes, scrubbedBytes, tok, tok, totalRedactions, latencyMs);
            return toJson(envelope);
        }

        // Above threshold: store ALREADY-REDACTED text (rejecting oversized without evicting existing entries)
        EvidenceStore.StoreResult storeResult = store.storeRedacted(sessionId, upstreamId, toolName, scrubbedText);
        String handleId = storeResult.status() == EvidenceStore.Status.OK ? storeResult.handleId() : null;
        int effectiveSummaryBudget = scrubbedBytes >= 2048
                ? Math.min(config.maxSummaryBytes(), scrubbedBytes - 1)
                : config.maxSummaryBytes();
        JvmLogCompressor.CompressionOutput compressed = compressor.compress(
                scrubbedText, handleId, totalRedactions, readChunkToolName, searchToolName, effectiveSummaryBudget
        );
        String summary = compressed.summaryText();
        textItem.set("text", TextNode.valueOf(summary));
        if (config.strictMode()) {
            totalRedactions += redactor.redactJsonTree(envelope);
        }

        String finalSummary = textItem.path("text").asText();
        int outBytes = finalSummary.getBytes(StandardCharsets.UTF_8).length;
        String actionLabel = handleId != null ? "COMPRESSED" : "COMPRESSED_OVER_CAPACITY";
        stats.record(sessionId, safeProtocol(), safeToolName, actionLabel,
                rawBytes, outBytes,
                StatsLogger.estimateTokens(scrubbedText),
                StatsLogger.estimateTokens(finalSummary),
                totalRedactions, latencyMs);
        return toJson(envelope);
    }

    /**
     * Returns null if eligible for compression, or a machine-readable reason code otherwise.
     * Binds compressibility to BOTH the send-time observed contract AND generation consistency.
     */
    private String checkCompressibilityContract(PendingClientCall pending, ObjectNode resultObj) {
        String toolName = pending.toolName();
        if (!config.isCompressionAllowed(toolName)) {
            return "TOOL_NOT_IN_COMPRESS_ALLOWLIST";
        }
        ToolMeta sendMeta = pending.sendTimeToolMeta();
        if (sendMeta == null) {
            return "TOOL_DECLARATION_UNOBSERVED";
        }
        if (sendMeta.hasOutputSchema()) {
            return "DECLARED_OUTPUT_SCHEMA";
        }
        ToolMeta currentMeta;
        long currentGen;
        synchronized (catalogLock) {
            currentGen = catalogGeneration.get();
            currentMeta = knownTools.get(toolName);
        }
        if (pending.catalogGeneration() != currentGen || currentMeta == null || !currentMeta.equals(sendMeta)) {
            return "CATALOG_GENERATION_MISMATCH";
        }
        if (resultObj.has("isError") && resultObj.get("isError").asBoolean(false)) {
            return "IS_ERROR_RESULT";
        }
        if (resultObj.has("structuredContent") && !resultObj.get("structuredContent").isNull()) {
            return "HAS_STRUCTURED_CONTENT";
        }
        // Reject uninterpretable / unknown top-level metadata fields on resultObj
        Iterator<String> resultKeys = resultObj.fieldNames();
        while (resultKeys.hasNext()) {
            String key = resultKeys.next();
            if (!ALLOWED_COMPRESSIBLE_RESULT_KEYS.contains(key)) {
                return "RESULT_HAS_EXTRA_METADATA";
            }
        }
        JsonNode content = resultObj.get("content");
        if (!(content instanceof ArrayNode arr) || arr.size() != 1) {
            return "NOT_SINGLE_CONTENT_ITEM";
        }
        JsonNode item = arr.get(0);
        if (!(item instanceof ObjectNode itemObj)) {
            return "CONTENT_ITEM_NOT_OBJECT";
        }
        if (!itemObj.has("type") || !"text".equals(itemObj.get("type").asText()) || !itemObj.has("text") || !itemObj.get("text").isTextual()) {
            return "NOT_PLAIN_TEXT";
        }
        // Reject single text block that carries extra metadata (annotations, _meta, or unknown fields)
        Set<String> keys = new LinkedHashSet<>();
        Iterator<String> fieldNames = itemObj.fieldNames();
        while (fieldNames.hasNext()) {
            keys.add(fieldNames.next());
        }
        if (keys.size() != 2 || !keys.contains("type") || !keys.contains("text")) {
            return "TEXT_ITEM_HAS_EXTRA_METADATA";
        }
        return null;
    }

    private boolean isNonCompletedModernResult(ObjectNode resultObj) {
        if (resultObj.has("status") && resultObj.get("status").isTextual()) {
            String st = resultObj.get("status").asText();
            if (!"completed".equalsIgnoreCase(st)) {
                return true;
            }
        }
        return resultObj.has("elicitation") || resultObj.has("inputRequired");
    }

    // Saturate before narrowing so the store clamps oversized integers in the right direction.
    private static int saturatedInt(JsonNode args, String field, int fallback) {
        JsonNode value = args == null ? null : args.get(field);
        if (value == null) return fallback;
        if (value.isIntegralNumber() && !value.canConvertToInt()) {
            return value.bigIntegerValue().signum() < 0 ? Integer.MIN_VALUE : Integer.MAX_VALUE;
        }
        return value.asInt(fallback);
    }

    private String handleVirtualReadChunk(JsonNode idNode, JsonNode params, String boundToolName) {
        long start = System.nanoTime();
        JsonNode args = params != null ? params.get("arguments") : null;
        String handleId = args != null && args.has("handle_id") ? args.get("handle_id").asText("") : "";
        int startLine = saturatedInt(args, "start_line", 1);
        int limit = saturatedInt(args, "limit", 60);

        EvidenceStore.ReadResult res = store.readChunk(sessionId, upstreamId, handleId, startLine, limit);
        long ms = (System.nanoTime() - start) / 1_000_000L;
        if (res.status() != EvidenceStore.Status.OK) {
            stats.record(sessionId, safeProtocol(), redactor.redactLine(boundToolName), "READ_DENIED_" + res.status().name(),
                    0, 0, 0, 0, 0, ms);
            return toolTextResponse(idNode, redactor.redactText("[" + res.status().name() + "] " + res.message()).redactedText(), true);
        }
        String body = "[EVIDENCE CHUNK handle=" + handleId + " lines=L" + res.startLine() + "-L" + res.endLine()
                + " of " + res.totalLines() + "]\n" + res.content();
        // Defense-in-depth egress check on virtual tool output
        RedactionEngine.RedactionResult checked = redactor.redactText(body);
        int outBytes = checked.redactedText().getBytes(StandardCharsets.UTF_8).length;
        stats.record(sessionId, safeProtocol(), redactor.redactLine(boundToolName), "VIRTUAL_READ_CHUNK",
                outBytes, outBytes,
                StatsLogger.estimateTokens(checked.redactedText()),
                StatsLogger.estimateTokens(checked.redactedText()),
                checked.redactionCount(), ms);
        return toolTextResponse(idNode, checked.redactedText(), false);
    }

    private String handleVirtualSearch(JsonNode idNode, JsonNode params, String boundToolName) {
        long start = System.nanoTime();
        JsonNode args = params != null ? params.get("arguments") : null;
        String handleId = args != null && args.has("handle_id") ? args.get("handle_id").asText("") : "";
        String query = args != null && args.has("query") ? args.get("query").asText("") : "";
        boolean regex = args != null && args.has("regex") && args.get("regex").asBoolean(false);
        int contextLines = saturatedInt(args, "context_lines", 2);
        int maxMatches = saturatedInt(args, "max_matches", 15);

        EvidenceStore.SearchResult res = store.search(sessionId, upstreamId, handleId, query, regex, contextLines, maxMatches);
        long ms = (System.nanoTime() - start) / 1_000_000L;
        if (res.status() != EvidenceStore.Status.OK) {
            stats.record(sessionId, safeProtocol(), redactor.redactLine(boundToolName), "SEARCH_DENIED_" + res.status().name(),
                    0, 0, 0, 0, 0, ms);
            return toolTextResponse(idNode, redactor.redactText("[" + res.status().name() + "] " + res.message()).redactedText(), true);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("[EVIDENCE SEARCH handle=").append(handleId)
                .append(" total_matches=").append(res.totalMatches())
                .append(" returned=").append(res.matches().size()).append("]\n");
        for (EvidenceStore.SearchMatch m : res.matches()) {
            sb.append("--- Match at L").append(m.lineNumber()).append(" ---\n")
                    .append(m.snippet()).append('\n');
        }
        RedactionEngine.RedactionResult checked = redactor.redactText(sb.toString());
        int outBytes = checked.redactedText().getBytes(StandardCharsets.UTF_8).length;
        stats.record(sessionId, safeProtocol(), redactor.redactLine(boundToolName), "VIRTUAL_SEARCH",
                outBytes, outBytes,
                StatsLogger.estimateTokens(checked.redactedText()),
                StatsLogger.estimateTokens(checked.redactedText()),
                checked.redactionCount(), ms);
        return toolTextResponse(idNode, checked.redactedText(), false);
    }

    private ObjectNode buildReadChunkSchema() {
        ObjectNode tool = mapper.createObjectNode();
        tool.put("name", readChunkToolName);
        tool.put("description", "Read exact 1-indexed redacted lines from a cached MCP Shield evidence handle without re-running the upstream tool.");
        ObjectNode schema = tool.putObject("inputSchema");
        schema.put("type", "object");
        ObjectNode props = schema.putObject("properties");
        props.putObject("handle_id").put("type", "string");
        props.putObject("start_line").put("type", "integer").put("minimum", 1).put("default", 1);
        props.putObject("limit").put("type", "integer").put("minimum", 1).put("maximum", 200).put("default", 60);
        ArrayNode req = schema.putArray("required");
        req.add("handle_id");
        return tool;
    }

    private ObjectNode buildSearchSchema() {
        ObjectNode tool = mapper.createObjectNode();
        tool.put("name", searchToolName);
        tool.put("description", "Search redacted evidence by keyword or regex and return matching excerpts with exact original line numbers.");
        ObjectNode schema = tool.putObject("inputSchema");
        schema.put("type", "object");
        ObjectNode props = schema.putObject("properties");
        props.putObject("handle_id").put("type", "string");
        props.putObject("query").put("type", "string");
        props.putObject("regex").put("type", "boolean").put("default", false);
        props.putObject("context_lines").put("type", "integer").put("minimum", 0).put("maximum", 5).put("default", 2);
        props.putObject("max_matches").put("type", "integer").put("minimum", 1).put("maximum", 50).put("default", 15);
        ArrayNode req = schema.putArray("required");
        req.add("handle_id");
        req.add("query");
        return tool;
    }

    private String toolTextResponse(JsonNode idNode, String text, boolean isError) {
        ObjectNode env = mapper.createObjectNode();
        env.put("jsonrpc", "2.0");
        env.set("id", idNode);
        ObjectNode result = env.putObject("result");
        ArrayNode content = result.putArray("content");
        ObjectNode item = content.addObject();
        item.put("type", "text");
        item.put("text", text);
        if (isError) {
            result.put("isError", true);
        }
        return toJson(env);
    }

    private String errorJson(JsonNode idNode, int code, String message) {
        ObjectNode env = mapper.createObjectNode();
        env.put("jsonrpc", "2.0");
        if (idNode != null) {
            env.set("id", idNode);
        } else {
            env.putNull("id");
        }
        ObjectNode err = env.putObject("error");
        err.put("code", code);
        err.put("message", redactor.redactLine(message));
        return toJson(env);
    }

    private static boolean isValidRequestId(JsonNode idNode) {
        return idNode != null && (idNode.isTextual() || idNode.isNumber());
    }

    private String idKey(JsonNode idNode) {
        return idNode.isTextual() ? "s:" + idNode.asText() : "n:" + idNode.asText();
    }

    private String toJson(JsonNode node) {
        try {
            return mapper.writeValueAsString(node);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to serialize JSON-RPC envelope", e);
        }
    }

    public List<String> pendingClientIds() {
        return new ArrayList<>(clientPending.keySet());
    }

    int activePaginationChainCount() {
        synchronized (catalogLock) {
            return activePaginationChains.size();
        }
    }

    int inFlightCursorOwnerCount() {
        synchronized (catalogLock) {
            return inFlightCursorOwners.size();
        }
    }
}
