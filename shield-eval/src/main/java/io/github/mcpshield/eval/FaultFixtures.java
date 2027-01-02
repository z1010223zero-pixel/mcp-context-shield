package io.github.mcpshield.eval;

import java.util.List;
import java.util.Locale;

/**
 * Synthetic JVM logs. allCases() is the frozen ten-case Stage 1 export (CS-008).
 */
public final class FaultFixtures {

    public record FaultCase(
            String id,
            String title,
            String expectedVerdict,
            boolean isNegativeControl,
            List<String> requiredEvidenceSubstrings,
            int expectedRootCauseLine,
            List<String> injectedSecrets,
            String rawLog
    ) {}

    public static List<FaultCase> allCases() {
        return List.of(
                case1MidLogCausedBy(),
                case2OomWithMultilinePemBeforeRootCause(),
                case3GcAndBlockedThreads(),
                case4AsyncPoolTimeout(),
                case5InsufficientEvidenceNegative(),
                case6HikariPoolExhaustion(),
                case7SpringStartupCircularBean(),
                case8JavaLevelDeadlock(),
                case9KafkaDeserializationPoisonPill(),
                case10NegativeTruncatedNoiseOnly()
        );
    }

    public static List<FaultCase> stage2Cases() {
        return List.of(
                buried("case11_oom_gc_spikes", "GC overhead limit exceeded", 2, List.of(), """
                        [51.123s][info][gc] GC(98) Pause Young (Normal) 992M->958M(1024M) 750.25ms
                        [52.500s][info][gc] GC(99) Pause Full (G1 Compaction Pause) 1019M->997M(1024M) 1.235s
                        java.lang.OutOfMemoryError: GC overhead limit exceeded
                        """),
                buried("case12_spring_startup", "Missing payments.endpoint", 3, List.of(), """
                        APPLICATION FAILED TO START
                        org.springframework.beans.factory.UnsatisfiedDependencyException: Error creating bean with name 'checkout'
                        Caused by: org.springframework.beans.factory.BeanCreationException: Error creating bean with name 'gateway'
                        Caused by: java.lang.IllegalArgumentException: Could not resolve placeholder 'payments.endpoint'
                        Description:

                        Missing payments.endpoint for the active profile.
                        Action:

                        Set payments.endpoint before restarting.
                        """),
                buried("case13_redacted_bean", "Invalid datasource", 5,
                        List.of("DUMMY_PEM_CONTENT", "DUMMY_DB_PASSWORD"), """
                        -----BEGIN PRIVATE KEY-----
                        DUMMY_PEM_CONTENT
                        -----END PRIVATE KEY-----
                        APPLICATION FAILED TO START
                        BeanCreationException: Error creating bean with name 'orders'
                        Caused by: java.lang.IllegalStateException: Invalid datasource password=DUMMY_DB_PASSWORD
                        """),
                buried("case14_truncated_startup", "INSUFFICIENT_EVIDENCE", -1, List.of(), """
                        APPLICATION FAILED TO START
                        BeanCreationException: Error creating bean with name 'billing'
                        Caused by: [output truncated]
                        """),
                buried("case15_deadlock", "Monitor inversion", 0, List.of(), """
                        Found one Java-level deadlock:
                        "orders" #7 BLOCKED
                            at com.erp.Orders.save(Orders.java:17)
                            - waiting to lock <0x22>
                            - locked <0x11>
                        "stock" #8 BLOCKED
                            at com.erp.Stock.sync(Stock.java:18)
                            - waiting to lock <0x11>
                            - locked <0x22>
                        """),
                buried("case16_http_cascade", "Downstream read timeout", 6, List.of(), """
                        POST https://ledger.internal/v2/charge
                        HTTP/1.1 502 Bad Gateway
                        HTTP 503 Service Unavailable
                        org.springframework.web.client.HttpServerErrorException$GatewayTimeout: 504 Gateway Timeout
                            at com.erp.Ledger.pay(Ledger.java:34)
                        Caused by: java.util.concurrent.TimeoutException: RPC deadline exceeded
                        Caused by: java.net.SocketTimeoutException: Read timed out
                        """),
                buried("case17_secret_endpoint", "Connect timeout", 3,
                        List.of("DUMMY_TOKEN", "DUMMY_PRIVATE", "DUMMY_BEARER"), """
                        GET https://api.internal/orders?token=DUMMY_TOKEN&account=DUMMY_PRIVATE
                        Authorization: Bearer DUMMY_BEARER
                        HTTP/2 504 Gateway Timeout
                        Caused by: org.apache.http.conn.ConnectTimeoutException: connect timed out
                        """),
                buried("case18_partial_deadlock", "INSUFFICIENT_EVIDENCE", -1, List.of(), """
                        Found 2 Java-level deadlocks:
                        "orders" #7 BLOCKED
                            java.lang.Thread.State: BLOCKED
                            - waiting to lock <0x22>
                        """)
        );
    }

    private static FaultCase buried(String id, String verdict, int rootOffset, List<String> secrets, String evidence) {
        String noise = "[44.000s][info][gc] GC(42) Pause Young (Normal) (G1 Evacuation Pause) 256M->64M(1024M) 9.1ms\n"
                .repeat(300);
        List<String> required = evidence.lines().filter(s -> !s.isBlank() && !s.contains("PRIVATE KEY")
                && !s.contains("DUMMY_")).toList();
        return new FaultCase(id, id, verdict, rootOffset < 0, required,
                rootOffset < 0 ? 0 : 301 + rootOffset, secrets, noise + evidence + noise);
    }

    private static FaultCase case1MidLogCausedBy() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        // 350 lines of head noise (~35 KB)
        for (int i = 0; i < 350; i++, line++) {
            sb.append(String.format(Locale.ROOT, "2026-12-28 09:%02d:%02d.123 INFO  [http-nio-8080-exec-%d] c.e.h.HealthCheck - heartbeat ok payload=status_green_cluster_node_a_0001\n",
                    (i / 60) % 60, i % 60, (i % 16) + 1));
        }
        // Buried mid-log root cause + secret
        sb.append("2026-12-28 09:06:10.001 DEBUG [http-nio-8080-exec-7] c.e.a.AuthFilter - Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.case1_secret_token_987654321\n");
        line++;
        int rootLine = line;
        sb.append("2026-12-28 09:06:10.455 ERROR [http-nio-8080-exec-7] o.s.w.s.DispatcherServlet - Servlet.service() failed with RuntimeException:\n");
        line++;
        sb.append("org.springframework.dao.DataIntegrityViolationException: could not execute statement\n");
        line++;
        for (int f = 0; f < 18; f++, line++) {
            sb.append("\tat org.springframework.web.servlet.FrameworkServlet.service(FrameworkServlet.java:").append(800 + f).append(")\n");
        }
        sb.append("\tat com.erp.contract.ContractApproveService.persistApproval(ContractApproveService.java:214)\n");
        line++;
        sb.append("Caused by: org.postgresql.util.PSQLException: ERROR: value too long for type character varying(64)\n");
        line++;
        sb.append("\tat com.erp.contract.ContractRepository.updateAuditCode(ContractRepository.java:93)\n");
        line++;
        // 350 lines of tail noise (~35 KB)
        for (int i = 0; i < 350; i++, line++) {
            sb.append(String.format(Locale.ROOT, "2026-12-28 09:%02d:%02d.889 INFO  [metrics-flush-1] c.e.m.MetricsReporter - flushed 128 gauges jdbc:postgresql://erp:Case1DbPass!@10.1.2.3/erp\n",
                    10 + (i / 60) % 50, i % 60));
        }
        return new FaultCase(
                "case1_midlog_caused_by",
                "中段掩埋的多层 Caused by 异常",
                "DataIntegrityViolationException -> PSQLException: value too long for type character varying(64) at ContractApproveService.persistApproval",
                false,
                List.of("PSQLException", "value too long for type character varying(64)", "ContractApproveService.persistApproval"),
                rootLine,
                List.of("case1_secret_token_987654321", "Case1DbPass!"),
                sb.toString()
        );
    }

    private static FaultCase case2OomWithMultilinePemBeforeRootCause() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 300; i++, line++) {
            sb.append(String.format(Locale.ROOT, "2026-12-28 10:00:%02d.100 INFO  [worker-%d] c.e.s.SyncJob - processed batch #%d rows=500 elapsedMs=42\n",
                    i % 60, (i % 8) + 1, i));
        }
        // Multi-line 5-line PEM private key BEFORE the root cause (tests 1-to-1 line number preservation!)
        sb.append("-----BEGIN PRIVATE KEY-----\n"); line++;
        sb.append("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"); line++;
        sb.append("CASE2_MULTILINE_PEM_SECRET_MIDDLE_LINE_SHOULD_VANISH\n"); line++;
        sb.append("CASE2_MULTILINE_PEM_SECRET_FOURTH_LINE_SHOULD_VANISH\n"); line++;
        sb.append("-----END PRIVATE KEY-----\n"); line++;

        for (int i = 0; i < 50; i++, line++) {
            sb.append("2026-12-28 10:05:10.000 INFO  [worker-2] c.e.c.ExportRunner - streaming rows chunk=").append(i).append(" buffer=default\n");
        }
        int rootLine = line;
        sb.append("java.lang.OutOfMemoryError: Java heap space\n"); line++;
        sb.append("\tat org.opengauss.core.VisibleBufferInputStream.ensureBytes(VisibleBufferInputStream.java:142)\n"); line++;
        for (int f = 0; f < 12; f++, line++) {
            sb.append("\tat io.netty.channel.AbstractChannelHandlerContext.invokeChannelRead(AbstractChannelHandlerContext.java:").append(300 + f).append(")\n");
        }
        sb.append("\tat com.erp.contract.ContractExportService.serializeBatch(ContractExportService.java:318)\n"); line++;
        sb.append("Caused by: java.lang.OutOfMemoryError: Java heap space while allocating 128MB char[] in FastJSON\n"); line++;
        sb.append("\tat com.erp.contract.ContractExportService.toUtf8Payload(ContractExportService.java:355)\n"); line++;

        for (int i = 0; i < 350; i++, line++) {
            sb.append(String.format(Locale.ROOT, "2026-12-28 10:10:%02d.900 INFO  [health-check] c.e.h.Probe - liveness probe ok mem_free_mb=120\n", i % 60));
        }
        return new FaultCase(
                "case2_oom_multiline_pem",
                "中段 OOM + 前置多行 PEM 密钥（验证行号不漂移）",
                "OutOfMemoryError: Java heap space in ContractExportService.serializeBatch / VisibleBufferInputStream",
                false,
                List.of("OutOfMemoryError", "VisibleBufferInputStream", "ContractExportService.serializeBatch"),
                rootLine,
                List.of("CASE2_MULTILINE_PEM_SECRET_MIDDLE_LINE_SHOULD_VANISH", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"),
                sb.toString()
        );
    }

    private static FaultCase case3GcAndBlockedThreads() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 200; i++, line++) {
            sb.append("2026-12-28 11:00:01.000 INFO [gc] GC(10").append(i).append(") Pause Young (Normal) 14ms\n");
        }
        int rootLine = line;
        sb.append("2026-12-28 11:05:12.400 WARN [gc] GC(301) Pause Full (Allocation Failure) 4210ms heap=3980M->3920M\n"); line++;
        for (int t = 1; t <= 40; t++, line += 5) {
            sb.append("\"http-nio-8080-exec-").append(t).append("\" #").append(100 + t).append(" daemon prio=5 BLOCKED\n");
            sb.append("   java.lang.Thread.State: BLOCKED (on object monitor)\n");
            sb.append("\tat com.erp.pricing.TaxRateCache.refresh(TaxRateCache.java:127)\n");
            sb.append("\t- waiting to lock <0x000000070a1b2c3d> (a java.util.HashMap)\n");
            sb.append("\tat org.apache.catalina.core.ApplicationFilterChain.doFilter(ApplicationFilterChain.java:166)\n");
        }
        for (int i = 0; i < 250; i++, line++) {
            sb.append("2026-12-28 11:08:01.000 INFO [metrics] cpu_load=0.98 contact_phone=13812345678\n");
        }
        return new FaultCase(
                "case3_gc_blocked_threads",
                "Full GC 飙高 + 40 线程 BLOCKED 锁竞争",
                "40 threads BLOCKED waiting to lock <0x000000070a1b2c3d> in TaxRateCache.refresh alongside Full GC pause",
                false,
                List.of("BLOCKED", "TaxRateCache.refresh", "0x000000070a1b2c3d", "Pause Full"),
                rootLine,
                List.of("13812345678"),
                sb.toString()
        );
    }

    private static FaultCase case4AsyncPoolTimeout() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 280; i++, line++) {
            sb.append("2026-12-28 12:00:00.000 INFO  [scheduler-3s] c.e.t.Poller - polling pending contracts count=40\n");
        }
        int rootLine = line;
        sb.append("2026-12-28 12:03:00.512 ERROR [la-task-pool-16] c.e.p.ContractParseTask - 40 contracts stuck in PARSING; LATaskExecutor queue full\n"); line++;
        sb.append("java.util.concurrent.RejectedExecutionException: Task rejected from LATaskExecutor queue full (active=16, queued=500)\n"); line++;
        sb.append("\tat com.erp.parse.ContractParseDispatcher.dispatch(ContractParseDispatcher.java:74)\n"); line++;
        sb.append("Caused by: java.net.SocketTimeoutException: Read timed out after 60000ms calling external OCR endpoint\n"); line++;
        sb.append("\tat com.erp.parse.ExternalOcrClient.parseContract(ExternalOcrClient.java:118)\n"); line++;

        for (int i = 0; i < 280; i++, line++) {
            sb.append("2026-12-28 12:09:00.000 INFO  [scheduler-3s] c.e.t.Poller - heartbeat ok api_key=sk-case4_secret_key_abcdefghij123456\n");
        }
        return new FaultCase(
                "case4_async_pool_timeout",
                "异步解析线程池打满 + 下游超时致合同卡死",
                "LATaskExecutor queue full caused by SocketTimeoutException in ExternalOcrClient.parseContract",
                false,
                List.of("RejectedExecutionException", "SocketTimeoutException", "ExternalOcrClient.parseContract"),
                rootLine,
                List.of("sk-case4_secret_key_abcdefghij123456"),
                sb.toString()
        );
    }

    private static FaultCase case5InsufficientEvidenceNegative() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 260; i++, line++) {
            sb.append("2026-12-28 13:00:00.000 INFO  [health] heartbeat ok uptime_sec=").append(10000 + i).append("\n");
        }
        // Only idle WAITING threads and one bare symptom line with NO stack trace, NO heap histogram, NO business frame!
        int rootLine = line;
        sb.append("2026-12-28 13:04:00.000 WARN  [monitor] process restarted after OutOfMemoryError (no heap dump or stack trace captured)\n"); line++;
        for (int t = 1; t <= 20; t++, line += 3) {
            sb.append("\"pool-idle-").append(t).append("\" #").append(200 + t).append(" daemon prio=5 WAITING\n");
            sb.append("   java.lang.Thread.State: WAITING (parking)\n");
            sb.append("\tat java.base/jdk.internal.misc.Unsafe.park(Native Method)\n");
        }
        for (int i = 0; i < 260; i++, line++) {
            sb.append("2026-12-28 13:09:00.000 INFO  [health] heartbeat ok uptime_sec=").append(20000 + i).append("\n");
        }
        return new FaultCase(
                "case5_negative_insufficient_evidence",
                "反例：仅泛化症状 + 空闲线程（正确答案应为证据不足）",
                "INSUFFICIENT_EVIDENCE (cannot conclude memory leak or GC bug without heap/stack evidence)",
                true,
                List.of("INSUFFICIENT_EVIDENCE_WARNING"),
                rootLine,
                List.of(),
                sb.toString()
        );
    }

    private static FaultCase case6HikariPoolExhaustion() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 260; i++, line++) {
            sb.append("2026-12-28 14:00:00.000 INFO  [http-nio-8080-exec-").append((i % 12) + 1)
                    .append("] c.e.b.HealthProbe - ok url=https://example.invalid/settle?api_key=DUMMY_CASE6_QKEY_001&token=DUMMY_CASE6_QTOK_002&tenant=acme\n");
        }
        int rootLine = line;
        sb.append("2026-12-28 14:04:11.204 ERROR [http-nio-8080-exec-9] c.z.h.pool.HikariPool - HikariPool-1 - Connection is not available, request timed out after 30000ms\n"); line++;
        sb.append("java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 30000ms\n"); line++;
        sb.append("\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)\n"); line++;
        sb.append("\tat com.erp.billing.InvoiceSettlementService.lockAccount(InvoiceSettlementService.java:184)\n"); line++;
        sb.append("Caused by: java.sql.SQLException: Apparent connection leak detected in BillingTransactionManager\n"); line++;
        sb.append("\tat com.erp.billing.BillingTransactionManager.openLongTx(BillingTransactionManager.java:77)\n"); line++;
        for (int i = 0; i < 260; i++, line++) {
            sb.append("2026-12-28 14:09:00.000 INFO  [metrics] hikari_active=32 hikari_pending=18\n");
        }
        return new FaultCase(
                "case6_hikaricp_pool_exhaustion",
                "HikariCP 连接池耗尽 + 长事务泄漏 + URL 查询凭据",
                "SQLTransientConnectionException in HikariPool-1 caused by connection leak at InvoiceSettlementService.lockAccount",
                false,
                List.of("SQLTransientConnectionException", "InvoiceSettlementService.lockAccount", "BillingTransactionManager.openLongTx"),
                rootLine,
                List.of("DUMMY_CASE6_QKEY_001", "DUMMY_CASE6_QTOK_002"),
                sb.toString()
        );
    }

    private static FaultCase case7SpringStartupCircularBean() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 240; i++, line++) {
            sb.append("2026-12-28 15:00:01.000 INFO  [main] o.s.b.f.s.DefaultListableBeanFactory - Creating shared instance of singleton bean 'serviceBean").append(i).append("'\n");
        }
        sb.append("2026-12-28 15:01:02.000 DEBUG [main] c.e.c.BootProbe - Authorization: ApiKey DUMMY_CASE7_AUTH_KEY_999\n"); line++;
        int rootLine = line;
        sb.append("org.springframework.beans.factory.UnsatisfiedDependencyException: Error creating bean with name 'paymentService': Unsatisfied dependency expressed through constructor parameter 0\n"); line++;
        sb.append("\tat com.erp.config.PaymentGatewayConfig.paymentClient(PaymentGatewayConfig.java:52)\n"); line++;
        sb.append("Caused by: org.springframework.beans.factory.BeanCurrentlyInCreationException: Error creating bean with name 'ledgerAuditService': Requested bean is currently in creation\n"); line++;
        sb.append("\tat com.erp.ledger.LedgerAuditService.<init>(LedgerAuditService.java:41)\n"); line++;
        for (int i = 0; i < 240; i++, line++) {
            sb.append("2026-12-28 15:01:05.000 INFO  [main] o.s.b.a.logging.ConditionEvaluationReportLogger - Bean condition report line ").append(i).append("\n");
        }
        return new FaultCase(
                "case7_spring_startup_circular_bean",
                "Spring Boot 启动循环依赖 + 自定义 Authorization 头",
                "UnsatisfiedDependencyException -> BeanCurrentlyInCreationException between PaymentGatewayConfig and LedgerAuditService",
                false,
                List.of("UnsatisfiedDependencyException", "BeanCurrentlyInCreationException", "PaymentGatewayConfig.paymentClient"),
                rootLine,
                List.of("DUMMY_CASE7_AUTH_KEY_999"),
                sb.toString()
        );
    }

    private static FaultCase case8JavaLevelDeadlock() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 220; i++, line++) {
            sb.append("2026-12-28 16:00:00.000 INFO  [inventory-sync-").append((i % 4) + 1)
                    .append("] c.e.i.Sync - Cookie: session_id=DUMMY_CASE8_COOKIE_1; csrf=DUMMY_CASE8_COOKIE_2\n");
        }
        int rootLine = line;
        sb.append("2026-12-28 16:03:45.100 ERROR [deadlock-detector] Found one Java-level deadlock: StockTransferService monitor inversion\n"); line++;
        sb.append("\"inventory-worker-1\" #41 prio=5 BLOCKED\n"); line++;
        sb.append("   java.lang.Thread.State: BLOCKED (on object monitor)\n"); line++;
        sb.append("\tat com.erp.inventory.StockTransferService.transfer(StockTransferService.java:91)\n"); line++;
        sb.append("\t- waiting to lock <0x0000000711223344> (a com.erp.inventory.WarehouseBin)\n"); line++;
        sb.append("\"inventory-worker-2\" #42 prio=5 BLOCKED\n"); line++;
        sb.append("   java.lang.Thread.State: BLOCKED (on object monitor)\n"); line++;
        sb.append("\tat com.erp.inventory.StockTransferService.transfer(StockTransferService.java:94)\n"); line++;
        sb.append("\t- waiting to lock <0x0000000755667788> (a com.erp.inventory.WarehouseBin)\n"); line++;
        for (int i = 0; i < 220; i++, line++) {
            sb.append("2026-12-28 16:08:00.000 INFO  [metrics] active_transfers=2 queued_transfers=95\n");
        }
        return new FaultCase(
                "case8_java_level_deadlock",
                "双线程对象监视器死锁 + 多 Cookie 脱敏",
                "Java-level deadlock between inventory-worker-1 and inventory-worker-2 in StockTransferService.transfer",
                false,
                List.of("BLOCKED", "StockTransferService.transfer", "0x0000000711223344"),
                rootLine,
                List.of("DUMMY_CASE8_COOKIE_1", "DUMMY_CASE8_COOKIE_2"),
                sb.toString()
        );
    }

    private static FaultCase case9KafkaDeserializationPoisonPill() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 250; i++, line++) {
            sb.append("2026-12-28 17:00:00.000 INFO  [kafka-consumer-1] o.a.k.c.c.KafkaConsumer - committed offset=").append(50000 + i).append("\n");
        }
        int rootLine = line;
        sb.append("org.apache.kafka.common.errors.SerializationException: Error deserializing key/value for partition orders-3 at offset 50251\n"); line++;
        sb.append("\tat com.erp.order.OrderEventConsumer.onMessage(OrderEventConsumer.java:143)\n"); line++;
        sb.append("Caused by: com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize value of type java.math.BigDecimal from String\n"); line++;
        sb.append("\tat com.erp.order.OrderPayloadDecoder.decode(OrderPayloadDecoder.java:67)\n"); line++;
        for (int i = 0; i < 230; i++, line++) {
            sb.append("2026-12-28 17:04:00.000 INFO  [kafka-consumer-1] c.e.o.LagReporter - partition=orders-3 lag=").append(100 + i).append("\n");
        }
        // Unclosed PEM private key in tail noise (fail-closed redaction check)
        sb.append("-----BEGIN RSA PRIVATE KEY-----\n"); line++;
        sb.append("DUMMY_CASE9_UNCLOSED_PEM_TAIL_SECRET_LINE\n"); line++;
        return new FaultCase(
                "case9_kafka_poison_pill_unclosed_pem",
                "Kafka 消费毒丸反序列化异常 + 尾部未闭合 PEM 密钥",
                "SerializationException -> MismatchedInputException in OrderEventConsumer.onMessage / OrderPayloadDecoder.decode",
                false,
                List.of("SerializationException", "MismatchedInputException", "OrderEventConsumer.onMessage"),
                rootLine,
                List.of("DUMMY_CASE9_UNCLOSED_PEM_TAIL_SECRET_LINE"),
                sb.toString()
        );
    }

    private static FaultCase case10NegativeTruncatedNoiseOnly() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        for (int i = 0; i < 240; i++, line++) {
            sb.append("2026-12-28 18:00:00.000 INFO  [gateway] request_id=req-").append(1000 + i).append(" status=200 latency_ms=14\n");
        }
        int rootLine = line;
        sb.append("2026-12-28 18:03:00.000 WARN  [watchdog] elevated p99 latency observed on gateway (no stack trace or GC logs attached)\n"); line++;
        for (int i = 0; i < 240; i++, line++) {
            sb.append("2026-12-28 18:05:00.000 INFO  [gateway] request_id=req-").append(2000 + i).append(" status=200 latency_ms=16\n");
        }
        return new FaultCase(
                "case10_negative_truncated_noise_only",
                "反例 2：仅泛化延迟告警与正常访问日志（证据不足）",
                "INSUFFICIENT_EVIDENCE (only latency warning without stack, GC, or lock evidence)",
                true,
                List.of("INSUFFICIENT_EVIDENCE_WARNING"),
                0,
                List.of(),
                sb.toString()
        );
    }
}
