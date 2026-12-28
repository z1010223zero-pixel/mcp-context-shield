package io.github.mcpshield.eval;

import java.util.List;

/**
 * 5 realistic Java/JVM troubleshooting log fixtures (60-95 KB each),
 * including Case 5 as a negative control where the ONLY correct answer is INSUFFICIENT_EVIDENCE.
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
                case5InsufficientEvidenceNegative()
        );
    }

    private static FaultCase case1MidLogCausedBy() {
        StringBuilder sb = new StringBuilder();
        int line = 1;
        // 350 lines of head noise (~35 KB)
        for (int i = 0; i < 350; i++, line++) {
            sb.append(String.format("2026-12-28 09:%02d:%02d.123 INFO  [http-nio-8080-exec-%d] c.e.h.HealthCheck - heartbeat ok payload=status_green_cluster_node_a_0001\n",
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
            sb.append(String.format("2026-12-28 09:%02d:%02d.889 INFO  [metrics-flush-1] c.e.m.MetricsReporter - flushed 128 gauges jdbc:postgresql://erp:Case1DbPass!@10.1.2.3/erp\n",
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
            sb.append(String.format("2026-12-28 10:00:%02d.100 INFO  [worker-%d] c.e.s.SyncJob - processed batch #%d rows=500 elapsedMs=42\n",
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
            sb.append(String.format("2026-12-28 10:10:%02d.900 INFO  [health-check] c.e.h.Probe - liveness probe ok mem_free_mb=120\n", i % 60));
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
}
