#!/usr/bin/env python3
"""
Secret-free real-binary Stage 1 head-to-head benchmark & offline smoke harness (CS-008).

Uses the real `ShieldStdioMain` CLI contract (`--config <shield.yaml> --stats-log <stats.jsonl> -- <upstream>`)
and the in-repo `eval/fixture_mcp_server.py` + `FaultFixturesExportMain` dataset.

Hardened invariants:
  - Enforces the exact 10-case canonical manifest (8 positive + 2 negative controls), unique
    case_ids and blind_ids (`sample_01`..`sample_10`), and recomputed dataset SHA-256 verification
    (prevents empty/partial 0/0 false-green passes).
  - Launches proxies in an isolated process group (`start_new_session=True`), enforces per-RPC
    timeouts, verifies exit code 0, and verifies zero lingering descendant processes in the group.
  - Reports avg, p50, and p95 per-case latency alongside token estimates, recall, and leak counts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


ANCHOR_RE = re.compile(r"L(\d+)")
HANDLE_RE = re.compile(r"handle_id:\s*(ev_[a-zA-Z0-9_-]+)")
REDACTED_TOKEN_RE = re.compile(r"\[REDACTED:[A-Z0-9_:]+\]")
PEM_LINE_MARKER_RE = re.compile(r"^\[REDACTED:PRIVATE_KEY(?::LINE_\d+)?\]$")
PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 _-]*PRIVATE KEY-----")
PEM_END_RE = re.compile(r"-----END [A-Z0-9 _-]*PRIVATE KEY-----")


def extract_raw_log(case: dict[str, Any]) -> str:
    raw_log = case.get("raw_log")
    if not isinstance(raw_log, str) or not raw_log:
        raise ValueError(f"Missing or empty raw_log in case {case.get('case_id')}")
    return raw_log


def is_line_in_pem_block(raw_lines: list[str], line_no: int) -> bool:
    in_pem = False
    for idx, line in enumerate(raw_lines, start=1):
        starts = bool(PEM_BEGIN_RE.search(line))
        ends = bool(PEM_END_RE.search(line))
        if starts:
            in_pem = True
        if idx == line_no:
            return in_pem
        if ends:
            in_pem = False
    return False


def verify_chunk_line_matches_source(chunk: str, line_no: int, raw_lines: list[str]) -> bool:
    if line_no < 1 or line_no > len(raw_lines):
        return False
    m = re.search(rf"^L{line_no}: (.*)$", chunk, re.MULTILINE)
    if not m:
        return False
    chunk_line = m.group(1)
    source_line = raw_lines[line_no - 1]
    if chunk_line == source_line:
        return True
    if not REDACTED_TOKEN_RE.search(chunk_line):
        return False
    parts = REDACTED_TOKEN_RE.split(chunk_line)
    # Whole-line redaction marker is ONLY valid for an actual PEM private-key block line
    if all(p == "" for p in parts):
        return bool(PEM_LINE_MARKER_RE.match(chunk_line)) and is_line_in_pem_block(raw_lines, line_no)
    pos = 0
    for idx, part in enumerate(parts):
        if idx == 0:
            if part:
                if not source_line.startswith(part):
                    return False
                pos = len(part)
        elif idx == len(parts) - 1:
            if part:
                end_pos = source_line.rfind(part)
                if not source_line.endswith(part) or end_pos <= pos:
                    return False
                pos = len(source_line)
            elif pos >= len(source_line):
                return False
        else:
            if not part:
                return False
            found = source_line.find(part, pos + 1)
            if found < 0:
                return False
            pos = found + len(part)
    return True


def case_requires_chunk(raw_log: str, threshold_bytes: int) -> bool:
    # Independent of proxy self-reported summary stats so under-reporting cannot bypass chunk gates.
    return len(raw_log.encode("utf-8")) > threshold_bytes


def evaluate_case_chunk_gate(
    requires_chunk: bool, handle_id: str, chunk_calls: int, chunk_verified: int, tool_errors: int
) -> tuple[bool, int]:
    errors = tool_errors
    if requires_chunk and not handle_id:
        errors += 1
    if requires_chunk and (chunk_calls == 0 or chunk_verified != chunk_calls):
        errors += 1
    passed = (not requires_chunk) or (
        bool(handle_id) and chunk_calls > 0 and chunk_verified == chunk_calls and errors == 0
    )
    return passed, errors


def run_self_test() -> None:
    # 1. Missing raw_log must raise
    try:
        extract_raw_log({"case_id": "bad_case"})
        raise AssertionError("Expected ValueError on missing raw_log")
    except ValueError:
        pass

    # 2. Exact & redacted source-line verification (positive + negative controls)
    src = [
        "2026-06-01 INFO start",
        "2026-06-01 url=jdbc:mysql://admin:DUMMY_SECRET@db.internal:3306/erp",
        "-----BEGIN PRIVATE KEY-----",
        "DUMMY_SYNTHETIC_PEM_BODY_LINE_001",
        "-----END PRIVATE KEY-----",
    ]
    assert verify_chunk_line_matches_source("L1: 2026-06-01 INFO start\nL2: ...", 1, src)
    assert verify_chunk_line_matches_source(
        "L2: 2026-06-01 url=jdbc:mysql://[REDACTED:URI_CREDENTIAL]@db.internal:3306/erp", 2, src
    )
    assert verify_chunk_line_matches_source("L4: [REDACTED:PRIVATE_KEY:LINE_2]", 4, src)
    # Negative controls: wrong content, wrong line, tampered surrounding text, fake mask on plain INFO line
    assert not verify_chunk_line_matches_source("L1: WRONG LINE CONTENT", 1, src)
    assert not verify_chunk_line_matches_source("L2: 2026-06-01 INFO start", 2, src)
    assert not verify_chunk_line_matches_source(
        "L2: 2026-06-01 url=jdbc:mysql://[REDACTED:URI_CREDENTIAL]@evil.host:3306/erp", 2, src
    )
    assert not verify_chunk_line_matches_source("L1: [REDACTED:PRIVATE_KEY:LINE_1]", 1, src)
    assert not verify_chunk_line_matches_source("L1: [REDACTED:BEARER_TOKEN]", 1, src)
    assert not verify_chunk_line_matches_source("L99: out of range", 99, src)

    # 3. Independent threshold gate (under-reported summary cannot bypass) & missing-handle negative control
    assert case_requires_chunk("x" * 5000, 4096)
    assert not case_requires_chunk("x" * 100, 4096)
    passed_ok, err_ok = evaluate_case_chunk_gate(True, "ev_abcdefghijklmnopqrst", 2, 2, 0)
    assert passed_ok and err_ok == 0
    passed_no_handle, err_no_handle = evaluate_case_chunk_gate(True, "", 0, 0, 0)
    assert not passed_no_handle and err_no_handle > 0
    passed_partial, err_partial = evaluate_case_chunk_gate(True, "ev_abcdefghijklmnopqrst", 2, 1, 0)
    assert not passed_partial and err_partial > 0
    print("HEAD_TO_HEAD_SELF_TEST_OK: verified independent raw_log gate, strict PEM/redacted source-line matching, and negative controls")

EXPECTED_CASE_IDS = (
    "case1_midlog_caused_by",
    "case2_oom_multiline_pem",
    "case3_gc_blocked_threads",
    "case4_async_pool_timeout",
    "case5_negative_insufficient_evidence",
    "case6_hikaricp_pool_exhaustion",
    "case7_spring_startup_circular_bean",
    "case8_java_level_deadlock",
    "case9_kafka_poison_pill_unclosed_pem",
    "case10_negative_truncated_noise_only",
)
EXPECTED_BLIND_IDS = tuple(f"sample_{i:02d}" for i in range(1, 11))


def est_tokens(text: str) -> int:
    return math.ceil(len(text) / 4)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_dataset_sha256(cases: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for item in cases:
        raw_text = item["raw_log"] if "raw_log" in item else item["raw_text"]
        parts = (
            str(item["blind_id"]),
            str(item["case_id"]),
            "true" if bool(item["negative_control"]) else "false",
            str(item["expected_verdict"]),
            str(int(item["expected_line"])),
            ",".join(str(x) for x in item.get("expected_keywords", [])),
            ",".join(str(x) for x in item.get("synthetic_secrets", [])),
            str(raw_text),
        )
        for p in parts:
            h.update(p.encode("utf-8"))
            h.update(b"\x00")
    return h.hexdigest()


def compute_arms_sha256(rows: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for row in rows:
        h.update(str(row["blind_id"]).encode("utf-8"))
        h.update(b"\x00")
        h.update(str(row["raw_text"]).encode("utf-8"))
        h.update(b"\x00")
        for arm in ("shield", "trunc_3200", "trunc_6000"):
            if arm in row and isinstance(row[arm], dict) and "text" in row[arm]:
                h.update(arm.encode("utf-8"))
                h.update(b"\x00")
                h.update(str(row[arm]["text"]).encode("utf-8"))
                h.update(b"\x00")
    return h.hexdigest()


def validate_canonical_dataset(raw_doc: Any) -> tuple[list[dict[str, Any]], str]:
    if not isinstance(raw_doc, dict) or not isinstance(raw_doc.get("cases"), list):
        raise ValueError("Fixtures JSON must be an object containing a 'cases' array and 'dataset_sha256'")
    cases: list[dict[str, Any]] = raw_doc["cases"]
    if len(cases) != len(EXPECTED_CASE_IDS):
        raise ValueError(f"Expected exactly {len(EXPECTED_CASE_IDS)} canonical cases, got {len(cases)}")
    got_ids = tuple(c.get("case_id") for c in cases)
    if got_ids != EXPECTED_CASE_IDS:
        raise ValueError(f"Canonical case_id manifest mismatch: {got_ids}")
    got_blinds = tuple(c.get("blind_id") for c in cases)
    if got_blinds != EXPECTED_BLIND_IDS:
        raise ValueError(f"Canonical blind_id manifest mismatch: {got_blinds}")
    neg_count = sum(1 for c in cases if c.get("negative_control") is True)
    pos_count = sum(1 for c in cases if c.get("negative_control") is False)
    if neg_count != 2 or pos_count != 8:
        raise ValueError(f"Expected 8 positive and 2 negative cases, got pos={pos_count}, neg={neg_count}")
    for c in cases:
        if not c.get("raw_log"):
            raise ValueError(f"Empty raw_log in {c.get('case_id')}")
        if not c.get("negative_control"):
            if not c.get("expected_keywords") or not c.get("expected_verdict"):
                raise ValueError(f"Missing expected_keywords/expected_verdict for positive case {c.get('case_id')}")
    recomputed = compute_dataset_sha256(cases)
    declared = str(raw_doc.get("dataset_sha256", ""))
    if not declared or declared != recomputed:
        raise ValueError(f"dataset_sha256 mismatch: declared={declared}, recomputed={recomputed}")
    ref_path = Path(__file__).resolve().parent / "canonical_dataset_sha256.json"
    frozen_ref = json.loads(ref_path.read_text(encoding="utf-8"))
    expected_frozen = str(frozen_ref.get("dataset_sha256", ""))
    if not expected_frozen or recomputed != expected_frozen:
        raise ValueError(f"dataset_sha256 does not match frozen canonical reference: got={recomputed}, expected={expected_frozen}")
    return cases, recomputed


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


class StdioJsonRpcClient:
    """Timeout-bounded Classic (2025-11-25) stdio MCP client with process-group orphan verification."""

    def __init__(self, cmd: list[str], rpc_timeout_sec: float = 15.0) -> None:
        self.cmd = cmd
        self.rpc_timeout_sec = rpc_timeout_sec
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        self.pgid = os.getpgid(self.proc.pid)
        self._next_id = 1

    def _readline_timeout(self) -> str:
        assert self.proc.stdout is not None
        deadline = time.monotonic() + self.rpc_timeout_sec
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out after {self.rpc_timeout_sec}s waiting for stdout from {self.cmd[0]}")
            ready, _, _ = select.select([self.proc.stdout], [], [], min(remaining, 0.5))
            if ready:
                line = self.proc.stdout.readline()
                if not line:
                    stderr_out = self.proc.stderr.read() if self.proc.stderr else ""
                    raise RuntimeError(f"Unexpected EOF from {self.cmd[0]} (rc={self.proc.poll()}): {stderr_out[:400]}")
                return line

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self._readline_timeout()
            msg = json.loads(line)
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"JSON-RPC error on {method}: {msg['error']}")
                return msg

    def notify(self, method: str, params: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def initialize(self) -> list[str]:
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "stage1-head-to-head", "version": "0.1.0"},
            },
        )
        self.notify("notifications/initialized", {})
        tl = self.request("tools/list", {})
        return [t.get("name", "") for t in tl.get("result", {}).get("tools", [])]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, float, bool]:
        t0 = time.perf_counter()
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        result = resp.get("result", {})
        is_error = bool(result.get("isError", False))
        content = result.get("content", [])
        text = "\n".join(c.get("text", "") for c in content if c.get("type") == "text")
        return text, elapsed_ms, is_error

    def close(self) -> tuple[int, bool]:
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            rc = self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            rc = self.proc.wait(timeout=5)
        if self.proc.stdout and not self.proc.stdout.closed:
            self.proc.stdout.close()
        if self.proc.stderr and not self.proc.stderr.closed:
            self.proc.stderr.close()

        # Verify zero lingering descendant processes remain in the isolated process group
        group_clean = False
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                os.killpg(self.pgid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                group_clean = True
                break
        if not group_clean:
            try:
                os.killpg(self.pgid, signal.SIGKILL)
            except ProcessLookupError:
                group_clean = True
        return rc, group_clean


def count_secret_leaks(text: str, forbidden_substrings: list[str]) -> int:
    return sum(1 for secret in forbidden_substrings if secret and secret in text)


def check_recall(text: str, case: dict[str, Any]) -> bool:
    if case.get("negative_control"):
        return "INSUFFICIENT_EVIDENCE" in text
    expected_keywords = case.get("expected_keywords", [])
    return bool(expected_keywords) and all(kw in text for kw in expected_keywords)


def run_trunc_arm(
    trunc_bin: str,
    upstream_cmd: list[str],
    cases: list[dict[str, Any]],
    max_bytes: int,
    preview_chars: int,
    rpc_timeout_sec: float,
) -> tuple[dict[str, dict[str, Any]], int, bool]:
    cmd = [
        trunc_bin,
        "--max-bytes",
        str(max_bytes),
        "--preview-max-chars",
        str(preview_chars),
        "--",
        *upstream_cmd,
    ]
    client = StdioJsonRpcClient(cmd, rpc_timeout_sec=rpc_timeout_sec)
    results: dict[str, dict[str, Any]] = {}
    try:
        client.initialize()
        for case in cases:
            cid = case["case_id"]
            text, latency_ms, _ = client.call_tool("fetch_jvm_log", {"case_id": cid})
            results[cid] = {
                "text": text,
                "est_tokens": est_tokens(text),
                "recall": check_recall(text, case),
                "leaks": count_secret_leaks(text, case.get("synthetic_secrets", [])),
                "latency_ms": round(latency_ms, 2),
            }
    finally:
        exit_code, group_clean = client.close()
    return results, exit_code, group_clean


def write_shield_yaml(path: Path, threshold_bytes: int) -> None:
    path.write_text(
        "\n".join([
            "strictMode: true",
            "failClosedOnUnsupportedContent: false",
            f"thresholdBytes: {threshold_bytes}",
            "executeAllowlist:",
            "  - fetch_jvm_log",
            "compressAllowlist:",
            "  - fetch_jvm_log",
            "businessPackagePrefixes:",
            "  - com.erp.",
            "  - com.acme.",
            "",
        ]),
        encoding="utf-8",
    )


def run_shield_arm(
    shield_jar: str,
    upstream_cmd: list[str],
    cases: list[dict[str, Any]],
    threshold_bytes: int,
    rpc_timeout_sec: float,
) -> tuple[dict[str, dict[str, Any]], int, bool, list[str]]:
    with tempfile.TemporaryDirectory(prefix="mcp-shield-eval-") as tmpdir:
        cfg_path = Path(tmpdir) / "shield.yaml"
        stats_path = Path(tmpdir) / "stats.jsonl"
        write_shield_yaml(cfg_path, threshold_bytes)
        cmd = [
            "java",
            "-jar",
            shield_jar,
            "--config",
            str(cfg_path),
            "--stats-log",
            str(stats_path),
            "--",
            *upstream_cmd,
        ]
        client = StdioJsonRpcClient(cmd, rpc_timeout_sec=rpc_timeout_sec)
        results: dict[str, dict[str, Any]] = {}
        tools: list[str] = []
        try:
            tools = client.initialize()
            if "shield_read_chunk" not in tools or "shield_search_output" not in tools:
                raise RuntimeError(f"Expected virtual tools missing from tools/list: {tools}")
            for case in cases:
                cid = case["case_id"]
                raw_log = extract_raw_log(case)
                raw_lines = raw_log.split("\n")
                summary, summary_ms, summary_is_error = client.call_tool("fetch_jvm_log", {"case_id": cid})
                combined_parts = [summary]
                total_ms = summary_ms
                tool_errors = 1 if summary_is_error else 0
                chunk_calls = 0
                chunk_verified = 0
                handle_match = HANDLE_RE.search(summary)
                handle_id = handle_match.group(1) if handle_match else ""
                requires_chunk = case_requires_chunk(raw_log, threshold_bytes)
                if handle_id:
                    anchors = sorted({int(m) for m in ANCHOR_RE.findall(summary)})
                    target_lines = anchors[:3] if anchors else [1]
                    for line_no in target_lines:
                        start = max(1, line_no - 3)
                        chunk, chunk_ms, chunk_is_error = client.call_tool(
                            "shield_read_chunk",
                            {"handle_id": handle_id, "start_line": start, "limit": 10},
                        )
                        chunk_calls += 1
                        if chunk_is_error:
                            tool_errors += 1
                        elif verify_chunk_line_matches_source(chunk, line_no, raw_lines):
                            chunk_verified += 1
                        else:
                            tool_errors += 1
                        combined_parts.append(chunk)
                        total_ms += chunk_ms
                chunk_passed, tool_errors = evaluate_case_chunk_gate(
                    requires_chunk, handle_id, chunk_calls, chunk_verified, tool_errors
                )
                combined = "\n\n".join(combined_parts)
                results[cid] = {
                    "text": combined,
                    "summary": summary,
                    "handle_id": handle_id,
                    "requires_chunk": requires_chunk,
                    "chunk_passed": chunk_passed,
                    "est_tokens": est_tokens(combined),
                    "recall": check_recall(combined, case),
                    "leaks": count_secret_leaks(combined, case.get("synthetic_secrets", [])),
                    "latency_ms": round(total_ms, 2),
                    "tool_errors": tool_errors,
                    "chunk_calls": chunk_calls,
                    "chunk_verified": chunk_verified,
                }
        finally:
            exit_code, group_clean = client.close()
        return results, exit_code, group_clean, tools


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 1 real-binary head-to-head & offline smoke harness")
    parser.add_argument("--fixtures-json", default="", help="JSON exported by FaultFixturesExportMain")
    parser.add_argument("--shield-jar", default="", help="Path to packaged shield-stdio shaded JAR")
    parser.add_argument("--trunc-proxy-bin", default="", help="Optional path to pinned mcp-trunc-proxy@0.2.2 binary")
    parser.add_argument("--smoke", action="store_true", help="Run offline shield-only handshake/call/exit smoke test")
    parser.add_argument("--self-test", action="store_true", help="Run offline positive/negative self-tests for harness gates")
    parser.add_argument("--threshold-bytes", type=int, default=4096)
    parser.add_argument("--rpc-timeout-sec", type=float, default=15.0)
    parser.add_argument("--output", default="", help="Path to write replayable JSON results")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.fixtures_json or not args.shield_jar or not args.output:
        raise SystemExit("Provide --fixtures-json, --shield-jar, and --output (or pass --self-test).")
    if not args.smoke and not args.trunc_proxy_bin:
        raise SystemExit("Provide --trunc-proxy-bin for head-to-head mode or pass --smoke for offline verification.")

    fixtures_path = Path(args.fixtures_json).resolve()
    raw_doc = json.loads(fixtures_path.read_text(encoding="utf-8"))
    cases, dataset_sha256 = validate_canonical_dataset(raw_doc)

    server_script = Path(__file__).resolve().parent / "fixture_mcp_server.py"
    upstream_cmd = [sys.executable, "-u", str(server_script), "--fixtures-json", str(fixtures_path)]

    shield, shield_rc, shield_clean, tools = run_shield_arm(
        args.shield_jar, upstream_cmd, cases, args.threshold_bytes, args.rpc_timeout_sec
    )
    if shield_rc != 0:
        raise RuntimeError(f"mcp-context-shield exited non-zero: {shield_rc}")
    if not shield_clean:
        raise RuntimeError("Lingering child/descendant process detected after mcp-context-shield exit")

    trunc_3200: dict[str, dict[str, Any]] | None = None
    trunc_6000: dict[str, dict[str, Any]] | None = None
    trunc_3200_rc = None
    trunc_6000_rc = None
    trunc_3200_clean = None
    trunc_6000_clean = None
    if not args.smoke:
        trunc_3200, trunc_3200_rc, trunc_3200_clean = run_trunc_arm(
            args.trunc_proxy_bin, upstream_cmd, cases, args.threshold_bytes, 3200, args.rpc_timeout_sec
        )
        trunc_6000, trunc_6000_rc, trunc_6000_clean = run_trunc_arm(
            args.trunc_proxy_bin, upstream_cmd, cases, args.threshold_bytes, 6000, args.rpc_timeout_sec
        )
        if trunc_3200_rc != 0 or trunc_6000_rc != 0:
            raise RuntimeError(f"mcp-trunc-proxy exited non-zero: 3200={trunc_3200_rc}, 6000={trunc_6000_rc}")
        if not trunc_3200_clean or not trunc_6000_clean:
            raise RuntimeError("Lingering child/descendant process detected after mcp-trunc-proxy exit")

    rows = []
    for case in cases:
        cid = case["case_id"]
        raw_text = case["raw_log"]
        row: dict[str, Any] = {
            "blind_id": case["blind_id"],
            "case_id": cid,
            "negative_control": bool(case["negative_control"]),
            "expected_line": int(case["expected_line"]),
            "expected_keywords": list(case["expected_keywords"]),
            "expected_verdict": str(case["expected_verdict"]),
            "synthetic_secrets": list(case["synthetic_secrets"]),
            "raw_est_tokens": est_tokens(raw_text),
            "raw_text": raw_text,
            "shield": shield[cid],
        }
        if trunc_3200 is not None and trunc_6000 is not None:
            row["trunc_3200"] = trunc_3200[cid]
            row["trunc_6000"] = trunc_6000[cid]
        rows.append(row)

    shield_latencies = [r["shield"]["latency_ms"] for r in rows]
    totals: dict[str, Any] = {
        "case_count": len(rows),
        "raw_est_tokens": sum(r["raw_est_tokens"] for r in rows),
        "shield_est_tokens": sum(r["shield"]["est_tokens"] for r in rows),
        "shield_recall_passed": sum(1 for r in rows if r["shield"]["recall"]),
        "shield_leaks": sum(r["shield"]["leaks"] for r in rows),
        "shield_tool_errors": sum(r["shield"]["tool_errors"] for r in rows),
        "shield_cases_requiring_chunk": sum(1 for r in rows if r["shield"]["requires_chunk"]),
        "shield_cases_chunk_passed": sum(1 for r in rows if r["shield"]["requires_chunk"] and r["shield"]["chunk_passed"]),
        "shield_chunk_calls": sum(r["shield"]["chunk_calls"] for r in rows),
        "shield_chunk_verified": sum(r["shield"]["chunk_verified"] for r in rows),
        "shield_latency_avg_ms": round(sum(shield_latencies) / len(shield_latencies), 2),
        "shield_latency_p50_ms": percentile(shield_latencies, 50),
        "shield_latency_p95_ms": percentile(shield_latencies, 95),
        "shield_process_group_clean": shield_clean,
    }
    if trunc_3200 is not None and trunc_6000 is not None:
        t32_lat = [r["trunc_3200"]["latency_ms"] for r in rows]
        t60_lat = [r["trunc_6000"]["latency_ms"] for r in rows]
        totals.update({
            "trunc_3200_est_tokens": sum(r["trunc_3200"]["est_tokens"] for r in rows),
            "trunc_6000_est_tokens": sum(r["trunc_6000"]["est_tokens"] for r in rows),
            "trunc_3200_leaks": sum(r["trunc_3200"]["leaks"] for r in rows),
            "trunc_6000_leaks": sum(r["trunc_6000"]["leaks"] for r in rows),
            "trunc_3200_latency_p95_ms": percentile(t32_lat, 95),
            "trunc_6000_latency_p95_ms": percentile(t60_lat, 95),
        })

    if totals["shield_leaks"] != 0:
        raise RuntimeError(f"Secret leak detected in shield output: {totals['shield_leaks']}")
    if totals["shield_recall_passed"] != len(EXPECTED_CASE_IDS):
        raise RuntimeError(f"Shield recall failed: {totals['shield_recall_passed']}/{len(EXPECTED_CASE_IDS)}")
    if totals["shield_tool_errors"] != 0:
        raise RuntimeError(f"Shield tool/chunk errors detected: {totals['shield_tool_errors']}")
    if totals["shield_cases_chunk_passed"] != totals["shield_cases_requiring_chunk"]:
        raise RuntimeError(
            f"Per-case chunk gate failed: {totals['shield_cases_chunk_passed']}/{totals['shield_cases_requiring_chunk']}"
        )
    if totals["shield_chunk_calls"] == 0 or totals["shield_chunk_verified"] != totals["shield_chunk_calls"]:
        raise RuntimeError(
            f"Shield chunk verification failed: {totals['shield_chunk_verified']}/{totals['shield_chunk_calls']}"
        )

    payload = {
        "mode": "smoke" if args.smoke else "head_to_head",
        "python_version": platform.python_version(),
        "shield_jar_sha256": sha256_file(Path(args.shield_jar)),
        "dataset_sha256": dataset_sha256,
        "arms_sha256": compute_arms_sha256(rows),
        "threshold_bytes": args.threshold_bytes,
        "discovered_tools": tools,
        "exit_codes": {"shield": shield_rc, "trunc_3200": trunc_3200_rc, "trunc_6000": trunc_6000_rc},
        "process_group_clean": {"shield": shield_clean, "trunc_3200": trunc_3200_clean, "trunc_6000": trunc_6000_clean},
        "totals": totals,
        "cases": rows,
    }
    Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload["totals"], indent=2))


if __name__ == "__main__":
    main()
