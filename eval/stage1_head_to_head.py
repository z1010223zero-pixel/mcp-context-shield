#!/usr/bin/env python3
"""
Secret-free real-binary Stage 1 head-to-head benchmark & offline smoke harness (CS-008).

Uses the real `ShieldStdioMain` CLI contract (`--config <shield.yaml> --stats-log <stats.jsonl> -- <upstream>`)
and the in-repo `eval/fixture_mcp_server.py` + `FaultFixturesExportMain` dataset.

Modes:
  1. Offline smoke check (zero external npm/API dependencies):
     python3 eval/stage1_head_to_head.py --smoke \
       --fixtures-json /tmp/fixtures.json \
       --shield-jar shield-stdio/target/shield-stdio-0.1.0-SNAPSHOT.jar \
       --output /tmp/smoke_results.json

  2. Full pinned head-to-head against `mcp-trunc-proxy@0.2.2`:
     python3 eval/stage1_head_to_head.py \
       --fixtures-json /tmp/fixtures.json \
       --shield-jar shield-stdio/target/shield-stdio-0.1.0-SNAPSHOT.jar \
       --trunc-proxy-bin ./node_modules/.bin/mcp-trunc-proxy \
       --output /tmp/head_to_head_results.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import re
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


ANCHOR_RE = re.compile(r"L(\d+)")
HANDLE_RE = re.compile(r"handle_id:\s*(ev_[a-f0-9]+)")


def est_tokens(text: str) -> int:
    return math.ceil(len(text) / 4)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class StdioJsonRpcClient:
    """Timeout-bounded Classic (2025-11-25) stdio MCP client with clean-exit verification."""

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
        )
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

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, float]:
        t0 = time.perf_counter()
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        content = resp.get("result", {}).get("content", [])
        text = "\n".join(c.get("text", "") for c in content if c.get("type") == "text")
        return text, elapsed_ms

    def close(self) -> int:
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            rc = self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait(timeout=5)
        if self.proc.stdout and not self.proc.stdout.closed:
            self.proc.stdout.close()
        if self.proc.stderr and not self.proc.stderr.closed:
            self.proc.stderr.close()
        return rc


def count_secret_leaks(text: str, forbidden_substrings: list[str]) -> int:
    return sum(1 for secret in forbidden_substrings if secret and secret in text)


def check_recall(text: str, case: dict[str, Any]) -> bool:
    if case.get("negative_control"):
        return "INSUFFICIENT_EVIDENCE" in text
    expected_keywords = case.get("expected_keywords", [])
    return all(kw in text for kw in expected_keywords)


def run_trunc_arm(
    trunc_bin: str,
    upstream_cmd: list[str],
    cases: list[dict[str, Any]],
    max_bytes: int,
    preview_chars: int,
    rpc_timeout_sec: float,
) -> tuple[dict[str, dict[str, Any]], int]:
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
            text, latency_ms = client.call_tool("fetch_jvm_log", {"case_id": cid})
            results[cid] = {
                "text": text,
                "est_tokens": est_tokens(text),
                "recall": check_recall(text, case),
                "leaks": count_secret_leaks(text, case.get("synthetic_secrets", [])),
                "latency_ms": round(latency_ms, 2),
            }
    finally:
        exit_code = client.close()
    return results, exit_code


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
) -> tuple[dict[str, dict[str, Any]], int, list[str]]:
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
                summary, summary_ms = client.call_tool("fetch_jvm_log", {"case_id": cid})
                combined_parts = [summary]
                total_ms = summary_ms
                handle_match = HANDLE_RE.search(summary)
                if handle_match:
                    handle_id = handle_match.group(1)
                    # Blind anchor extraction solely from summary text (zero oracle access)
                    anchors = sorted({int(m) for m in ANCHOR_RE.findall(summary)})
                    for line_no in anchors[:3]:
                        start = max(1, line_no - 3)
                        chunk, chunk_ms = client.call_tool(
                            "shield_read_chunk",
                            {"handle_id": handle_id, "start_line": start, "limit": 10},
                        )
                        combined_parts.append(chunk)
                        total_ms += chunk_ms
                combined = "\n\n".join(combined_parts)
                results[cid] = {
                    "text": combined,
                    "summary": summary,
                    "est_tokens": est_tokens(combined),
                    "recall": check_recall(combined, case),
                    "leaks": count_secret_leaks(combined, case.get("synthetic_secrets", [])),
                    "latency_ms": round(total_ms, 2),
                }
        finally:
            exit_code = client.close()
        return results, exit_code, tools


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 1 real-binary head-to-head & offline smoke harness")
    parser.add_argument("--fixtures-json", required=True, help="JSON exported by FaultFixturesExportMain")
    parser.add_argument("--shield-jar", required=True, help="Path to packaged shield-stdio shaded JAR")
    parser.add_argument("--trunc-proxy-bin", default="", help="Optional path to pinned mcp-trunc-proxy@0.2.2 binary")
    parser.add_argument("--smoke", action="store_true", help="Run offline shield-only handshake/call/exit smoke test")
    parser.add_argument("--threshold-bytes", type=int, default=4096)
    parser.add_argument("--rpc-timeout-sec", type=float, default=15.0)
    parser.add_argument("--output", required=True, help="Path to write replayable JSON results")
    args = parser.parse_args()

    if not args.smoke and not args.trunc_proxy_bin:
        raise SystemExit("Provide --trunc-proxy-bin for head-to-head mode or pass --smoke for offline verification.")

    fixtures_path = Path(args.fixtures_json).resolve()
    raw_doc = json.loads(fixtures_path.read_text(encoding="utf-8"))
    cases = raw_doc["cases"] if isinstance(raw_doc, dict) and "cases" in raw_doc else raw_doc
    dataset_sha256 = raw_doc.get("dataset_sha256", "") if isinstance(raw_doc, dict) else ""

    server_script = Path(__file__).resolve().parent / "fixture_mcp_server.py"
    upstream_cmd = [sys.executable, "-u", str(server_script), "--fixtures-json", str(fixtures_path)]

    shield, shield_rc, tools = run_shield_arm(
        args.shield_jar, upstream_cmd, cases, args.threshold_bytes, args.rpc_timeout_sec
    )
    if shield_rc != 0:
        raise RuntimeError(f"mcp-context-shield exited non-zero: {shield_rc}")

    trunc_3200: dict[str, dict[str, Any]] | None = None
    trunc_6000: dict[str, dict[str, Any]] | None = None
    trunc_3200_rc = None
    trunc_6000_rc = None
    if not args.smoke:
        trunc_3200, trunc_3200_rc = run_trunc_arm(
            args.trunc_proxy_bin, upstream_cmd, cases, args.threshold_bytes, 3200, args.rpc_timeout_sec
        )
        trunc_6000, trunc_6000_rc = run_trunc_arm(
            args.trunc_proxy_bin, upstream_cmd, cases, args.threshold_bytes, 6000, args.rpc_timeout_sec
        )
        if trunc_3200_rc != 0 or trunc_6000_rc != 0:
            raise RuntimeError(f"mcp-trunc-proxy exited non-zero: 3200={trunc_3200_rc}, 6000={trunc_6000_rc}")

    rows = []
    for idx, case in enumerate(cases, start=1):
        cid = case["case_id"]
        blind_id = case.get("blind_id", f"sample_{idx:02d}")
        raw_text = case["raw_log"]
        row: dict[str, Any] = {
            "blind_id": blind_id,
            "case_id": cid,
            "negative_control": bool(case.get("negative_control", False)),
            "expected_line": int(case.get("expected_line", 0)),
            "expected_keywords": list(case.get("expected_keywords", [])),
            "expected_verdict": case.get("expected_verdict", ""),
            "synthetic_secrets": list(case.get("synthetic_secrets", [])),
            "raw_est_tokens": est_tokens(raw_text),
            "raw_text": raw_text,
            "shield": shield[cid],
        }
        if trunc_3200 is not None and trunc_6000 is not None:
            row["trunc_3200"] = trunc_3200[cid]
            row["trunc_6000"] = trunc_6000[cid]
        rows.append(row)

    totals: dict[str, Any] = {
        "raw_est_tokens": sum(r["raw_est_tokens"] for r in rows),
        "shield_est_tokens": sum(r["shield"]["est_tokens"] for r in rows),
        "shield_recall_passed": sum(1 for r in rows if r["shield"]["recall"]),
        "shield_leaks": sum(r["shield"]["leaks"] for r in rows),
    }
    if trunc_3200 is not None and trunc_6000 is not None:
        totals.update({
            "trunc_3200_est_tokens": sum(r["trunc_3200"]["est_tokens"] for r in rows),
            "trunc_6000_est_tokens": sum(r["trunc_6000"]["est_tokens"] for r in rows),
            "trunc_3200_leaks": sum(r["trunc_3200"]["leaks"] for r in rows),
            "trunc_6000_leaks": sum(r["trunc_6000"]["leaks"] for r in rows),
        })

    if totals["shield_leaks"] != 0:
        raise RuntimeError(f"Secret leak detected in shield output: {totals['shield_leaks']}")
    if totals["shield_recall_passed"] != len(rows):
        raise RuntimeError(f"Shield recall failed: {totals['shield_recall_passed']}/{len(rows)}")

    payload = {
        "mode": "smoke" if args.smoke else "head_to_head",
        "python_version": platform.python_version(),
        "shield_jar_sha256": sha256_file(Path(args.shield_jar)),
        "dataset_sha256": dataset_sha256,
        "threshold_bytes": args.threshold_bytes,
        "discovered_tools": tools,
        "exit_codes": {"shield": shield_rc, "trunc_3200": trunc_3200_rc, "trunc_6000": trunc_6000_rc},
        "totals": totals,
        "cases": rows,
    }
    Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload["totals"], indent=2))


if __name__ == "__main__":
    main()
