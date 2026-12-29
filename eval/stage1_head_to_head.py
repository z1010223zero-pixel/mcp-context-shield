#!/usr/bin/env python3
"""
Secret-free real-binary Stage 1 head-to-head benchmark harness:
compares pinned `mcp-trunc-proxy@0.2.2` against packaged `shield-stdio-0.1.0-SNAPSHOT.jar`
over the identical 10 synthetic JVM fault fixtures (`FaultFixtures.allCases()`).

Usage:
  python3 eval/stage1_head_to_head.py \
    --fixtures-json /path/to/fault_fixtures.json \
    --shield-jar shield-stdio/target/shield-stdio-0.1.0-SNAPSHOT.jar \
    --trunc-proxy-bin ./node_modules/.bin/mcp-trunc-proxy \
    --upstream-cmd "python3 /path/to/fixture_mcp_server.py" \
    --output /tmp/stage1_head_to_head_results.json

Methodology note:
  - Layer 1 (offline estimator): computes `ceil(len(text) / 4)` tokens on actual
    proxy-emitted JSON-RPC tool responses (not live LLM billing).
  - For `mcp-context-shield`, `shield_tokens_total` includes BOTH the initial
    compressed summary AND all blind follow-up `shield_read_chunk` RPC calls
    derived solely from summary anchors (zero ground-truth oracle leakage).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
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
    """Minimal Classic (2025-11-25) stdio MCP client for reproducible benchmarking."""

    def __init__(self, cmd: list[str]) -> None:
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._next_id = 1

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                stderr_out = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"EOF waiting for response to {method}: {stderr_out}")
            msg = json.loads(line)
            if msg.get("id") == req_id:
                return msg

    def notify(self, method: str, params: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def initialize(self) -> None:
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "stage1-head-to-head", "version": "0.1.0"},
            },
        )
        self.notify("notifications/initialized", {})
        self.request("tools/list", {})

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, float]:
        t0 = time.perf_counter()
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        content = resp.get("result", {}).get("content", [])
        text = "\n".join(c.get("text", "") for c in content if c.get("type") == "text")
        return text, elapsed_ms

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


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
) -> dict[str, dict[str, Any]]:
    cmd = [
        trunc_bin,
        "--max-bytes",
        str(max_bytes),
        "--preview-max-chars",
        str(preview_chars),
        "--",
        *upstream_cmd,
    ]
    client = StdioJsonRpcClient(cmd)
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
        client.close()
    return results


def run_shield_arm(
    shield_jar: str,
    upstream_cmd: list[str],
    cases: list[dict[str, Any]],
    threshold_bytes: int,
) -> dict[str, dict[str, Any]]:
    cmd = [
        "java",
        "-jar",
        shield_jar,
        "--threshold-bytes",
        str(threshold_bytes),
        "--strict-mode",
        "true",
        "--",
        *upstream_cmd,
    ]
    client = StdioJsonRpcClient(cmd)
    results: dict[str, dict[str, Any]] = {}
    try:
        client.initialize()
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
        client.close()
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 1 real-binary head-to-head benchmark")
    parser.add_argument("--fixtures-json", required=True, help="Path to exported FaultFixtures JSON")
    parser.add_argument("--shield-jar", required=True, help="Path to packaged shield-stdio shaded JAR")
    parser.add_argument("--trunc-proxy-bin", required=True, help="Path to pinned mcp-trunc-proxy@0.2.2 binary")
    parser.add_argument("--upstream-cmd", required=True, help="Space-separated upstream fixture server command")
    parser.add_argument("--threshold-bytes", type=int, default=4096)
    parser.add_argument("--output", required=True, help="Path to write JSON results")
    args = parser.parse_args()

    cases = json.loads(Path(args.fixtures_json).read_text(encoding="utf-8"))
    upstream_cmd = args.upstream_cmd.split()

    trunc_3200 = run_trunc_arm(args.trunc_proxy_bin, upstream_cmd, cases, args.threshold_bytes, 3200)
    trunc_6000 = run_trunc_arm(args.trunc_proxy_bin, upstream_cmd, cases, args.threshold_bytes, 6000)
    shield = run_shield_arm(args.shield_jar, upstream_cmd, cases, args.threshold_bytes)

    rows = []
    for case in cases:
        cid = case["case_id"]
        raw_text = case["raw_log"]
        rows.append(
            {
                "case_id": cid,
                "negative_control": bool(case.get("negative_control", False)),
                "expected_line": case.get("expected_line", 0),
                "expected_root_cause": case.get("expected_root_cause", ""),
                "raw_est_tokens": est_tokens(raw_text),
                "raw_text": raw_text,
                "trunc_3200": trunc_3200[cid],
                "trunc_6000": trunc_6000[cid],
                "shield": shield[cid],
            }
        )

    payload = {
        "shield_jar_sha256": sha256_file(Path(args.shield_jar)),
        "threshold_bytes": args.threshold_bytes,
        "totals": {
            "raw_est_tokens": sum(r["raw_est_tokens"] for r in rows),
            "trunc_3200_est_tokens": sum(r["trunc_3200"]["est_tokens"] for r in rows),
            "trunc_6000_est_tokens": sum(r["trunc_6000"]["est_tokens"] for r in rows),
            "shield_est_tokens": sum(r["shield"]["est_tokens"] for r in rows),
            "trunc_3200_leaks": sum(r["trunc_3200"]["leaks"] for r in rows),
            "trunc_6000_leaks": sum(r["trunc_6000"]["leaks"] for r in rows),
            "shield_leaks": sum(r["shield"]["leaks"] for r in rows),
        },
        "cases": rows,
    }
    Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload["totals"], indent=2))


if __name__ == "__main__":
    main()
