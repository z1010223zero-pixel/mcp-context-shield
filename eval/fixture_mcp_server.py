#!/usr/bin/env python3
"""
Minimal in-repo synthetic fixture MCP stdio server for Stage 1 reproducible runs (CS-008).
Supports Classic (2025-11-25) `initialize` and Modern (2026-07-28) `server/discover`.
Reads canonical fixtures exported by `io.github.mcpshield.eval.FaultFixturesExportMain`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def load_cases(fixtures_json: Path) -> dict[str, str]:
    data = json.loads(fixtures_json.read_text(encoding="utf-8"))
    raw_cases = data["cases"] if isinstance(data, dict) and "cases" in data else data
    mapping: dict[str, str] = {}
    for item in raw_cases:
        if "case_id" in item:
            mapping[item["case_id"]] = item["raw_log"]
        if "blind_id" in item:
            mapping[item["blind_id"]] = item["raw_log"]
    return mapping


def send(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Synthetic fixture MCP stdio server")
    parser.add_argument("--fixtures-json", required=True, help="Path to JSON exported by FaultFixturesExportMain")
    args = parser.parse_args()

    cases = load_cases(Path(args.fixtures_json))

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        msg = json.loads(line)
        req_id = msg.get("id")
        method = msg.get("method")
        if req_id is None:
            continue

        if method == "initialize":
            pv = msg.get("params", {}).get("protocolVersion", "2025-11-25")
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": pv,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture-mcp-server", "version": "0.1.0"},
                },
            })
        elif method == "server/discover":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture-mcp-server", "version": "0.1.0"},
                },
            })
        elif method == "tools/list":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "fetch_jvm_log",
                            "description": "Return synthetic JVM fault log fixture by case_id or blind_id.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"case_id": {"type": "string"}},
                                "required": ["case_id"],
                            },
                        }
                    ]
                },
            })
        elif method == "tools/call":
            params = msg.get("params", {})
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {})
            cid = str(tool_args.get("case_id", ""))
            if tool_name != "fetch_jvm_log" or cid not in cases:
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool or fixture: {tool_name}/{cid}"},
                })
            else:
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": cases[cid]}],
                    },
                })
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })


if __name__ == "__main__":
    main()
