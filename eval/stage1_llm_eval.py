#!/usr/bin/env python3
"""
Secret-free single-turn real-LLM diagnostic evaluation harness (Layer 2).

Reads the JSON output produced by `eval/stage1_head_to_head.py` and evaluates
three pre-packaged arms (`raw`, `trunc_3200`, `shield`) against an OpenAI-compatible
Chat Completions endpoint configured strictly via environment variables:
  - LLM_BASE_URL (e.g. https://api.example.com/v1)
  - LLM_MODEL    (e.g. deepseek-v4.1-flash)
  - LLM_API_KEY  (secret bearer token; never logged or committed)

Methodology note:
  - This script measures single-turn diagnostic accuracy and billed prompt/completion
    tokens on pre-packaged proxy outputs (`raw`, `trunc_3200`, `shield`).
  - It does NOT measure autonomous multi-turn retrieval parity across proxies.
"""

from __future__ import annotations

import argparse
import json
import os
import time
import urllib.request
from pathlib import Path
from typing import Any


SYSTEM_PROMPT = (
    "You are a Java/JVM incident diagnostics engineer. Analyze the provided log or "
    "proxy excerpt and respond strictly in JSON with keys: "
    '{"insufficient_evidence": bool, "root_cause": string, "evidence_line": int}. '
    "If the log contains only noise without an actionable JVM failure, set "
    "insufficient_evidence=true and evidence_line=0."
)


def call_chat_completions(
    base_url: str,
    api_key: str,
    model: str,
    user_content: str,
    temperature: float = 0.0,
    max_tokens: int = 350,
) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/chat/completions"
    body = {
        "model": model,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    content = data["choices"][0]["message"]["content"]
    usage = data.get("usage", {})
    return {
        "raw_response": content,
        "parsed": json.loads(content),
        "prompt_tokens": int(usage.get("prompt_tokens", 0)),
        "completion_tokens": int(usage.get("completion_tokens", 0)),
        "total_tokens": int(
            usage.get("total_tokens", int(usage.get("prompt_tokens", 0)) + int(usage.get("completion_tokens", 0)))
        ),
        "latency_ms": round(elapsed_ms, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 1 Layer 2 single-turn real-LLM evaluation")
    parser.add_argument("--input", required=True, help="JSON file produced by eval/stage1_head_to_head.py")
    parser.add_argument("--output", required=True, help="Path to write LLM evaluation JSON results")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--max-tokens", type=int, default=350)
    args = parser.parse_args()

    base_url = os.environ.get("LLM_BASE_URL", "").strip()
    model = os.environ.get("LLM_MODEL", "").strip()
    api_key = os.environ.get("LLM_API_KEY", "").strip()
    if not base_url or not model or not api_key:
        raise SystemExit("Missing required environment variables: LLM_BASE_URL, LLM_MODEL, LLM_API_KEY")

    h2h = json.loads(Path(args.input).read_text(encoding="utf-8"))
    arms = ("raw", "trunc_3200", "shield")
    per_arm_summary: dict[str, dict[str, Any]] = {}
    per_case_results: list[dict[str, Any]] = []

    for case in h2h["cases"]:
        cid = case["case_id"]
        is_neg = bool(case["negative_control"])
        exp_line = int(case.get("expected_line", 0))
        case_out: dict[str, Any] = {
            "case_id": cid,
            "negative_control": is_neg,
            "expected_line": exp_line,
            "arms": {},
        }
        for arm in arms:
            arm_text = case["raw_text"] if arm == "raw" else case[arm]["text"]
            res = call_chat_completions(
                base_url=base_url,
                api_key=api_key,
                model=model,
                user_content=f"Case: {cid}\n\n{arm_text}",
                temperature=args.temperature,
                max_tokens=args.max_tokens,
            )
            parsed = res["parsed"]
            cited_line = int(parsed.get("evidence_line", 0))
            line_exact = (not is_neg) and abs(cited_line - exp_line) <= 2
            case_out["arms"][arm] = {
                "prompt_tokens": res["prompt_tokens"],
                "completion_tokens": res["completion_tokens"],
                "total_tokens": res["total_tokens"],
                "latency_ms": res["latency_ms"],
                "insufficient_evidence": bool(parsed.get("insufficient_evidence", False)),
                "root_cause": str(parsed.get("root_cause", "")),
                "evidence_line": cited_line,
                "line_accurate_pm2": line_exact,
            }
        per_case_results.append(case_out)

    for arm in arms:
        arm_rows = [c["arms"][arm] for c in per_case_results]
        per_arm_summary[arm] = {
            "billed_prompt_tokens": sum(r["prompt_tokens"] for r in arm_rows),
            "billed_completion_tokens": sum(r["completion_tokens"] for r in arm_rows),
            "billed_total_tokens": sum(r["total_tokens"] for r in arm_rows),
            "line_accuracy_pm2_positive": sum(1 for r in arm_rows if r["line_accurate_pm2"]),
            "avg_latency_ms": round(sum(r["latency_ms"] for r in arm_rows) / max(1, len(arm_rows)), 1),
        }

    out = {
        "model": model,
        "temperature": args.temperature,
        "max_tokens": args.max_tokens,
        "methodology": "single-turn pre-packaged proxy output evaluation (not autonomous multi-turn retrieval parity)",
        "summary": per_arm_summary,
        "cases": per_case_results,
    }
    Path(args.output).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(per_arm_summary, indent=2))


if __name__ == "__main__":
    main()
