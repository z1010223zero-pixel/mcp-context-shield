#!/usr/bin/env python3
"""
Secret-free, blind-ID single-turn real-LLM diagnostic evaluation harness (Layer 2, CS-008).

Key methodological safeguards:
  1. Blind model input: sends ONLY opaque sample IDs (`sample_01`..`sample_10`) and the
     arm text to the model. Diagnostic `case_id` labels and ground-truth fields are NEVER
     included in any prompt.
  2. Separated ground-truth scoring: deterministically scores each model output against
     explicit criteria:
       - Negative controls: PASS iff `insufficient_evidence == true` and `evidence_line == 0`.
       - Positive cases: PASS iff `insufficient_evidence == false` and model `root_cause`
         contains at least one canonical diagnostic keyword from ground truth (case-insensitive).
       - Line accuracy (±2): positive cases where `abs(evidence_line - expected_line) <= 2`.
  3. Sanitized per-case output & actual billed prompt/completion/total token accounting.
  4. Offline `--self-test` mode verifies blind-ID isolation and deterministic scoring with zero API calls.

Environment variables required for live mode (never hardcoded):
  - LLM_BASE_URL
  - LLM_MODEL
  - LLM_API_KEY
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


def build_blind_user_prompt(blind_id: str, arm_text: str) -> str:
    return f"Sample ID: {blind_id}\n\n{arm_text}"


def score_prediction(parsed: dict[str, Any], ground_truth: dict[str, Any]) -> dict[str, Any]:
    is_neg = bool(ground_truth["negative_control"])
    exp_line = int(ground_truth.get("expected_line", 0))
    keywords = [str(k) for k in ground_truth.get("expected_keywords", []) if str(k).strip()]

    pred_insuff = bool(parsed.get("insufficient_evidence", False))
    pred_cause = str(parsed.get("root_cause", ""))
    try:
        pred_line = int(parsed.get("evidence_line", 0))
    except (TypeError, ValueError):
        pred_line = -1

    if is_neg:
        diagnostic_pass = pred_insuff and pred_line == 0
        line_accurate = False
    else:
        cause_lower = pred_cause.lower()
        keyword_hit = any(kw.lower() in cause_lower for kw in keywords) if keywords else bool(pred_cause.strip())
        diagnostic_pass = (not pred_insuff) and keyword_hit
        line_accurate = abs(pred_line - exp_line) <= 2

    return {
        "diagnostic_pass": diagnostic_pass,
        "line_accurate_pm2": line_accurate,
        "insufficient_evidence": pred_insuff,
        "evidence_line": pred_line,
        "root_cause_sanitized": pred_cause[:240],
    }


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
    pt = int(usage.get("prompt_tokens", 0))
    ct = int(usage.get("completion_tokens", 0))
    return {
        "parsed": json.loads(content),
        "prompt_tokens": pt,
        "completion_tokens": ct,
        "total_tokens": int(usage.get("total_tokens", pt + ct)),
        "latency_ms": round(elapsed_ms, 1),
    }


def run_self_test(h2h: dict[str, Any]) -> None:
    """Offline verification of blind-ID prompt isolation and deterministic scoring (0 API calls)."""
    for case in h2h["cases"]:
        cid = case["case_id"]
        blind_id = case["blind_id"]
        prompt = build_blind_user_prompt(blind_id, case["shield"]["text"])
        assert blind_id in prompt, "blind_id missing from prompt"
        assert cid not in prompt, f"Diagnostic case_id leaked into model prompt: {cid}"
        # Verify synthetic secrets never appear in shield prompt
        for sec in case.get("synthetic_secrets", []):
            assert sec not in prompt, f"Synthetic secret leaked into shield prompt for {blind_id}"

        # Verify positive/negative scoring logic
        if case["negative_control"]:
            good = score_prediction({"insufficient_evidence": True, "root_cause": "", "evidence_line": 0}, case)
            bad = score_prediction({"insufficient_evidence": False, "root_cause": "OOM", "evidence_line": 10}, case)
            assert good["diagnostic_pass"] and not bad["diagnostic_pass"]
        else:
            kw = case["expected_keywords"][0]
            good = score_prediction(
                {"insufficient_evidence": False, "root_cause": f"Found {kw}", "evidence_line": case["expected_line"]},
                case,
            )
            bad = score_prediction({"insufficient_evidence": True, "root_cause": "", "evidence_line": 0}, case)
            assert good["diagnostic_pass"] and good["line_accurate_pm2"] and not bad["diagnostic_pass"]
    print(f"SELF_TEST_OK: verified blind-ID isolation & scoring across {len(h2h['cases'])} cases (0 API calls)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 1 Layer 2 blind-ID single-turn real-LLM evaluation")
    parser.add_argument("--input", required=True, help="JSON file produced by eval/stage1_head_to_head.py")
    parser.add_argument("--output", default="", help="Path to write LLM evaluation JSON results")
    parser.add_argument("--self-test", action="store_true", help="Run offline blind-ID & scoring self-test (0 API calls)")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--max-tokens", type=int, default=350)
    args = parser.parse_args()

    h2h = json.loads(Path(args.input).read_text(encoding="utf-8"))
    if args.self_test:
        run_self_test(h2h)
        return

    if not args.output:
        raise SystemExit("--output is required in live evaluation mode")

    base_url = os.environ.get("LLM_BASE_URL", "").strip()
    model = os.environ.get("LLM_MODEL", "").strip()
    api_key = os.environ.get("LLM_API_KEY", "").strip()
    if not base_url or not model or not api_key:
        raise SystemExit("Missing required environment variables: LLM_BASE_URL, LLM_MODEL, LLM_API_KEY")

    arms = tuple(a for a in ("raw", "trunc_3200", "shield") if a == "raw" or a in h2h["cases"][0])
    per_arm_summary: dict[str, dict[str, Any]] = {}
    per_case_results: list[dict[str, Any]] = []

    for case in h2h["cases"]:
        blind_id = case["blind_id"]
        case_out: dict[str, Any] = {
            "blind_id": blind_id,
            "case_id": case["case_id"],
            "negative_control": bool(case["negative_control"]),
            "expected_line": int(case.get("expected_line", 0)),
            "arms": {},
        }
        for arm in arms:
            arm_text = case["raw_text"] if arm == "raw" else case[arm]["text"]
            blind_prompt = build_blind_user_prompt(blind_id, arm_text)
            res = call_chat_completions(
                base_url=base_url,
                api_key=api_key,
                model=model,
                user_content=blind_prompt,
                temperature=args.temperature,
                max_tokens=args.max_tokens,
            )
            scored = score_prediction(res["parsed"], case)
            case_out["arms"][arm] = {
                "prompt_tokens": res["prompt_tokens"],
                "completion_tokens": res["completion_tokens"],
                "total_tokens": res["total_tokens"],
                "latency_ms": res["latency_ms"],
                **scored,
            }
        per_case_results.append(case_out)

    for arm in arms:
        arm_rows = [c["arms"][arm] for c in per_case_results]
        per_arm_summary[arm] = {
            "diagnostic_accuracy_passed": sum(1 for r in arm_rows if r["diagnostic_pass"]),
            "diagnostic_accuracy_total": len(arm_rows),
            "line_accuracy_pm2_positive": sum(1 for r in arm_rows if r["line_accurate_pm2"]),
            "billed_prompt_tokens": sum(r["prompt_tokens"] for r in arm_rows),
            "billed_completion_tokens": sum(r["completion_tokens"] for r in arm_rows),
            "billed_total_tokens": sum(r["total_tokens"] for r in arm_rows),
            "avg_latency_ms": round(sum(r["latency_ms"] for r in arm_rows) / max(1, len(arm_rows)), 1),
        }

    out = {
        "model": model,
        "temperature": args.temperature,
        "max_tokens": args.max_tokens,
        "dataset_sha256": h2h.get("dataset_sha256", ""),
        "shield_jar_sha256": h2h.get("shield_jar_sha256", ""),
        "methodology": "blind-ID single-turn pre-packaged proxy output evaluation (not autonomous multi-turn retrieval parity)",
        "summary": per_arm_summary,
        "cases": per_case_results,
    }
    Path(args.output).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(per_arm_summary, indent=2))


if __name__ == "__main__":
    main()
