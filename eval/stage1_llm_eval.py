#!/usr/bin/env python3
"""
Secret-free, blind-ID single-turn real-LLM diagnostic evaluation harness (Layer 2, CS-008).

Hardened methodological safeguards:
  1. Canonical 10-case manifest & dataset SHA-256 verification (prevents empty/partial 0/0 false-green).
  2. Blind model input: sends ONLY opaque sample IDs (`sample_01`..`sample_10`) and arm text;
     diagnostic `case_id` labels and ground-truth fields are NEVER sent to the model.
  3. Strict JSON type validation (rejects non-bool `insufficient_evidence` such as string `"false"`,
     non-int or bool `evidence_line`, and non-str `root_cause`).
  4. Strict deterministic root-cause scoring:
       - Negative controls: PASS iff `insufficient_evidence is True` and `evidence_line == 0`.
       - Positive cases: PASS iff `insufficient_evidence is False` AND `root_cause` matches ALL
         canonical `expected_keywords` (case-insensitive) for that specific fault case (preventing
         generic cross-case keyword matches from passing wrong root causes).
  5. Offline `--self-test` verifies blind-ID isolation, empty-dataset rejection, strict type rejection,
     and wrong-root-cause negative controls with zero external API calls.
"""

from __future__ import annotations

import argparse
import hashlib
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


def build_blind_user_prompt(blind_id: str, arm_text: str) -> str:
    return f"Sample ID: {blind_id}\n\n{arm_text}"


def validate_h2h_manifest(h2h: Any) -> list[dict[str, Any]]:
    if not isinstance(h2h, dict) or not isinstance(h2h.get("cases"), list):
        raise ValueError("Input must be a JSON object with a 'cases' array")
    cases: list[dict[str, Any]] = h2h["cases"]
    if len(cases) != len(EXPECTED_CASE_IDS):
        raise ValueError(f"Expected exactly {len(EXPECTED_CASE_IDS)} canonical cases, got {len(cases)}")
    if tuple(c.get("case_id") for c in cases) != EXPECTED_CASE_IDS:
        raise ValueError("Canonical case_id manifest mismatch")
    if tuple(c.get("blind_id") for c in cases) != EXPECTED_BLIND_IDS:
        raise ValueError("Canonical blind_id manifest mismatch")
    h = hashlib.sha256()
    for c in cases:
        h.update(str(c["case_id"]).encode("utf-8"))
        h.update(b"\x00")
        h.update(str(c["raw_text"]).encode("utf-8"))
        h.update(b"\x00")
    recomputed = h.hexdigest()
    declared = str(h2h.get("dataset_sha256", ""))
    if not declared or declared != recomputed:
        raise ValueError(f"dataset_sha256 mismatch: declared={declared}, recomputed={recomputed}")
    return cases


def score_prediction(parsed: Any, ground_truth: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(parsed, dict):
        return {
            "schema_valid": False,
            "diagnostic_pass": False,
            "line_accurate_pm2": False,
            "insufficient_evidence": None,
            "evidence_line": None,
            "root_cause_sanitized": "",
        }

    raw_insuff = parsed.get("insufficient_evidence")
    raw_cause = parsed.get("root_cause")
    raw_line = parsed.get("evidence_line")

    # Strict type checking (NO truthy bool("false") coercion and NO bool-as-int acceptance)
    schema_valid = (
        type(raw_insuff) is bool
        and type(raw_cause) is str
        and type(raw_line) is int
    )
    if not schema_valid:
        return {
            "schema_valid": False,
            "diagnostic_pass": False,
            "line_accurate_pm2": False,
            "insufficient_evidence": raw_insuff if type(raw_insuff) is bool else None,
            "evidence_line": raw_line if type(raw_line) is int else None,
            "root_cause_sanitized": str(raw_cause)[:240] if raw_cause is not None else "",
        }

    is_neg = bool(ground_truth["negative_control"])
    exp_line = int(ground_truth["expected_line"])
    keywords = [str(k).strip() for k in ground_truth.get("expected_keywords", []) if str(k).strip()]
    verdict = str(ground_truth.get("expected_verdict", "")).strip()

    if is_neg:
        diagnostic_pass = (raw_insuff is True) and (raw_line == 0)
        line_accurate = False
    else:
        if not keywords or not verdict:
            raise ValueError(f"Positive case {ground_truth.get('case_id')} missing expected_keywords/expected_verdict")
        cause_lower = raw_cause.lower()
        # Require ALL canonical fault-specific keywords to prevent generic cross-case false positives
        all_keywords_hit = all(kw.lower() in cause_lower for kw in keywords)
        diagnostic_pass = (raw_insuff is False) and all_keywords_hit
        line_accurate = abs(raw_line - exp_line) <= 2

    return {
        "schema_valid": True,
        "diagnostic_pass": diagnostic_pass,
        "line_accurate_pm2": line_accurate,
        "insufficient_evidence": raw_insuff,
        "evidence_line": raw_line,
        "root_cause_sanitized": raw_cause[:240],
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
    """Offline verification of manifest, blind-ID isolation, strict typing, and wrong-root-cause rejection."""
    cases = validate_h2h_manifest(h2h)

    # 1. Empty / partial dataset must fail manifest validation (no 0/0 false-green)
    try:
        validate_h2h_manifest({"dataset_sha256": "deadbeef", "cases": []})
        raise AssertionError("Empty dataset must be rejected")
    except ValueError:
        pass

    # 2. Strict type checks must reject string "false" and bool-as-int
    sample_pos = cases[0]
    bad_type_1 = score_prediction({"insufficient_evidence": "false", "root_cause": sample_pos["expected_verdict"], "evidence_line": sample_pos["expected_line"]}, sample_pos)
    assert not bad_type_1["schema_valid"] and not bad_type_1["diagnostic_pass"], "String bool must fail"
    bad_type_2 = score_prediction({"insufficient_evidence": False, "root_cause": sample_pos["expected_verdict"], "evidence_line": True}, sample_pos)
    assert not bad_type_2["schema_valid"] and not bad_type_2["diagnostic_pass"], "Bool as int must fail"

    # 3. Wrong-root-cause negative control: Case 2's verdict fed to Case 1 MUST FAIL
    wrong_cause = score_prediction(
        {"insufficient_evidence": False, "root_cause": cases[1]["expected_verdict"], "evidence_line": sample_pos["expected_line"]},
        sample_pos,
    )
    assert wrong_cause["schema_valid"] and not wrong_cause["diagnostic_pass"], "Cross-case wrong root cause must fail"
    generic_cause = score_prediction(
        {"insufficient_evidence": False, "root_cause": "RuntimeException timeout error", "evidence_line": sample_pos["expected_line"]},
        sample_pos,
    )
    assert generic_cause["schema_valid"] and not generic_cause["diagnostic_pass"], "Generic vague root cause must fail"

    # 4. Per-case blind-ID isolation, secret-free shield prompt, and positive/negative scoring
    for case in cases:
        cid = case["case_id"]
        blind_id = case["blind_id"]
        prompt = build_blind_user_prompt(blind_id, case["shield"]["text"])
        assert blind_id in prompt, "blind_id missing from prompt"
        assert cid not in prompt, f"Diagnostic case_id leaked into model prompt: {cid}"
        for sec in case.get("synthetic_secrets", []):
            assert sec not in prompt, f"Synthetic secret leaked into shield prompt for {blind_id}"

        if case["negative_control"]:
            good = score_prediction({"insufficient_evidence": True, "root_cause": "", "evidence_line": 0}, case)
            bad = score_prediction({"insufficient_evidence": False, "root_cause": "OOM", "evidence_line": 10}, case)
            assert good["schema_valid"] and good["diagnostic_pass"] and not bad["diagnostic_pass"]
        else:
            full_cause = " | ".join(case["expected_keywords"]) + " :: " + case["expected_verdict"]
            good = score_prediction(
                {"insufficient_evidence": False, "root_cause": full_cause, "evidence_line": case["expected_line"]},
                case,
            )
            bad = score_prediction({"insufficient_evidence": True, "root_cause": "", "evidence_line": 0}, case)
            assert good["schema_valid"] and good["diagnostic_pass"] and good["line_accurate_pm2"] and not bad["diagnostic_pass"]

    print(f"SELF_TEST_OK: verified canonical 10-case manifest, blind-ID isolation, strict schema types, and wrong-root-cause rejection (0 API calls)")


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

    cases = validate_h2h_manifest(h2h)
    base_url = os.environ.get("LLM_BASE_URL", "").strip()
    model = os.environ.get("LLM_MODEL", "").strip()
    api_key = os.environ.get("LLM_API_KEY", "").strip()
    if not base_url or not model or not api_key:
        raise SystemExit("Missing required environment variables: LLM_BASE_URL, LLM_MODEL, LLM_API_KEY")

    arms = tuple(a for a in ("raw", "trunc_3200", "shield") if a == "raw" or a in cases[0])
    per_arm_summary: dict[str, dict[str, Any]] = {}
    per_case_results: list[dict[str, Any]] = []

    for case in cases:
        blind_id = case["blind_id"]
        case_out: dict[str, Any] = {
            "blind_id": blind_id,
            "case_id": case["case_id"],
            "negative_control": bool(case["negative_control"]),
            "expected_line": int(case["expected_line"]),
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
            "schema_valid_count": sum(1 for r in arm_rows if r["schema_valid"]),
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
