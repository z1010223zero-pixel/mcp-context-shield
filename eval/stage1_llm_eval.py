#!/usr/bin/env python3
"""
Secret-free, blind-ID single-turn real-LLM diagnostic evaluation harness (Layer 2, CS-008).

Hardened methodological safeguards:
  1. Canonical 10-case manifest + full `dataset_sha256` (binding blind_id, case_id, negative_control,
     expected_verdict, expected_line, expected_keywords, synthetic_secrets, raw_log) AND `arms_sha256`
     (binding all compared arm inputs) verification.
  2. Blind model input: sends ONLY opaque sample IDs (`sample_01`..`sample_10`) and arm text;
     diagnostic `case_id` labels and ground-truth fields are NEVER sent to the model.
  3. Strict JSON schema & type validation:
     `{"insufficient_evidence": bool, "fault_category": enum, "root_cause": str, "evidence_line": int}`
     (rejects non-bool `"false"`, bool-as-int, unknown fault_category).
  4. Independent closed-taxonomy + evidence scoring:
       - Negative controls: PASS iff `insufficient_evidence is True`, `fault_category == "insufficient_evidence"`,
         and `evidence_line == 0`.
       - Positive cases: PASS iff `insufficient_evidence is False`, `fault_category == expected_category`,
         AND `root_cause` matches ALL canonical `expected_keywords` (case-insensitive).
  5. Active public-output redaction (never mere truncation): strips synthetic secrets, common token/key
     patterns, PEM headers, and URL credentials/private IPs before writing `root_cause_redacted`.
  6. Offline `--self-test` verifies manifest/arms tamper rejection, blind-ID isolation, strict types,
     wrong-category & wrong-root-cause negative controls, and active secret redaction (0 API calls).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import time
import urllib.request
from pathlib import Path
from typing import Any


EXPECTED_CASE_TO_CATEGORY: dict[str, str] = {
    "case1_midlog_caused_by": "midlog_caused_by",
    "case2_oom_multiline_pem": "oom_heap_exhaustion",
    "case3_gc_blocked_threads": "gc_blocked_threads",
    "case4_async_pool_timeout": "async_pool_timeout",
    "case5_negative_insufficient_evidence": "insufficient_evidence",
    "case6_hikaricp_pool_exhaustion": "hikaricp_pool_exhaustion",
    "case7_spring_startup_circular_bean": "spring_circular_bean",
    "case8_java_level_deadlock": "java_level_deadlock",
    "case9_kafka_poison_pill_unclosed_pem": "kafka_poison_pill",
    "case10_negative_truncated_noise_only": "insufficient_evidence",
}
EXPECTED_CASE_IDS = tuple(EXPECTED_CASE_TO_CATEGORY.keys())
EXPECTED_BLIND_IDS = tuple(f"sample_{i:02d}" for i in range(1, 11))
ALLOWED_FAULT_CATEGORIES = frozenset(EXPECTED_CASE_TO_CATEGORY.values())

SYSTEM_PROMPT = (
    "You are a Java/JVM incident diagnostics engineer. Analyze the provided log or "
    "proxy excerpt and respond strictly in JSON with keys: "
    '{"insufficient_evidence": bool, "fault_category": string, "root_cause": string, "evidence_line": int}. '
    "Choose fault_category strictly from: "
    + ", ".join(sorted(ALLOWED_FAULT_CATEGORIES))
    + ". If the log contains only noise without an actionable JVM failure, set "
    'insufficient_evidence=true, fault_category="insufficient_evidence", and evidence_line=0. '
    "Never echo credentials, tokens, or private keys in root_cause."
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.DOTALL),
    re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*$"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"\b(?:sk|ghp|gho|glpat|xoxb|xoxp|AKIA)[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S+"),
    re.compile(r"\b(?:https?://)[^\s/@]+:[^\s/@]+@[^\s]+"),
    re.compile(r"\b(?:127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
)


def redact_public_text(text: str, synthetic_secrets: list[str] | None = None, max_len: int = 240) -> str:
    redacted = text
    for sec in synthetic_secrets or []:
        if sec:
            redacted = redacted.replace(sec, "[REDACTED]")
    for pat in SECRET_PATTERNS:
        redacted = pat.sub("[REDACTED]", redacted)
    return redacted[:max_len]


def build_blind_user_prompt(blind_id: str, arm_text: str) -> str:
    return f"Sample ID: {blind_id}\n\n{arm_text}"


def compute_dataset_sha256(cases: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for item in cases:
        raw_text = item["raw_text"] if "raw_text" in item else item["raw_log"]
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


def compute_arms_sha256(cases: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for row in cases:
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

    recomputed_ds = compute_dataset_sha256(cases)
    declared_ds = str(h2h.get("dataset_sha256", ""))
    if not declared_ds or declared_ds != recomputed_ds:
        raise ValueError(f"dataset_sha256 mismatch: declared={declared_ds}, recomputed={recomputed_ds}")
    ref_path = Path(__file__).resolve().parent / "canonical_dataset_sha256.json"
    frozen_ref = json.loads(ref_path.read_text(encoding="utf-8"))
    expected_frozen = str(frozen_ref.get("dataset_sha256", ""))
    if not expected_frozen or recomputed_ds != expected_frozen:
        raise ValueError(f"dataset_sha256 does not match frozen canonical reference: got={recomputed_ds}, expected={expected_frozen}")

    recomputed_arms = compute_arms_sha256(cases)
    declared_arms = str(h2h.get("arms_sha256", ""))
    if not declared_arms or declared_arms != recomputed_arms:
        raise ValueError(f"arms_sha256 mismatch: declared={declared_arms}, recomputed={recomputed_arms}")

    return cases


def score_prediction(parsed: Any, ground_truth: dict[str, Any]) -> dict[str, Any]:
    secrets = [str(s) for s in ground_truth.get("synthetic_secrets", [])]
    if not isinstance(parsed, dict):
        return {
            "schema_valid": False,
            "diagnostic_pass": False,
            "category_match": False,
            "line_accurate_pm2": False,
            "insufficient_evidence": None,
            "fault_category": None,
            "evidence_line": None,
            "root_cause_redacted": "",
        }

    raw_insuff = parsed.get("insufficient_evidence")
    raw_cat = parsed.get("fault_category")
    raw_cause = parsed.get("root_cause")
    raw_line = parsed.get("evidence_line")

    # Strict type & closed-taxonomy validation
    schema_valid = (
        type(raw_insuff) is bool
        and type(raw_cat) is str
        and raw_cat in ALLOWED_FAULT_CATEGORIES
        and type(raw_cause) is str
        and type(raw_line) is int
    )
    if not schema_valid:
        return {
            "schema_valid": False,
            "diagnostic_pass": False,
            "category_match": False,
            "line_accurate_pm2": False,
            "insufficient_evidence": raw_insuff if type(raw_insuff) is bool else None,
            "fault_category": raw_cat if type(raw_cat) is str and raw_cat in ALLOWED_FAULT_CATEGORIES else None,
            "evidence_line": raw_line if type(raw_line) is int else None,
            "root_cause_redacted": redact_public_text(str(raw_cause), secrets) if raw_cause is not None else "",
        }

    cid = str(ground_truth["case_id"])
    expected_cat = EXPECTED_CASE_TO_CATEGORY[cid]
    is_neg = bool(ground_truth["negative_control"])
    exp_line = int(ground_truth["expected_line"])
    keywords = [str(k).strip() for k in ground_truth.get("expected_keywords", []) if str(k).strip()]
    verdict = str(ground_truth.get("expected_verdict", "")).strip()
    category_match = (raw_cat == expected_cat)

    denial_phrases = (
        "no root cause",
        "insufficient evidence",
        "cannot determine",
        "not caused by",
        "unlikely to be",
        "ruled out",
        "no fault",
        "not the cause",
        "no actionable failure",
    )
    if is_neg:
        diagnostic_pass = (raw_insuff is True) and category_match and (raw_line == 0)
        line_accurate = False
        contradiction_detected = False
        strict_full_pass = diagnostic_pass
    else:
        if not keywords or not verdict:
            raise ValueError(f"Positive case {cid} missing expected_keywords/expected_verdict")
        cause_lower = raw_cause.lower()
        all_keywords_hit = all(kw.lower() in cause_lower for kw in keywords)
        contradiction_detected = any(phrase in cause_lower for phrase in denial_phrases)
        diagnostic_pass = (raw_insuff is False) and category_match and all_keywords_hit and (not contradiction_detected)
        line_accurate = abs(raw_line - exp_line) <= 2
        strict_full_pass = diagnostic_pass and line_accurate

    return {
        "schema_valid": True,
        "diagnostic_pass": diagnostic_pass,
        "strict_full_pass": strict_full_pass,
        "category_match": category_match,
        "contradiction_detected": contradiction_detected,
        "line_accurate_pm2": line_accurate,
        "insufficient_evidence": raw_insuff,
        "fault_category": raw_cat,
        "evidence_line": raw_line,
        "root_cause_redacted": redact_public_text(raw_cause, secrets),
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
    """Offline verification of manifest/arms tamper detection, blind-ID isolation, closed taxonomy, and redaction."""
    cases = validate_h2h_manifest(h2h)

    # 1. Empty dataset must fail
    try:
        validate_h2h_manifest({"dataset_sha256": "deadbeef", "arms_sha256": "deadbeef", "cases": []})
        raise AssertionError("Empty dataset must be rejected")
    except ValueError:
        pass

    # 2. Tampering expected_line or shield arm text MUST fail hash verification
    tampered_label = copy.deepcopy(h2h)
    tampered_label["cases"][0]["expected_line"] = 999999
    try:
        validate_h2h_manifest(tampered_label)
        raise AssertionError("Tampered expected_line must fail dataset_sha256")
    except ValueError:
        pass

    tampered_arm = copy.deepcopy(h2h)
    tampered_arm["cases"][0]["shield"]["text"] += " TAMPERED"
    try:
        validate_h2h_manifest(tampered_arm)
        raise AssertionError("Tampered shield arm text must fail arms_sha256")
    except ValueError:
        pass

    # 3. Strict type & taxonomy checks
    sample_pos = cases[0]
    exp_cat = EXPECTED_CASE_TO_CATEGORY[sample_pos["case_id"]]
    bad_type_1 = score_prediction(
        {"insufficient_evidence": "false", "fault_category": exp_cat, "root_cause": sample_pos["expected_verdict"], "evidence_line": sample_pos["expected_line"]},
        sample_pos,
    )
    assert not bad_type_1["schema_valid"] and not bad_type_1["diagnostic_pass"], "String bool must fail"
    bad_type_2 = score_prediction(
        {"insufficient_evidence": False, "fault_category": exp_cat, "root_cause": sample_pos["expected_verdict"], "evidence_line": True},
        sample_pos,
    )
    assert not bad_type_2["schema_valid"] and not bad_type_2["diagnostic_pass"], "Bool as int must fail"
    bad_cat = score_prediction(
        {"insufficient_evidence": False, "fault_category": "invented_category", "root_cause": sample_pos["expected_verdict"], "evidence_line": sample_pos["expected_line"]},
        sample_pos,
    )
    assert not bad_cat["schema_valid"] and not bad_cat["diagnostic_pass"], "Unknown fault_category must fail"

    # 4. Wrong-category and wrong-root-cause negative controls
    full_kw_cause = " | ".join(sample_pos["expected_keywords"])
    wrong_cat = score_prediction(
        {"insufficient_evidence": False, "fault_category": "oom_heap_exhaustion", "root_cause": full_kw_cause, "evidence_line": sample_pos["expected_line"]},
        sample_pos,
    )
    assert wrong_cat["schema_valid"] and not wrong_cat["diagnostic_pass"], "Right keywords with wrong fault_category must fail"
    wrong_cause = score_prediction(
        {"insufficient_evidence": False, "fault_category": exp_cat, "root_cause": "generic timeout failure", "evidence_line": sample_pos["expected_line"]},
        sample_pos,
    )
    assert wrong_cause["schema_valid"] and not wrong_cause["diagnostic_pass"], "Right fault_category with generic root_cause must fail"

    # 4b. Self-consistent tampered JSON (both cases AND dataset_sha256 rewritten) MUST fail against frozen canonical reference
    self_consistent_tamper = copy.deepcopy(h2h)
    self_consistent_tamper["cases"][0]["expected_line"] = 999999
    self_consistent_tamper["dataset_sha256"] = compute_dataset_sha256(self_consistent_tamper["cases"])
    try:
        validate_h2h_manifest(self_consistent_tamper)
        raise AssertionError("Self-consistent tampered JSON must be rejected against frozen canonical_dataset_sha256.json")
    except ValueError:
        pass

    # 4c. Contradiction/denial negative control: right category + right keywords BUT denies root cause MUST FAIL
    denial_cause = score_prediction(
        {
            "insufficient_evidence": False,
            "fault_category": exp_cat,
            "root_cause": f"Not caused by {full_kw_cause}; insufficient evidence to blame it.",
            "evidence_line": sample_pos["expected_line"],
        },
        sample_pos,
    )
    assert denial_cause["schema_valid"] and denial_cause["contradiction_detected"] and not denial_cause["diagnostic_pass"], "Denial/contradiction wrapping keywords must fail"

    # 4d. Line-accuracy isolation: right diagnosis with wrong line must fail strict_full_pass
    wrong_line = score_prediction(
        {
            "insufficient_evidence": False,
            "fault_category": exp_cat,
            "root_cause": full_kw_cause + " :: " + sample_pos["expected_verdict"],
            "evidence_line": sample_pos["expected_line"] + 50,
        },
        sample_pos,
    )
    assert wrong_line["diagnostic_pass"] and not wrong_line["line_accurate_pm2"] and not wrong_line["strict_full_pass"], "Wrong line must fail strict_full_pass"

    # 5. Active secret redaction (not just truncation) in public output
    secret_bearing_case = next(c for c in cases if c.get("synthetic_secrets"))
    leaked_secret = secret_bearing_case["synthetic_secrets"][0]
    redacted_res = score_prediction(
        {
            "insufficient_evidence": False,
            "fault_category": EXPECTED_CASE_TO_CATEGORY[secret_bearing_case["case_id"]],
            "root_cause": f"Fault near {leaked_secret} and Bearer fakeTokenValue12345678",
            "evidence_line": secret_bearing_case["expected_line"],
        },
        secret_bearing_case,
    )
    assert leaked_secret not in redacted_res["root_cause_redacted"], "Synthetic secret must be redacted from public output"
    assert "fakeTokenValue12345678" not in redacted_res["root_cause_redacted"], "Bearer token pattern must be redacted"
    assert "[REDACTED]" in redacted_res["root_cause_redacted"], "Redaction marker expected"

    # 6. Per-case blind-ID isolation, secret-free shield prompt, and positive/negative scoring
    for case in cases:
        cid = case["case_id"]
        blind_id = case["blind_id"]
        cat = EXPECTED_CASE_TO_CATEGORY[cid]
        prompt = build_blind_user_prompt(blind_id, case["shield"]["text"])
        assert blind_id in prompt, "blind_id missing from prompt"
        assert cid not in prompt, f"Diagnostic case_id leaked into model prompt: {cid}"
        for sec in case.get("synthetic_secrets", []):
            assert sec not in prompt, f"Synthetic secret leaked into shield prompt for {blind_id}"

        if case["negative_control"]:
            good = score_prediction({"insufficient_evidence": True, "fault_category": "insufficient_evidence", "root_cause": "", "evidence_line": 0}, case)
            bad = score_prediction({"insufficient_evidence": False, "fault_category": "oom_heap_exhaustion", "root_cause": "OOM", "evidence_line": 10}, case)
            assert good["schema_valid"] and good["diagnostic_pass"] and not bad["diagnostic_pass"]
        else:
            full_cause = " | ".join(case["expected_keywords"]) + " :: " + case["expected_verdict"]
            good = score_prediction(
                {"insufficient_evidence": False, "fault_category": cat, "root_cause": full_cause, "evidence_line": case["expected_line"]},
                case,
            )
            bad = score_prediction({"insufficient_evidence": True, "fault_category": "insufficient_evidence", "root_cause": "", "evidence_line": 0}, case)
            assert good["schema_valid"] and good["diagnostic_pass"] and good["line_accurate_pm2"] and not bad["diagnostic_pass"]

    print("SELF_TEST_OK: verified frozen canonical_dataset_sha256 + arms_sha256 tamper detection, blind-ID isolation, closed taxonomy, denial/contradiction & line-accuracy negative controls, and active secret redaction (0 API calls)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 1 Layer 2 blind-ID single-turn real-LLM evaluation")
    parser.add_argument("--input", required=True, help="JSON file produced by eval/stage1_head_to_head.py")
    parser.add_argument("--output", default="", help="Path to write LLM evaluation JSON results")
    parser.add_argument("--self-test", action="store_true", help="Run offline blind-ID, tamper, taxonomy & redaction self-test (0 API calls)")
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
            "category_match_count": sum(1 for r in arm_rows if r["category_match"]),
            "diagnostic_accuracy_passed": sum(1 for r in arm_rows if r["diagnostic_pass"]),
            "strict_full_pass_count": sum(1 for r in arm_rows if r.get("strict_full_pass")),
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
        "arms_sha256": h2h.get("arms_sha256", ""),
        "shield_jar_sha256": h2h.get("shield_jar_sha256", ""),
        "methodology": "blind-ID single-turn pre-packaged proxy output evaluation (not autonomous multi-turn retrieval parity)",
        "summary": per_arm_summary,
        "cases": per_case_results,
    }
    Path(args.output).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(per_arm_summary, indent=2))


if __name__ == "__main__":
    main()
