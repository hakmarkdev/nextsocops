#!/usr/bin/env python3
"""NextSOCOps held-out evaluation and structural scorer (ported from Milestone 1)."""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
import time
import urllib.request
from pathlib import Path

SYSTEM_PROMPT = """You are a SOC vulnerability applicability extractor. Read the labeled local finding snippets (F1, F2, ...) and external advisory snippets (V1, V2, ...). Output a single raw JSON object with exactly three keys:
- "applicability": one of "affected", "unaffected", or "unknown"
- "evidence_ids": array of snippet IDs from the input that justify the decision
- "missing": array of short strings naming missing LOCAL asset/version/OS/configuration facts (use [] when local facts suffice or when "unknown" is caused by conflicting, unrelated, or criteria-less external advisories)

Rules:
- Cite only snippet IDs present in the input.
- A KEV listing or active exploitation note never overrides a missing local installed version or configuration fact; return "unknown" with the missing local fact.
- Official Linux distro security advisories (USN, RHSA, DSA) for the host's OS release take precedence over generic upstream semver ranges.
- Output JSON only."""

VALID_APPLICABILITY = {"affected", "unaffected", "unknown"}
VALID_ARMS = {
    "evidence_only_slm",
    "tavily_plus_slm",
    "tavily_plus_neon",
    "tavily_slm_decision1_neon",
    "rules_only_router",
}
ID_RE = re.compile(r"\[([FV]\d+)\]")


def extract_bundle_ids(bundle: str) -> set[str]:
    return set(ID_RE.findall(bundle))


def validate_prediction(raw: str, bundle_ids: set[str]) -> tuple[bool, dict | None, list[str]]:
    errors: list[str] = []
    text = raw.strip()
    if not (text.startswith("{") and text.endswith("}")):
        return False, None, ["output is not a raw JSON object"]
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return False, None, [f"invalid JSON: {exc}"]

    if not isinstance(parsed, dict):
        return False, None, ["parsed JSON is not an object"]
    if set(parsed.keys()) != {"applicability", "evidence_ids", "missing"}:
        errors.append(f"unexpected keys: {sorted(parsed.keys())}")
    if parsed.get("applicability") not in VALID_APPLICABILITY:
        errors.append(f"invalid applicability: {parsed.get('applicability')}")
    ev_ids = parsed.get("evidence_ids")
    if not isinstance(ev_ids, list) or not all(isinstance(x, str) for x in ev_ids):
        errors.append("evidence_ids must be list[str]")
    else:
        invented = [x for x in ev_ids if x not in bundle_ids]
        if invented:
            errors.append(f"invented evidence_ids: {invented}")
    missing = parsed.get("missing")
    if not isinstance(missing, list) or not all(isinstance(x, str) for x in missing):
        errors.append("missing must be list[str]")

    return len(errors) == 0, parsed, errors


def load_cases(path: Path) -> list[dict]:
    cases = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        cases.append(row)
        bundle_ids = extract_bundle_ids(row["bundle"])
        ok, _, errs = validate_prediction(json.dumps(row["expected"]), bundle_ids)
        if not ok:
            raise ValueError(f"Invalid fixture on line {line_no} ({row.get('id')}): {errs}")
    return cases


def call_openai_compatible(base_url: str, model: str, bundle: str, timeout: float) -> tuple[str, float]:
    url = f"{base_url.rstrip('/')}/chat/completions"
    payload = json.dumps(
        {
            "model": model,
            "temperature": 0.0,
            "max_tokens": 256,
            "chat_template_kwargs": {"enable_thinking": False},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": bundle},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    content = data["choices"][0]["message"]["content"]
    return content, elapsed_ms


def main() -> int:
    parser = argparse.ArgumentParser(description="Score NextSOCOps held-out evaluation cases")
    parser.add_argument(
        "--cases",
        type=Path,
        default=Path(__file__).parent / "cases.jsonl",
        help="Path to held-out cases JSONL",
    )
    parser.add_argument(
        "--validate-fixtures",
        action="store_true",
        help="Validate cases.jsonl structure and exit without calling a model",
    )
    parser.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    parser.add_argument("--model", default="nextsocops-4b-it2.gguf")
    parser.add_argument("--arm", choices=sorted(VALID_ARMS), default="tavily_plus_slm")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    cases = load_cases(args.cases)
    by_family: dict[str, int] = {}
    for c in cases:
        by_family[c["family"]] = by_family.get(c["family"], 0) + 1

    if args.validate_fixtures:
        print(f"Validated {len(cases)} held-out cases across {len(by_family)} families:")
        for fam, count in sorted(by_family.items()):
            print(f"  - {fam}: {count}")
        return 0

    schema_valid = 0
    app_correct = 0
    exact_structural = 0
    invented_total = 0
    abstentions = 0
    latencies: list[float] = []

    for c in cases:
        bundle_ids = extract_bundle_ids(c["bundle"])
        raw, ms = call_openai_compatible(args.base_url, args.model, c["bundle"], args.timeout)
        latencies.append(ms)
        ok, pred, errs = validate_prediction(raw, bundle_ids)
        if ok and pred is not None:
            schema_valid += 1
            if pred["applicability"] == "unknown":
                abstentions += 1
            exp = c["expected"]
            if pred["applicability"] == exp["applicability"]:
                app_correct += 1
            if (
                pred["applicability"] == exp["applicability"]
                and set(pred["evidence_ids"]) == set(exp["evidence_ids"])
                and bool(pred["missing"]) == bool(exp["missing"])
            ):
                exact_structural += 1
        else:
            if any("invented" in e for e in errs):
                invented_total += 1

    n = len(cases)
    p50 = statistics.median(latencies) if latencies else 0.0
    p95 = sorted(latencies)[int(0.95 * (n - 1))] if latencies else 0.0
    print(
        json.dumps(
            {
                "arm": args.arm,
                "model": args.model,
                "cases": n,
                "schema_valid": f"{schema_valid}/{n} ({schema_valid/n:.3f})",
                "applicability_accuracy": f"{app_correct}/{n} ({app_correct/n:.3f})",
                "structural_match": f"{exact_structural}/{n} ({exact_structural/n:.3f})",
                "invented_id_cases": invented_total,
                "abstentions": abstentions,
                "p50_ms": round(p50, 1),
                "p95_ms": round(p95, 1),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
