"""Offline inference, structural JSON validation, and demo runner for NextSOCOps Milestone 1.

Usage:
  # Single built-in missing-version offline proof case (F3 + V1/N1)
  .venv/bin/python eval/offline_demo.py

  # Single custom bundle file
  .venv/bin/python eval/offline_demo.py --bundle path/to/bundle.txt

  # Batch-score frozen test.jsonl with structural JSON checks and latency stats
  .venv/bin/python eval/offline_demo.py --test-file test.jsonl --show
"""
import argparse
import hashlib
import json
import re
import time
from pathlib import Path

from openai import OpenAI

VALID_APPLICABILITY = {"affected", "unaffected", "unknown"}
EXPECTED_KEYS = {"applicability", "evidence_ids", "missing"}
ID_PATTERN = re.compile(r"\[([A-Za-z][A-Za-z0-9_-]{0,15})\]")

DEFAULT_OFFLINE_CASE = (
    "Finding [F3]: Host edge-01 runs OpenSSH sshd (exact package version and OS release not recorded; "
    "observed 2026-11-28T15:40:00Z).\n"
    "Advisory [V1] (access.redhat.com, retrieved 2026-11-28T15:59:09Z): CVE-2024-6387 affects RHEL 9; "
    "RHEL 6, 7, and 8 utilize an older version of OpenSSH which was never affected.\n"
    "Advisory [N1] (nvd.nist.gov, retrieved 2026-11-28T15:59:09Z): NVD-CVE-2024-6387 lists OpenSSH Affected 8.5p1 <=9.7p1."
)


def extract_input_ids(bundle_text: str) -> set[str]:
    return set(ID_PATTERN.findall(bundle_text))


def validate_prediction(raw_text: str, allowed_ids: set[str]) -> tuple[bool, dict | None, list[str]]:
    errors: list[str] = []
    text = raw_text.strip()
    if text.startswith("```"):
        errors.append("output wrapped in markdown code fence")
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        return False, None, errors + [f"invalid JSON: {exc}"]

    if not isinstance(obj, dict):
        return False, None, errors + ["JSON root is not an object"]
    if set(obj.keys()) != EXPECTED_KEYS:
        return False, None, errors + [f"unexpected keys: {sorted(obj.keys())}"]
    if obj.get("applicability") not in VALID_APPLICABILITY:
        errors.append(f"invalid applicability: {obj.get('applicability')!r}")

    ev_ids = obj.get("evidence_ids")
    if not isinstance(ev_ids, list) or not all(isinstance(x, str) for x in ev_ids):
        errors.append("evidence_ids must be a list of strings")
    else:
        unknown = [x for x in ev_ids if x not in allowed_ids]
        if unknown:
            errors.append(f"unknown citation IDs: {unknown}")

    missing = obj.get("missing")
    if not isinstance(missing, list) or not all(isinstance(x, str) for x in missing):
        errors.append("missing must be a list of strings")

    return len(errors) == 0, obj, errors


def structural_match(pred: dict, ref: dict) -> tuple[bool, dict[str, bool]]:
    app_ok = pred["applicability"] == ref["applicability"]
    ev_ok = set(pred["evidence_ids"]) == set(ref["evidence_ids"])
    miss_ok = {s.strip().lower() for s in pred["missing"]} == {s.strip().lower() for s in ref["missing"]}
    return (app_ok and ev_ok and miss_ok), {
        "applicability": app_ok,
        "evidence_ids": ev_ok,
        "missing": miss_ok,
    }


def query_model(client: OpenAI, system_prompt: str, user_text: str, max_tokens: int) -> tuple[str, float]:
    t0 = time.perf_counter()
    resp = client.chat.completions.create(
        model="local",
        temperature=0,
        max_tokens=max_tokens,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_text},
        ],
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    content = (resp.choices[0].message.content or "").strip()
    return content, elapsed_ms


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--job-description", default=str(root / "job_description.json"))
    ap.add_argument("--port", default="8080")
    ap.add_argument("--max-tokens", type=int, default=512)
    ap.add_argument("--bundle", help="Path to a single evidence bundle text file")
    ap.add_argument("--test-file", help="Path to test.jsonl for batch evaluation")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args()

    system_prompt = json.loads(Path(args.job_description).read_text())["task_description"]
    client = OpenAI(base_url=f"http://127.0.0.1:{args.port}/v1", api_key="EMPTY")

    if args.test_file:
        test_path = Path(args.test_file)
        if not test_path.is_absolute():
            test_path = root / test_path
        rows = [json.loads(line) for line in test_path.read_text().splitlines() if line.strip()][: args.limit]
        digest = hashlib.sha256(test_path.read_bytes()).hexdigest()[:16]
        valid_count = 0
        invented_id_count = 0
        exact_struct_count = 0
        app_match_count = 0
        latencies: list[float] = []

        for idx, row in enumerate(rows, 1):
            msgs = row["messages"]
            user_text = next(m["content"] for m in msgs if m["role"] == "user")
            ref = json.loads(next(m["content"] for m in msgs if m["role"] == "assistant"))
            raw_out, ms = query_model(client, system_prompt, user_text, args.max_tokens)
            latencies.append(ms)
            allowed = extract_input_ids(user_text)
            ok, pred, errs = validate_prediction(raw_out, allowed)
            if ok:
                valid_count += 1
                matched, detail = structural_match(pred, ref)
                exact_struct_count += int(matched)
                app_match_count += int(detail["applicability"])
            else:
                if any("unknown citation IDs" in e for e in errs):
                    invented_id_count += 1
            if args.show:
                print(f"[{idx}/{len(rows)}] {ms:.0f} ms | valid={ok} | errs={errs}")
                print(f"  ref:  {ref}")
                print(f"  pred: {pred if pred is not None else raw_out[:200]}")

        lat_sorted = sorted(latencies)
        p50 = lat_sorted[len(lat_sorted) // 2] if lat_sorted else 0.0
        p95 = lat_sorted[min(len(lat_sorted) - 1, int(0.95 * len(lat_sorted)))] if lat_sorted else 0.0
        n = len(rows) or 1
        print(
            f"{test_path.name} (sha256:{digest}, n={len(rows)}): "
            f"schema_valid={valid_count}/{len(rows)} ({valid_count/n:.3f}), "
            f"applicability={app_match_count}/{len(rows)} ({app_match_count/n:.3f}), "
            f"structural_match={exact_struct_count}/{len(rows)} ({exact_struct_count/n:.3f}), "
            f"invented_ids={invented_id_count}, p50={p50:.0f} ms, p95={p95:.0f} ms"
        )
        return

    bundle_text = Path(args.bundle).read_text().strip() if args.bundle else DEFAULT_OFFLINE_CASE
    bundle_digest = hashlib.sha256(bundle_text.encode("utf-8")).hexdigest()[:16]
    allowed_ids = extract_input_ids(bundle_text)
    raw_out, elapsed_ms = query_model(client, system_prompt, bundle_text, args.max_tokens)
    ok, pred, errs = validate_prediction(raw_out, allowed_ids)

    print(f"=== Evidence Bundle (sha256:{bundle_digest}) ===")
    print(bundle_text)
    print(f"\n=== Model Output ({elapsed_ms:.0f} ms, valid={ok}) ===")
    if pred is not None:
        print(json.dumps(pred, indent=2))
    else:
        print(raw_out)
    if errs:
        print(f"Validation errors: {errs}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
