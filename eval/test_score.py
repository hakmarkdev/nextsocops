"""Unit tests for eval/score.py held-out evaluation and structural scorer."""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EVAL_DIR = Path(__file__).resolve().parent
CASES_PATH = EVAL_DIR / "cases.jsonl"

if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import score  # noqa: E402


def _make_case(
    case_id: str,
    bundle: str,
    applicability: str,
    evidence_ids: list[str],
    missing: list[str] | None = None,
    family: str = "test_family",
) -> dict:
    return {
        "id": case_id,
        "family": family,
        "cve_id": "CVE-2024-0001",
        "bundle": bundle,
        "expected": {
            "applicability": applicability,
            "evidence_ids": evidence_ids,
            "missing": missing if missing is not None else [],
        },
    }


class BundleHelpersTests(unittest.TestCase):
    def test_extract_bundle_ids_collects_f_and_v_markers_only(self) -> None:
        bundle = (
            "[F1] Host runs OpenSSH 9.6p1 [F1].\n"
            "  [F2] Config has LoginGraceTime default.\n"
            "[V1] Upstream advisory text [V10].\n"
            "[X1] Not a snippet tag [F] [V].\n"
        )
        self.assertEqual(score.extract_bundle_ids(bundle), {"F1", "F2", "V1", "V10"})

    def test_strip_external_advisories_keeps_findings_and_strips_v_regardless_of_indent(self) -> None:
        bundle = (
            "[F1] Host runs OpenSSH 9.6p1.\n"
            "   [F2] Local sshd_config active.\n"
            "[V1] Upstream NVD says affected.\n"
            "    [V2] Vendor bulletin says unaffected.\n"
            "\t[V12] Tab-indented external advisory.\n"
            "Continuation detail for local context.\n"
        )
        stripped = score.strip_external_advisories(bundle)
        self.assertEqual(
            stripped,
            "[F1] Host runs OpenSSH 9.6p1.\n"
            "   [F2] Local sshd_config active.\n"
            "Continuation detail for local context.",
        )
        self.assertEqual(score.extract_bundle_ids(stripped), {"F1", "F2"})


class ValidatePredictionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle_ids = {"F1", "V1", "V2"}

    def test_valid_affected_unaffected_and_unknown_predictions(self) -> None:
        for payload in (
            {"applicability": "affected", "evidence_ids": ["F1", "V1"], "missing": []},
            {"applicability": "unaffected", "evidence_ids": ["F1", "V2"], "missing": []},
            {"applicability": "unknown", "evidence_ids": ["F1"], "missing": ["installed version"]},
            {"applicability": "unknown", "evidence_ids": [], "missing": []},
        ):
            ok, parsed, errs = score.validate_prediction(json.dumps(payload), self.bundle_ids)
            self.assertTrue(ok, f"Expected valid for {payload}, got errs={errs}")
            self.assertEqual(parsed, payload)
            self.assertEqual(errs, [])

    def test_rejects_markdown_fences_and_non_dict_json(self) -> None:
        fenced = '```json\n{"applicability":"affected","evidence_ids":["F1"],"missing":[]}\n```'
        ok, parsed, errs = score.validate_prediction(fenced, self.bundle_ids)
        self.assertFalse(ok)
        self.assertIsNone(parsed)
        self.assertIn("output is not a raw JSON object", errs)

        for non_dict in ('["F1", "V1"]', '"affected"', "123", "{bad json"):
            ok, parsed, errs = score.validate_prediction(non_dict, self.bundle_ids)
            self.assertFalse(ok)
            self.assertIsNone(parsed)
            self.assertTrue(errs)

    def test_rejects_extra_or_missing_keys_and_invalid_applicability(self) -> None:
        extra = json.dumps(
            {
                "applicability": "affected",
                "evidence_ids": ["F1"],
                "missing": [],
                "extra": True,
            }
        )
        ok, _, errs = score.validate_prediction(extra, self.bundle_ids)
        self.assertFalse(ok)
        self.assertTrue(any("unexpected keys" in e for e in errs))

        missing_key = json.dumps({"applicability": "affected", "evidence_ids": ["F1"]})
        ok, _, errs = score.validate_prediction(missing_key, self.bundle_ids)
        self.assertFalse(ok)
        self.assertTrue(any("unexpected keys" in e for e in errs))

        bad_app = json.dumps({"applicability": "maybe", "evidence_ids": ["F1"], "missing": []})
        ok, _, errs = score.validate_prediction(bad_app, self.bundle_ids)
        self.assertFalse(ok)
        self.assertTrue(any("invalid applicability" in e for e in errs))

    def test_rejects_invented_ids_blank_strings_and_empty_evidence_for_decided(self) -> None:
        invented = json.dumps(
            {"applicability": "affected", "evidence_ids": ["F1", "V99"], "missing": []}
        )
        ok, _, errs = score.validate_prediction(invented, self.bundle_ids)
        self.assertFalse(ok)
        self.assertTrue(any("invented evidence_ids" in e for e in errs))

        blank_ev = json.dumps(
            {"applicability": "affected", "evidence_ids": ["F1", "   "], "missing": []}
        )
        ok, _, errs = score.validate_prediction(blank_ev, self.bundle_ids)
        self.assertFalse(ok)
        self.assertIn("evidence_ids must be list of non-blank strings", errs)

        blank_missing = json.dumps(
            {"applicability": "unknown", "evidence_ids": ["F1"], "missing": [" "]}
        )
        ok, _, errs = score.validate_prediction(blank_missing, self.bundle_ids)
        self.assertFalse(ok)
        self.assertIn("missing must be list of non-blank strings", errs)

        for app in ("affected", "unaffected"):
            empty_ev = json.dumps({"applicability": app, "evidence_ids": [], "missing": []})
            ok, _, errs = score.validate_prediction(empty_ev, self.bundle_ids)
            self.assertFalse(ok)
            self.assertIn("evidence_ids must be non-empty for affected/unaffected", errs)


class EscalationAndConflictTests(unittest.TestCase):
    def test_detect_source_conflict_for_conflicting_external_advisories(self) -> None:
        conflicting = (
            "[F1] Host runs AcmeProxy 4.2.1.\n"
            "[V1] NVD entry: AcmeProxy 4.2.1 is affected by CVE-2024-11111.\n"
            "[V2] Vendor bulletin: AcmeProxy 4.2.1 is unaffected; only 4.1.x is impacted.\n"
        )
        self.assertTrue(score.detect_source_conflict(conflicting))

        conflicting_vuln = (
            "[F1] Host runs HAProxy 2.8.5.\n"
            "[V1] Mirror A states HAProxy 2.8.5 is vulnerable.\n"
            "[V2] Mirror B states HAProxy 2.8.5 is not vulnerable.\n"
        )
        self.assertTrue(score.detect_source_conflict(conflicting_vuln))

        single_v = (
            "[F1] Host runs AcmeProxy 4.2.1.\n"
            "[V1] NVD says affected and vendor says unaffected.\n"
        )
        self.assertFalse(score.detect_source_conflict(single_v))

        agreeing = (
            "[F1] Host runs AcmeProxy 4.2.1.\n"
            "[V1] NVD says AcmeProxy 4.2.1 is affected.\n"
            "[V2] Vendor says AcmeProxy 4.2.1 is vulnerable.\n"
        )
        self.assertFalse(score.detect_source_conflict(agreeing))

    def test_detect_source_conflict_ignores_distro_advisories(self) -> None:
        for distro_tag in ("USN-6859-1", "RHSA-2024:4312", "DSA-5526-1"):
            bundle = (
                "[F1] Linux host runs distro package.\n"
                "[V1] Upstream advisory: CVE-2024-6387 affects 8.5p1 through 9.7p1.\n"
                f"[V2] {distro_tag}: package is not affected / unaffected due to backport.\n"
            )
            self.assertFalse(
                score.detect_source_conflict(bundle),
                f"Distro advisory {distro_tag} should not trigger upstream source conflict",
            )

    def test_apply_hard_escalation_rules(self) -> None:
        draft_affected = {"applicability": "affected", "evidence_ids": ["F1", "V1"], "missing": []}
        draft_unknown_missing = {
            "applicability": "unknown",
            "evidence_ids": ["F1", "V1"],
            "missing": ["installed version"],
        }
        draft_unknown_no_missing = {
            "applicability": "unknown",
            "evidence_ids": ["F1", "V1"],
            "missing": [],
        }

        self.assertEqual(
            score.apply_hard_escalation_rules(
                "show_draft",
                draft_unknown_missing,
                has_source_conflict=False,
                analyst_requested_deeper_review=True,
            ),
            "request_deeper_review",
        )
        self.assertEqual(
            score.apply_hard_escalation_rules(
                "show_draft",
                draft_unknown_missing,
                has_source_conflict=True,
                analyst_requested_deeper_review=False,
            ),
            "request_deeper_review",
        )
        self.assertEqual(
            score.apply_hard_escalation_rules(
                "show_draft",
                draft_unknown_missing,
                has_source_conflict=False,
            ),
            "insufficient_evidence",
        )
        self.assertEqual(
            score.apply_hard_escalation_rules(
                "show_draft",
                draft_unknown_no_missing,
                has_source_conflict=False,
            ),
            "show_draft",
        )
        self.assertEqual(
            score.apply_hard_escalation_rules(
                "not_a_valid_rec",
                draft_affected,
                has_source_conflict=False,
            ),
            "request_deeper_review",
        )
        self.assertEqual(
            score.apply_hard_escalation_rules(
                "show_draft",
                draft_affected,
                has_source_conflict=False,
            ),
            "show_draft",
        )


class PercentileAndZeroCaseTests(unittest.TestCase):
    def test_compute_percentile_empty_and_nearest_rank(self) -> None:
        self.assertEqual(score.compute_percentile([], 95.0), 0.0)
        self.assertEqual(score.compute_percentile([42.0], 95.0), 42.0)

        # Unsorted 1..30 -> n=30, p95 nearest rank = ceil(0.95 * 30) = 29th ordered element (29.0)
        values = [float(x) for x in reversed(range(1, 31))]
        self.assertEqual(score.compute_percentile(values, 95.0), 29.0)
        self.assertEqual(score.compute_percentile(values, 50.0), 15.0)

    def test_evaluate_cases_zero_cases(self) -> None:
        report = score.evaluate_cases(
            cases=[],
            arm="tavily_plus_slm",
            slm_caller=lambda _b: ('{"applicability":"affected","evidence_ids":["F1"],"missing":[]}', 1.0),
        )
        self.assertEqual(report["cases"], 0)
        self.assertEqual(report["schema_valid"], "0/0 (0.000)")
        self.assertEqual(report["applicability_accuracy"], "0/0 (0.000)")
        self.assertEqual(report["structural_match"], "0/0 (0.000)")
        self.assertEqual(report["usable_on_sufficient"], "0/0 (0.000)")
        self.assertEqual(report["invented_id_cases"], 0)
        self.assertEqual(report["abstentions"], 0)
        self.assertEqual(report["fallbacks"], 0)
        self.assertEqual(report["escalations"], 0)
        self.assertEqual(report["p50_ms"], 0.0)
        self.assertEqual(report["p95_ms"], 0.0)


class EvaluateCasesArmsTests(unittest.TestCase):
    def test_evidence_only_slm_strips_external_lines_and_catches_invented_v_ids(self) -> None:
        seen_bundles: list[str] = []
        case = _make_case(
            "E1",
            "[F1] Host runs curl 8.4.0.\n[V1] curl advisory: fixed in 8.4.0.",
            "unaffected",
            ["F1", "V1"],
        )

        def slm_caller(bundle: str) -> tuple[str, float]:
            seen_bundles.append(bundle)
            return json.dumps({"applicability": "unaffected", "evidence_ids": ["F1", "V1"], "missing": []}), 10.0

        report = score.evaluate_cases([case], "evidence_only_slm", slm_caller)
        self.assertEqual(seen_bundles, ["[F1] Host runs curl 8.4.0."])
        self.assertEqual(report["invented_id_cases"], 1)
        self.assertEqual(report["schema_valid"], "0/1 (0.000)")
        self.assertEqual(report["fallbacks"], 0)

    def test_tavily_plus_slm_counts_unknown_abstention_vs_exception_fallback(self) -> None:
        c_unknown = _make_case(
            "C1",
            "[F1] Firewall PAN-OS version missing.\n[V1] KEV: actively exploited.",
            "unknown",
            ["F1", "V1"],
            missing=["installed version"],
        )
        c_error = _make_case(
            "C2",
            "[F1] Host runs OpenSSH 9.6p1.\n[V1] OpenSSH advisory affects 8.5p1-9.7p1.",
            "affected",
            ["F1", "V1"],
        )

        def slm_caller(bundle: str) -> tuple[str, float]:
            if "version missing" in bundle:
                return (
                    json.dumps(
                        {
                            "applicability": "unknown",
                            "evidence_ids": ["F1", "V1"],
                            "missing": ["installed version"],
                        }
                    ),
                    12.0,
                )
            raise ConnectionError("slm unreachable")

        report = score.evaluate_cases([c_unknown, c_error], "tavily_plus_slm", slm_caller)
        self.assertEqual(report["abstentions"], 1)
        self.assertEqual(report["fallbacks"], 1)
        self.assertEqual(report["schema_valid"], "1/2 (0.500)")
        self.assertEqual(report["applicability_accuracy"], "1/2 (0.500)")
        self.assertEqual(report["structural_match"], "1/2 (0.500)")
        self.assertEqual(report["usable_on_sufficient"], "0/1 (0.000)")
        self.assertEqual(report["p50_ms"], 12.0)

    def test_tavily_plus_neon_uses_neon_directly_and_counts_neon_exceptions_as_fallback(self) -> None:
        c_ok = _make_case(
            "N1",
            "[F1] Host runs OpenSSH 9.6p1.\n[V1] OpenSSH advisory affects 8.5p1-9.7p1.",
            "affected",
            ["F1", "V1"],
        )
        c_err = _make_case(
            "N2",
            "[F1] Host runs xz-utils 5.6.0.\n[V1] NVD: affects 5.6.0.",
            "affected",
            ["F1", "V1"],
        )

        def slm_caller(_bundle: str) -> tuple[str, float]:
            raise AssertionError("slm_caller must not be called for tavily_plus_neon")

        def neon_caller(bundle: str, draft: dict | None) -> tuple[str, float]:
            self.assertIsNone(draft)
            if "xz-utils" in bundle:
                raise TimeoutError("neon timeout")
            return (
                json.dumps({"applicability": "affected", "evidence_ids": ["F1", "V1"], "missing": []}),
                50.0,
            )

        report = score.evaluate_cases(
            [c_ok, c_err],
            "tavily_plus_neon",
            slm_caller=slm_caller,
            neon_caller=neon_caller,
            model_name="gemini-4-neon",
        )
        self.assertEqual(report["model"], "gemini-4-neon")
        self.assertEqual(report["schema_valid"], "1/2 (0.500)")
        self.assertEqual(report["applicability_accuracy"], "1/2 (0.500)")
        self.assertEqual(report["fallbacks"], 1)
        self.assertEqual(report["abstentions"], 0)

        # Missing neon_caller raises internally and counts as fallback
        no_neon = score.evaluate_cases([c_ok], "tavily_plus_neon", slm_caller=slm_caller, neon_caller=None)
        self.assertEqual(no_neon["fallbacks"], 1)
        self.assertEqual(no_neon["abstentions"], 0)

    def test_tavily_slm_decision1_neon_escalates_and_replaces_or_preserves_draft(self) -> None:
        case_replace = _make_case(
            "D1",
            "[F1] Host runs OpenSSH 9.6p1.\n[V1] OpenSSH advisory affects 8.5p1-9.7p1.",
            "affected",
            ["F1", "V1"],
        )
        case_preserve = _make_case(
            "D2",
            "[F1] Host runs curl 8.4.0.\n[V1] curl advisory fixed in 8.4.0.",
            "unaffected",
            ["F1", "V1"],
        )
        case_show_draft = _make_case(
            "D3",
            "[F1] Host runs xz-utils 5.6.0.\n[V1] NVD affects 5.6.0.",
            "affected",
            ["F1", "V1"],
        )

        def slm_caller(bundle: str) -> tuple[str, float]:
            if "OpenSSH" in bundle:
                # Wrong initial draft that Neon should replace
                return json.dumps({"applicability": "unaffected", "evidence_ids": ["F1"], "missing": []}), 10.0
            if "curl" in bundle:
                return json.dumps({"applicability": "unaffected", "evidence_ids": ["F1", "V1"], "missing": []}), 10.0
            return json.dumps({"applicability": "affected", "evidence_ids": ["F1", "V1"], "missing": []}), 10.0

        def decision_caller(bundle: str, _draft: dict) -> tuple[str, float]:
            if "xz-utils" in bundle:
                return json.dumps({"recommendation": "show_draft"}), 5.0
            return json.dumps({"recommendation": "request_deeper_review"}), 5.0

        def neon_caller(bundle: str, draft: dict | None) -> tuple[str, float]:
            self.assertIsNotNone(draft)
            if "OpenSSH" in bundle:
                return (
                    json.dumps({"applicability": "affected", "evidence_ids": ["F1", "V1"], "missing": []}),
                    30.0,
                )
            raise RuntimeError("neon unavailable")

        report = score.evaluate_cases(
            [case_replace, case_preserve, case_show_draft],
            "tavily_slm_decision1_neon",
            slm_caller=slm_caller,
            decision_caller=decision_caller,
            neon_caller=neon_caller,
        )
        self.assertEqual(report["escalations"], 2)
        self.assertEqual(report["fallbacks"], 0)
        self.assertEqual(report["abstentions"], 0)
        self.assertEqual(report["schema_valid"], "3/3 (1.000)")
        self.assertEqual(report["applicability_accuracy"], "3/3 (1.000)")
        self.assertEqual(report["structural_match"], "3/3 (1.000)")
        self.assertEqual(report["usable_on_sufficient"], "3/3 (1.000)")

    def test_rules_only_router_escalates_on_conflict_and_ignores_decision_caller(self) -> None:
        conflict_case = _make_case(
            "R1",
            "[F1] Host runs AcmeProxy 4.2.1.\n"
            "[V1] NVD: AcmeProxy 4.2.1 is affected.\n"
            "[V2] Vendor: AcmeProxy 4.2.1 is unaffected.",
            "unknown",
            ["F1", "V1", "V2"],
        )
        insufficient_case = _make_case(
            "R2",
            "[F1] Firewall PAN-OS version missing.\n[V1] KEV: actively exploited.",
            "unknown",
            ["F1", "V1"],
            missing=["installed version"],
        )

        def slm_caller(bundle: str) -> tuple[str, float]:
            if "AcmeProxy" in bundle:
                return json.dumps({"applicability": "affected", "evidence_ids": ["F1", "V1"], "missing": []}), 10.0
            return (
                json.dumps(
                    {
                        "applicability": "unknown",
                        "evidence_ids": ["F1", "V1"],
                        "missing": ["installed version"],
                    }
                ),
                10.0,
            )

        def decision_caller(_bundle: str, _draft: dict) -> tuple[str, float]:
            raise AssertionError("rules_only_router must not invoke decision_caller")

        def neon_caller(bundle: str, _draft: dict | None) -> tuple[str, float]:
            self.assertIn("AcmeProxy", bundle)
            return (
                json.dumps({"applicability": "unknown", "evidence_ids": ["F1", "V1", "V2"], "missing": []}),
                20.0,
            )

        report = score.evaluate_cases(
            [conflict_case, insufficient_case],
            "rules_only_router",
            slm_caller=slm_caller,
            decision_caller=decision_caller,
            neon_caller=neon_caller,
        )
        self.assertEqual(report["escalations"], 1)
        self.assertEqual(report["abstentions"], 2)
        self.assertEqual(report["fallbacks"], 0)
        self.assertEqual(report["applicability_accuracy"], "2/2 (1.000)")
        self.assertEqual(report["structural_match"], "2/2 (1.000)")


class LoopbackHttpAndFixturesTests(unittest.TestCase):
    def test_call_openai_compatible_loopback(self) -> None:
        captured: dict = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                captured["path"] = self.path
                captured["auth"] = self.headers.get("Authorization")
                captured["content_type"] = self.headers.get("Content-Type")
                captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
                resp = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": '{"applicability":"affected","evidence_ids":["F1"],"missing":[]}'
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            content, elapsed_ms = score.call_openai_compatible(
                base_url=f"http://127.0.0.1:{port}/v1",
                model="nextsocops-4b-it2.gguf",
                bundle="[F1] Test bundle",
                timeout=5.0,
                api_key="test-slm-secret",
            )
            self.assertEqual(
                content,
                '{"applicability":"affected","evidence_ids":["F1"],"missing":[]}',
            )
            self.assertGreaterEqual(elapsed_ms, 0.0)
            self.assertEqual(captured["path"], "/v1/chat/completions")
            self.assertEqual(captured["auth"], "Bearer test-slm-secret")
            self.assertEqual(captured["content_type"], "application/json")
            self.assertEqual(captured["body"]["model"], "nextsocops-4b-it2.gguf")
            self.assertEqual(captured["body"]["chat_template_kwargs"], {"enable_thinking": False})
            self.assertEqual(captured["body"]["messages"][0]["role"], "system")
            self.assertEqual(captured["body"]["messages"][0]["content"], score.SYSTEM_PROMPT)
            self.assertEqual(captured["body"]["messages"][1], {"role": "user", "content": "[F1] Test bundle"})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_extract_gemini_text_filters_thought_parts_and_errors_on_empty(self) -> None:
        data = {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {"thought": True, "text": "internal chain of thought"},
                            {"text": "  "},
                            {"text": '{"recommendation": "show_draft"}'},
                        ]
                    }
                }
            ]
        }
        self.assertEqual(score.extract_gemini_text(data), '{"recommendation": "show_draft"}')

        with self.assertRaises(ValueError):
            score.extract_gemini_text({"candidates": []})

        with self.assertRaises(ValueError):
            score.extract_gemini_text(
                {"candidates": [{"content": {"parts": [{"thought": True, "text": "only thought"}]}}]}
            )

    def test_call_gemini_json_loopback(self) -> None:
        captured: dict = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                captured["path"] = self.path
                captured["api_key"] = self.headers.get("x-goog-api-key")
                captured["content_type"] = self.headers.get("Content-Type")
                captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
                resp = json.dumps(
                    {
                        "candidates": [
                            {
                                "content": {
                                    "parts": [
                                        {"thought": True, "text": "secret reasoning"},
                                        {"text": '{"recommendation":"show_draft"}'},
                                    ]
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            text, elapsed_ms = score.call_gemini_json(
                api_base=f"http://127.0.0.1:{port}/v1beta/models",
                model="gemini-decision-1",
                api_key="test-gemini-key",
                system_instruction=score.DECISION_SYSTEM_PROMPT,
                user_content="BUNDLE:\n[F1] test",
                timeout=5.0,
            )
            self.assertEqual(text, '{"recommendation":"show_draft"}')
            self.assertGreaterEqual(elapsed_ms, 0.0)
            self.assertEqual(captured["path"], "/v1beta/models/gemini-decision-1:generateContent")
            self.assertEqual(captured["api_key"], "test-gemini-key")
            self.assertEqual(captured["content_type"], "application/json")
            self.assertEqual(
                captured["body"]["systemInstruction"],
                {"parts": [{"text": score.DECISION_SYSTEM_PROMPT}]},
            )
            self.assertEqual(
                captured["body"]["contents"],
                [{"role": "user", "parts": [{"text": "BUNDLE:\n[F1] test"}]}],
            )
            self.assertEqual(
                captured["body"]["generationConfig"],
                {"temperature": 0.0, "responseMimeType": "application/json"},
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_load_cases_loads_30_valid_held_out_cases_and_rejects_invalid_fixture(self) -> None:
        cases = score.load_cases(CASES_PATH)
        self.assertEqual(len(cases), 30)
        self.assertEqual(cases[0]["id"], "H01")
        self.assertEqual(cases[-1]["id"], "H30")

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "bad_cases.jsonl"
            bad_case = {
                "id": "BAD01",
                "family": "affected",
                "cve_id": "CVE-2024-0001",
                "bundle": "[F1] Host runs nginx.",
                "expected": {"applicability": "affected", "evidence_ids": ["F1", "V99"], "missing": []},
            }
            bad_path.write_text(json.dumps(bad_case) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                score.load_cases(bad_path)


if __name__ == "__main__":
    unittest.main()
