"""End-to-end CLI flag verification suite covering every OSDT command, flag, and report impact."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from osdt.cli import main as cli_main
from osdt.collectors.synthetic import build_synthetic_collection
from osdt.models import CollectionResult, IncidentEvent, SourceStatus, TriageResult


def _write_temp_config(tmp: Path, *, mcp_enabled: bool = False) -> Path:
    cfg_path = tmp / "test_osdt.toml"
    runs_dir = (tmp / "runs").as_posix()
    state_db = (tmp / "state.db").as_posix()
    mcp_block = ""
    if mcp_enabled:
        mcp_block = """
[mcp.servers.fake_srv]
transport = "stdio"
command = "python"
args = ["-c", "pass"]

[mcp.hooks]
fuzzy_dedupe = "fake_srv:lsh_minhash_dedupe"
"""
    cfg_path.write_text(
        f"""
[general]
runs_dir = "{runs_dir}"
state_db = "{state_db}"
lookback_days = 14
redact_pii = true
open_report = false
allow_online_code_lookup = false

[edge_llm]
enabled = true
mode = "disabled"
{mcp_block}
""",
        encoding="utf-8",
    )
    return cfg_path


class TestCLIFlagsEndToEnd(unittest.TestCase):
    """Verifies every documented CLI flag and its actual effect on outputs, triage, and reports."""

    def test_01_global_config_and_check_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _write_temp_config(Path(tmp))
            rc = cli_main(["--config", str(cfg), "check-env"])
            self.assertEqual(rc, 0)

    def test_02_demo_flags_os_scenario_no_mcp_open_and_with_llm_tone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            cfg = _write_temp_config(tpath, mcp_enabled=True)

            # A. demo --os windows --scenario healthy --no-mcp --open (mock webbrowser.open)
            with patch("osdt.cli.webbrowser.open") as mock_open:
                rc = cli_main(
                    ["--config", str(cfg), "demo", "--os", "windows", "--scenario", "healthy", "--no-mcp", "--open"]
                )
            self.assertEqual(rc, 0)
            mock_open.assert_called_once()
            run_dirs = sorted((tpath / "runs").iterdir())
            self.assertEqual(len(run_dirs), 1)
            brief_h = json.loads((run_dirs[0] / "brief.json").read_text(encoding="utf-8"))
            vm_h = json.loads((run_dirs[0] / "escalation" / "validation_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(brief_h["gatekeeper"]["display_status"], "NO_SIGNIFICANT_FINDINGS")
            self.assertEqual(brief_h["mcp_enrichments"], [])
            self.assertEqual(vm_h["checks"]["gemma_output_validation"], "NOT_TESTED")
            self.assertEqual(vm_h["checks"]["privacy_redaction_fixtures"], "PASS")

            # B. demo --os macos --scenario incident --with-llm --tone technical
            captured_tone: list[str] = []

            def fake_edge(brief, cfg, run_dir, force_llm=False, disable_llm=False, tone="beginner"):
                captured_tone.append(f"force={force_llm},disable={disable_llm},tone={tone}")
                return TriageResult(
                    invoked=True,
                    provider="mock",
                    model="gemma-4-e4b",
                    status=brief.gatekeeper.overall_status,
                    executive_summary="Technical mock summary; root causes remain unknown.",
                    utility_report={"reporter": {"status": "OK", "executive_summary": "Technical mock summary; root causes remain unknown.", "bundle_rewrites": []}},
                )

            with patch("osdt.cli.run_edge_triage", side_effect=fake_edge):
                rc2 = cli_main(
                    [
                        "--config",
                        str(cfg),
                        "demo",
                        "--os",
                        "macos",
                        "--scenario",
                        "incident",
                        "--with-llm",
                        "--no-mcp",
                        "--tone",
                        "technical",
                    ]
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(captured_tone, ["force=True,disable=False,tone=technical"])
            mac_dir = next(d for d in (tpath / "runs").iterdir() if "demo_macos_incident" in d.name)
            mac_vm = json.loads((mac_dir / "escalation" / "validation_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(mac_vm["checks"]["gemma_output_validation"], "PASS")

    def test_03_run_flags_days_validation_allow_partial_no_llm_force_llm_lookup_codes_tone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            cfg = _write_temp_config(tpath)

            # Invalid --days rejected cleanly with exit code 2
            self.assertEqual(cli_main(["--config", str(cfg), "run", "--days", "0"]), 2)
            self.assertEqual(cli_main(["--config", str(cfg), "run", "--days", "400"]), 2)

            # Valid --days 7 --allow-partial --no-llm --force-llm --no-mcp --lookup-codes --tone escalation
            seen_collect_args: list[tuple[int, bool]] = []
            seen_llm_args: list[dict[str, object]] = []
            seen_online_lookup: list[bool] = []

            class FakeCollector:
                def is_elevated(self) -> bool:
                    return False

                def collect(self, lookback_days: int, run_dir: Path, allow_partial: bool = False) -> CollectionResult:
                    seen_collect_args.append((lookback_days, allow_partial))
                    return CollectionResult(
                        os_family="windows",
                        os_version="Windows-11",
                        collected_at="2026-12-28T20:00:00Z",
                        lookback_days=lookback_days,
                        elevated=False,
                        sources=[SourceStatus("defender", "ACCESS_DENIED", 0, detail="Not elevated", required=True)],
                        events=[],
                    )

            def fake_edge(brief, cfg, run_dir, force_llm=False, disable_llm=False, tone="beginner"):
                seen_llm_args.append({"force": force_llm, "disable": disable_llm, "tone": tone})
                # Verify real precedence: disable_llm=True overrides force_llm=True
                from osdt.llm.client import run_edge_triage as real_run_edge

                return real_run_edge(brief, cfg, run_dir, force_llm=force_llm, disable_llm=disable_llm, tone=tone)

            from osdt.preprocess.reducer import reduce_and_gate as real_reduce

            def spy_reduce(*a, **kw):
                seen_online_lookup.append(bool(kw.get("allow_online_lookup")))
                return real_reduce(*a, **kw)

            with patch("osdt.cli.get_collector", return_value=FakeCollector()), patch(
                "osdt.cli.run_edge_triage", side_effect=fake_edge
            ), patch("osdt.cli.reduce_and_gate", side_effect=spy_reduce):
                rc = cli_main(
                    [
                        "--config",
                        str(cfg),
                        "run",
                        "--days",
                        "7",
                        "--allow-partial",
                        "--no-llm",
                        "--force-llm",
                        "--no-mcp",
                        "--lookup-codes",
                        "--tone",
                        "escalation",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(seen_collect_args, [(7, True)])
            self.assertEqual(seen_llm_args, [{"force": True, "disable": True, "tone": "escalation"}])
            self.assertEqual(seen_online_lookup, [True])

            run_dir = next((tpath / "runs").iterdir())
            brief = json.loads((run_dir / "brief.json").read_text(encoding="utf-8"))
            triage = json.loads((run_dir / "triage.json").read_text(encoding="utf-8"))
            # --allow-partial with ACCESS_DENIED -> INCOMPLETE_COVERAGE & Low Diagnostic Confidence
            self.assertFalse(brief["collection_quality"]["passed"])
            self.assertEqual(brief["diagnostic_confidence"]["level"], "Low")
            self.assertEqual(brief["gatekeeper"]["display_status"], "INCOMPLETE_COVERAGE")
            # --no-llm takes precedence over --force-llm
            self.assertFalse(triage["invoked"])

    def test_04_reprocess_default_vs_reuse_triage_vs_with_llm_and_collection_immutability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            cfg = _write_temp_config(tpath)

            # Seed a run via demo
            self.assertEqual(cli_main(["--config", str(cfg), "demo", "--os", "windows", "--scenario", "incident", "--no-mcp"]), 0)
            run_dir = next((tpath / "runs").iterdir())
            col_before = (run_dir / "collection.json").read_bytes()

            # Write a cached triage.json with a forbidden causal claim & raw enum token to verify --reuse-triage re-validates it
            brief0 = json.loads((run_dir / "brief.json").read_text(encoding="utf-8"))
            b0 = brief0["bundles"][0]
            cached = {
                "invoked": True,
                "provider": "mock",
                "model": "gemma-4-e4b",
                "status": "action_required",
                "executive_summary": "Cached summary; root causes remain unknown.",
                "escalate_recommended": True,
                "escalation_reason": "Incident priority is 'check_soon' for B01.",
                "incidents": [],
                "utility_report": {
                    "reporter": {
                        "status": "OK",
                        "executive_summary": "Cached summary; root causes remain unknown.",
                        "bundle_rewrites": [
                            {
                                "bundle_id": b0["bundle_id"],
                                "incident_id": b0["incident_id"],
                                "plain_english_rewrite": "This could be due to proxy settings preventing the connection.",
                            }
                        ],
                    },
                    "auditor": {"status": "ABSTAIN", "audit_status": "CLEAN", "flags": []},
                    "escalation_assistant": {
                        "status": "OK",
                        "escalate_recommended": True,
                        "escalation_reason": "Incident priority is 'check_soon' for B01.",
                        "selected_questions": [],
                    },
                    "normalizer": {"status": "ABSTAIN", "candidates": []},
                    "secondary_privacy_review": {"status": "ABSTAIN", "potential_sensitive_items": []},
                },
            }
            (run_dir / "triage.json").write_text(json.dumps(cached, indent=2), encoding="utf-8")

            # A. reprocess --reuse-triage -> re-validates cached triage (rejects proxy speculation + check_soon!)
            self.assertEqual(cli_main(["--config", str(cfg), "reprocess", str(run_dir), "--reuse-triage", "--no-mcp"]), 0)
            self.assertEqual(col_before, (run_dir / "collection.json").read_bytes())
            t_reused = json.loads((run_dir / "triage.json").read_text(encoding="utf-8"))
            self.assertTrue(t_reused["invoked"])
            self.assertNotIn("check_soon", t_reused["escalation_reason"])
            self.assertNotIn("proxy settings", t_reused["incidents"][0]["plain_english_rewrite"])

            # B. reprocess default (no LLM flag) -> deterministic 0 tokens
            self.assertEqual(cli_main(["--config", str(cfg), "reprocess", str(run_dir), "--no-mcp"]), 0)
            t_det = json.loads((run_dir / "triage.json").read_text(encoding="utf-8"))
            self.assertFalse(t_det["invoked"])

            # C. reprocess --reuse-triage --with-llm -> --with-llm overrides --reuse-triage
            with patch("osdt.cli.run_edge_triage") as mock_edge:
                mock_edge.return_value = TriageResult(
                    invoked=True, provider="mock", model="gemma-4-e4b", status="action_required", executive_summary="Fresh LLM"
                )
                self.assertEqual(
                    cli_main(["--config", str(cfg), "reprocess", str(run_dir), "--reuse-triage", "--with-llm", "--no-mcp"]),
                    0,
                )
            mock_edge.assert_called_once()
            self.assertEqual(col_before, (run_dir / "collection.json").read_bytes())

    def test_05_feedback_verify_zip_and_escalate_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            cfg = _write_temp_config(tpath)

            self.assertEqual(cli_main(["--config", str(cfg), "demo", "--os", "windows", "--scenario", "incident", "--no-mcp"]), 0)
            run_dir = next((tpath / "runs").iterdir())
            brief = json.loads((run_dir / "brief.json").read_text(encoding="utf-8"))
            inc_id = brief["bundles"][0]["incident_id"]

            # feedback <incident_id> <disposition> --note -> stored and surfaced on reprocess
            self.assertEqual(
                cli_main(["--config", str(cfg), "feedback", inc_id, "confirmed", "--note", "Checked in lab"]),
                0,
            )
            self.assertEqual(cli_main(["--config", str(cfg), "reprocess", str(run_dir), "--no-mcp"]), 0)
            brief2 = json.loads((run_dir / "brief.json").read_text(encoding="utf-8"))
            b0 = next(b for b in brief2["bundles"] if b["incident_id"] == inc_id)
            self.assertEqual(b0["user_feedback"]["disposition"], "confirmed")
            self.assertEqual(b0["user_feedback"]["note"], "Checked in lab")

            # verify-zip -> exits 0 (12/12 PASS)
            self.assertEqual(cli_main(["--config", str(cfg), "verify-zip", str(run_dir / "escalation.zip")]), 0)

            # escalate --base-url --model -> passes overrides & writes escalation_triage.json without touching findings.json
            findings_before = (run_dir / "escalation" / "findings.json").read_bytes()
            captured_esc: dict[str, object] = {}

            def fake_esc(escalation_dossier, cfg, base_url_override=None, model_override=None):
                captured_esc["base_url"] = base_url_override
                captured_esc["model"] = model_override
                return TriageResult(
                    invoked=True,
                    provider="https://example.invalid/v1",
                    model=model_override or "custom-model",
                    status="action_required",
                    executive_summary="Escalated analysis OK.",
                )

            with patch("osdt.cli.run_escalation_analysis", side_effect=fake_esc):
                rc_esc = cli_main(
                    [
                        "--config",
                        str(cfg),
                        "escalate",
                        str(run_dir),
                        "--base-url",
                        "https://example.invalid/v1",
                        "--model",
                        "custom-model",
                    ]
                )
            self.assertEqual(rc_esc, 0)
            self.assertEqual(captured_esc, {"base_url": "https://example.invalid/v1", "model": "custom-model"})
            self.assertTrue((run_dir / "escalation_triage.json").is_file())
            self.assertEqual(findings_before, (run_dir / "escalation" / "findings.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
