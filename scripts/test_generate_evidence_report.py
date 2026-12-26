#!/usr/bin/env python3
"""Unit tests for the evidence scorecard generator."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import generate_evidence_report as ger


MAPPING = {
    "metadata": {"title": "test"},
    "controls": [
        {
            "control_id": "GRC-02",
            "title": "IAM account password policy",
            "domain": "IAM",
            "nist_csf_2": ["PR.AA-01"],
            "nist_800_53_r5": ["IA-5"],
            "iso_27001_2022": ["A.5.17"],
            "cis_aws_v3": "1.8",
            "preventive_checks": {"checkov": ["CKV_AWS_10"], "opa": ["iam_password_min_length"]},
            "detective_checks": {"prowler": ["iam_password_policy_minimum_length_14"]},
        },
        {
            "control_id": "GRC-01",
            "title": "Root MFA",
            "domain": "IAM",
            "nist_csf_2": ["PR.AA-03"],
            "nist_800_53_r5": ["IA-2"],
            "iso_27001_2022": ["A.8.5"],
            "cis_aws_v3": "1.5",
            "preventive_checks": {"checkov": [], "opa": []},
            "detective_checks": {"prowler": ["iam_root_mfa_enabled"]},
        },
    ],
}


class EvidenceReportTests(unittest.TestCase):
    def test_pass_fail_and_not_evaluated(self) -> None:
        checkov = {"CKV_AWS_10": "PASS"}
        passed = ger.evaluate_control(MAPPING["controls"][0], checkov)
        self.assertEqual(passed["status"], "pass")

        failed = ger.evaluate_control(MAPPING["controls"][0], {"CKV_AWS_10": "FAIL"})
        self.assertEqual(failed["status"], "fail")

        missing = ger.evaluate_control(MAPPING["controls"][1], {})
        self.assertEqual(missing["status"], "not-evaluated")

        tls_control = {
            "control_id": "GRC-05",
            "title": "S3 TLS-only transport",
            "nist_csf_2": ["PR.DS-02"],
            "iso_27001_2022": ["A.8.24"],
            "cis_aws_v3": "2.1.1",
            "preventive_checks": {
                "checkov": ["CKV_AWS_379"],
                "opa": ["s3_tls_only_required"],
            },
        }
        tls_pass = ger.evaluate_control(tls_control, {}, opa_denies=[])
        self.assertEqual(tls_pass["status"], "pass")
        tls_fail = ger.evaluate_control(
            tls_control,
            {},
            opa_denies=["s3_tls_only_required: S3 bucket 'x' has no TLS-only bucket policy"],
        )
        self.assertEqual(tls_fail["status"], "fail")

    def test_scorecard_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mapping_path = root / "mapping.yaml"
            mapping_path.write_text(
                "controls:\n"
                "  - control_id: GRC-02\n"
                "    title: IAM account password policy\n"
                "    domain: IAM\n"
                "    nist_csf_2:\n"
                "      - PR.AA-01\n"
                "    iso_27001_2022:\n"
                "      - A.5.17\n"
                "    cis_aws_v3: \"1.8\"\n"
                "    preventive_checks:\n"
                "      checkov:\n"
                "        - CKV_AWS_10\n"
                "      opa:\n"
                "        - iam_password_min_length\n",
                encoding="utf-8",
            )
            checkov_path = root / "results_json.json"
            checkov_path.write_text(
                json.dumps(
                    {
                        "results": {
                            "passed_checks": [{"check_id": "CKV_AWS_10"}],
                            "failed_checks": [],
                            "skipped_checks": [],
                        }
                    }
                ),
                encoding="utf-8",
            )
            evidence_dir = root / "evidence"
            # Point REPO_ROOT at the temp tree so relative paths resolve.
            original_root = ger.REPO_ROOT
            ger.REPO_ROOT = root
            try:
                loaded = ger.load_yaml(mapping_path)
                self.assertEqual(loaded["controls"][0]["control_id"], "GRC-02")
                scorecard = ger.build_scorecard(mapping_path, checkov_path, evidence_dir)
            finally:
                ger.REPO_ROOT = original_root

            self.assertEqual(scorecard["totals"]["pass"], 1)
            self.assertTrue((evidence_dir / "compliance-scorecard.md").is_file())
            self.assertTrue((evidence_dir / "compliance-scorecard.json").is_file())
            manifest = (evidence_dir / "evidence-manifest.sha256").read_text(encoding="utf-8")
            self.assertIn("compliance-scorecard.md", manifest)
            self.assertIn("compliance-scorecard.json", manifest)


if __name__ == "__main__":
    unittest.main()
