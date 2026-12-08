# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_eudi_review_plans as verifier  # noqa: E402


class Ts5RegistrarReadCasesTests(unittest.TestCase):
    def setUp(self) -> None:
        path = ROOT / "plans/eudi/ts5-registrar-read-cases.json"
        self.plan = json.loads(path.read_text(encoding="utf-8"))
        self.source_commit = verifier.source_index()["eudi-technical-specifications"]["commit"]

    def test_checked_plan_covers_the_registrar_read_cases(self) -> None:
        self.assertEqual(verifier.verify_ts5_plan(self.plan, self.source_commit, None), 15)

    def test_missing_required_lifecycle_case_is_rejected(self) -> None:
        self.plan["cases"] = [
            case for case in self.plan["cases"] if case["case_id"] != "service_missing_status"
        ]
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_ts5_plan(self.plan, self.source_commit, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_CASE)

    def test_signed_false_cannot_be_replaced_with_not_found(self) -> None:
        case = next(case for case in self.plan["cases"] if case["case_id"] == "intended_use_revoked_match")
        case["outcome"] = "http_404"
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_ts5_plan(self.plan, self.source_commit, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_CASE)

    def test_weaker_date_requirement_is_rejected(self) -> None:
        self.plan["service_contract"]["date_format"] = "date-time"
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_ts5_plan(self.plan, self.source_commit, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_PLAN)

    def test_modified_upstream_text_fails_the_clause_digest(self) -> None:
        with patch.object(verifier, "git_source", return_value="substituted clause\n" * 600):
            with self.assertRaises(verifier.ReviewPlanError) as error:
                verifier.verify_ts5_plan(self.plan, self.source_commit, ROOT)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.SOURCE_MISMATCH)


class FcafDraftCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        path = ROOT / "plans/eudi/fcaf-draft-coverage.json"
        self.plan = json.loads(path.read_text(encoding="utf-8"))
        self.baseline = verifier.source_index()["eudi-fcaf"]["ref"]

    def test_checked_mapping_covers_both_draft_case_families(self) -> None:
        self.assertEqual(verifier.verify_fcaf_plan(self.plan, self.baseline, None), 81)

    def test_duplicate_case_across_groups_is_rejected(self) -> None:
        self.plan["groups"][1]["case_ids"][0] = self.plan["groups"][0]["case_ids"][0]
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_fcaf_plan(self.plan, self.baseline, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_COVERAGE_MAPPING)

    def test_unverified_cases_cannot_claim_execution(self) -> None:
        self.plan["execution_evidence"] = True
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_fcaf_plan(self.plan, self.baseline, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_PLAN)

    def test_relabelled_sd_jwt_vc_revision_is_rejected(self) -> None:
        self.plan["specifications"][verifier.SD_JWT_SPEC]["sd_jwt_vc"] = "draft-ietf-oauth-sd-jwt-vc-19"
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_fcaf_plan(self.plan, self.baseline, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_PLAN)

    def test_submitted_version_cannot_inherit_the_initial_draft_version(self) -> None:
        self.plan["submitted_update"]["reference_versions"]["SD-JWT VC"] = "draft-16"
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_fcaf_plan(self.plan, self.baseline, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_PLAN)

    def test_disclosure_digest_move_cannot_use_the_intermediate_identifier(self) -> None:
        aliases = self.plan["submitted_update"]["case_changes"]["renamed"]
        aliases["WS_RP_SM_SessionEncryption__013"] = "WS_RP_SM_SessionEncryption_013"
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_fcaf_plan(self.plan, self.baseline, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_COVERAGE_MAPPING)

    def test_new_cases_require_related_coverage(self) -> None:
        related = self.plan["submitted_update"]["related_cases"]
        proof = next(entry for entry in related if entry["scope"] == "vci_key_attestation_proof_algorithm")
        proof["case_ids"].remove("WS_AP_SM_DeviceBinding_010d")
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_fcaf_plan(self.plan, self.baseline, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_COVERAGE_MAPPING)

    def test_baseline_link_must_resolve_to_the_exact_case(self) -> None:
        case_id = "WS_RP_SM_IssuerIntegrity_002"
        role = "relying_party"
        path = "SecurityMechanisms/IssuerIntegrity/WS_RP_SM_IssuerIntegrity_002.md"
        cases = {case_id: (f"{verifier.FCAF_CASE_ROOT}{role}/{path}", "a" * 40)}
        with patch.dict(verifier.FCAF_BASELINE_COUNTS, {role: 1}):
            verifier.verify_fcaf_baseline(role, f"- [{case_id}]({path})\n", cases)
            stale_path = "SecurityMechanisms/SessionEncryption/WS_RP_SM_SessionEncryption_013.md"
            with self.assertRaises(verifier.ReviewPlanError) as error:
                verifier.verify_fcaf_baseline(role, f"- [{case_id}]({stale_path})\n", cases)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.SOURCE_MISMATCH)

    def test_same_case_count_cannot_hide_a_substituted_id(self) -> None:
        source_cases = {case for group in self.plan["groups"] for case in group["case_ids"]}
        self.plan["groups"][0]["case_ids"][-1] = "WS_RP_IA_MainInteraction_999"
        with patch.object(verifier, "fcaf_source_cases", return_value=source_cases):
            with self.assertRaises(verifier.ReviewPlanError) as error:
                verifier.verify_fcaf_plan(self.plan, self.baseline, ROOT)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.SOURCE_MISMATCH)


class ProtocolRevisionReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = verifier.load_object(ROOT / "plans/eudi/protocol-revision-review.json")

    def test_review_covers_every_pinned_source(self) -> None:
        self.assertEqual(verifier.verify_revision_plan(self.plan, None), 46)

    def test_draft_cannot_be_relabelled_as_released(self) -> None:
        self.plan["sources"][0]["maturity"] = "released"
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_revision_plan(self.plan, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_PLAN)

    def test_local_checkout_cannot_be_redirected(self) -> None:
        self.plan["sources"][0]["artifacts"][0]["path"] = "../outside.md"
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_revision_plan(self.plan, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_CLAUSE)

    def test_review_requires_a_case_for_each_source(self) -> None:
        self.plan["cases"] = [
            case for case in self.plan["cases"] if case["source_id"] != "oidf-suite-eu-pki-review"
        ]
        with self.assertRaises(verifier.ReviewPlanError) as error:
            verifier.verify_revision_plan(self.plan, None)
        self.assertIs(error.exception.reason, verifier.ReviewPlanErrorReason.INVALID_CASE)


if __name__ == "__main__":
    unittest.main()
