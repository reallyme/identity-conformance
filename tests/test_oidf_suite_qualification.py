# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import verify_oidf_suite_qualification as verifier  # noqa: E402


class OidfSuiteQualificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = verifier.load_object(verifier.PLAN)
        self.lock = verifier.load_object(verifier.SUBMISSION_LOCK)

    def test_all_roles_are_bound_to_the_candidate(self) -> None:
        self.assertEqual(verifier.verify_qualification(self.plan, self.lock, None), 4)

    def test_candidate_inventory_verification_covers_full_module_contents(self) -> None:
        candidate = self.plan["candidate"]
        inventories = self.plan["candidate_inventories"]
        with tempfile.TemporaryDirectory() as temporary_directory:
            snapshots = Path(temporary_directory)
            for mode, scope in verifier.INVENTORY_SCOPES.items():
                inventory = {
                    "suite_ref": candidate["ref"],
                    "suite_commit": candidate["commit"],
                    "inventory_scope": scope,
                    "plan_configuration_count": 1,
                    "module_execution_count": 1,
                    "inventory_authority": "qualification fixture " * 16_000,
                    "plans": [{"configurations": [{"modules": [{"testModule": "candidate-module"}]}]}],
                }
                inventories[mode] = {
                    "plan_configuration_count": 1,
                    "module_execution_count": 1,
                    "canonical_sha256": verifier.canonical_sha256(inventory),
                }
                (snapshots / f"{mode}-modules.json").write_text(
                    json.dumps(inventory, indent=2), encoding="utf-8",
                )
            self.assertEqual(verifier.verify_qualification(self.plan, self.lock, None, snapshots), 4)

            path = snapshots / "engineering-modules.json"
            changed = path.read_text(encoding="utf-8").replace("candidate-module", "different-module")
            path.write_text(changed, encoding="utf-8")
            with self.assertRaises(verifier.QualificationError) as error:
                verifier.verify_qualification(self.plan, self.lock, None, snapshots)
            self.assertIs(error.exception.reason, verifier.QualificationReason.INVALID_INVENTORY)

    def test_forged_baseline_is_rejected(self) -> None:
        self.plan["baseline"]["commit"] = "f" * 40
        with self.assertRaises(verifier.QualificationError) as error:
            verifier.verify_qualification(self.plan, self.lock, None)
        self.assertIs(error.exception.reason, verifier.QualificationReason.BASELINE_MISMATCH)

    def test_candidate_source_bindings_reject_the_submission_commit(self) -> None:
        candidate = self.plan["candidate"]
        counts = {key: 1 for key in verifier.SOURCE_BINDING_COUNTS}
        bindings = {
            "schema": "reallyme.identity.oidf_suite_source_bindings.v1",
            "suite": {
                "repository": self.plan["suite_repository"],
                "ref": candidate["ref"],
                "commit": candidate["commit"],
            },
            "counts": counts,
            "bindings": [{"module_id": "candidate-module"}],
        }
        self.plan["candidate_source_bindings"] = {
            **counts, "canonical_sha256": verifier.canonical_sha256(bindings),
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "source-bindings.json"
            path.write_text(json.dumps(bindings), encoding="utf-8")
            self.assertEqual(verifier.verify_qualification(self.plan, self.lock, None, source_bindings=path), 4)

            bindings["suite"]["commit"] = self.lock["commit"]
            path.write_text(json.dumps(bindings), encoding="utf-8")
            with self.assertRaises(verifier.QualificationError) as error:
                verifier.verify_qualification(self.plan, self.lock, None, source_bindings=path)
            self.assertIs(error.exception.reason, verifier.QualificationReason.INVALID_SOURCE_BINDINGS)

    def test_tag_must_resolve_to_candidate_commit(self) -> None:
        with patch.object(verifier, "resolve_release", return_value="f" * 40):
            with self.assertRaises(verifier.QualificationError) as error:
                verifier.verify_qualification(self.plan, self.lock, ROOT)
        self.assertIs(error.exception.reason, verifier.QualificationReason.CANDIDATE_MISMATCH)

    def test_unverified_qualification_cannot_claim_execution_evidence(self) -> None:
        self.plan["execution_evidence"] = True
        with self.assertRaises(verifier.QualificationError) as error:
            verifier.verify_qualification(self.plan, self.lock, None)
        self.assertIs(error.exception.reason, verifier.QualificationReason.INVALID_PLAN)

    def test_duplicate_role_cannot_replace_another_profile(self) -> None:
        self.plan["profile_reviews"][3] = self.plan["profile_reviews"][0]
        with self.assertRaises(verifier.QualificationError) as error:
            verifier.verify_qualification(self.plan, self.lock, None)
        self.assertIs(error.exception.reason, verifier.QualificationReason.INVALID_PROFILE_REVIEW)


if __name__ == "__main__":
    unittest.main()
