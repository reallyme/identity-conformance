# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from run_openid4vp_execution_replay import (
    IDENTITY, OPENID4VP_SOURCE_LOCK, PRODUCER, SUBMISSION, ReplayError,
    bound_checks, build_fixtures, confined_file, locate_executables,
)


class OpenId4VpExecutionReplayTests(unittest.TestCase):
    def test_identity_scope_selects_submission_only(self):
        submission = {
            "requirement_id": SUBMISSION,
            "requirement_sha256": "0" * 64,
            "owner_repository": IDENTITY,
            "required_evidence": ["behavior_test"],
        }
        extra = {**submission, "requirement_id": "command:identity.other"}
        inventory = {"taxonomy_source_sha256": "1" * 64, "requirements": [submission, extra]}
        evidence = {"class": "behavior_test"}
        ledger = {
            "taxonomy_source_sha256": inventory["taxonomy_source_sha256"],
            "repository": IDENTITY,
            "requirements": [{**submission, "status": "implemented", "evidence": [evidence]}],
        }
        self.assertEqual(bound_checks(inventory, ledger, IDENTITY), [(submission, evidence)])
        ledger["requirements"].clear()
        with self.assertRaises(ReplayError):
            bound_checks(inventory, ledger, IDENTITY)

    def test_pinned_build_rejects_source_outside_checkout_and_revision_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory).resolve()
            root = workspace / "openid4vp"
            ssi = workspace / "ssi"
            ssi.mkdir()
            source_lock = root / OPENID4VP_SOURCE_LOCK
            source_lock.parent.mkdir(parents=True)
            (root / "Cargo.lock").write_text("# Generated lock\n")
            revision = "0" * 40
            source_lock.write_text(f'[sources]\nssi = "{revision}"\n')
            config = workspace / "cargo.toml"
            config.write_text(f'[patch.crates-io]\n"reallyme-ssi-proto" = {{ path = "{ssi}" }}\n')
            with patch("run_openid4vp_execution_replay.clean_revision", return_value=revision):
                fixtures = build_fixtures(root, PRODUCER, config)
                self.assertEqual([fixture["path"] for fixture in fixtures],
                                 ["Cargo.lock", OPENID4VP_SOURCE_LOCK.as_posix()])
                config.write_text(f'[patch.crates-io]\n"reallyme-ssi-proto" = {{ path = "{workspace}" }}\n')
                with self.assertRaises(ReplayError):
                    build_fixtures(root, PRODUCER, config)
            with patch("run_openid4vp_execution_replay.clean_revision", return_value="1" * 40):
                with self.assertRaises(ReplayError):
                    build_fixtures(root, PRODUCER, config)

    def test_requires_every_executable_evidence_class(self):
        item = {
            "requirement_id": "oidf:vp_nonce_binding",
            "requirement_sha256": "0" * 64,
            "owner_repository": PRODUCER,
            "required_evidence": ["behavior_test", "invalid_input_test", "conformance_result"],
        }
        inventory = {"taxonomy_source_sha256": "1" * 64, "requirements": [item]}
        row = {
            **item, "status": "implemented",
            "evidence": [{"class": name} for name in item["required_evidence"]],
        }
        ledger = {
            "taxonomy_source_sha256": inventory["taxonomy_source_sha256"],
            "repository": PRODUCER,
            "requirements": [row],
        }
        self.assertEqual(len(bound_checks(inventory, ledger)), 3)
        row["evidence"].pop()
        with self.assertRaises(ReplayError):
            bound_checks(inventory, ledger)

    def test_confines_paths_to_the_producer_and_rejects_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            actual = root / "fixture"
            actual.write_bytes(b"example")
            alias = root / "alias"
            alias.symlink_to(actual)
            self.assertEqual(confined_file(root, "fixture"), actual)
            with self.assertRaises(ReplayError):
                confined_file(root, "alias")

    def test_resolves_nested_integration_test_to_its_own_target(self):
        root = Path("/producer")
        source = root / "crates/codec/tests/verify_codec/dc_api.rs"
        binary = Path("/unittest/verify_codec")
        self.assertEqual(
            locate_executables(root, source, {
                root / "crates/codec/tests/verify_codec.rs": binary,
                root / "crates/codec/src/lib.rs": Path("/unittest/library"),
            }),
            (binary,),
        )


if __name__ == "__main__":
    unittest.main()
