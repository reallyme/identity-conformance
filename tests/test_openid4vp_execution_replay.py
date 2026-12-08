# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from run_openid4vp_execution_replay import (
    PRODUCER, ReplayError, bound_checks, confined_file, locate_executables,
)


class OpenId4VpExecutionReplayTests(unittest.TestCase):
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
