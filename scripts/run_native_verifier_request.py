#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay the scoped Rust OpenID4VP Request Object tests in process."""

from __future__ import annotations

import argparse
import json
import platform
import secrets
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

from run_native_credential_request import (
    MAX_INPUT_BYTES, MAX_LOG_BYTES, NOTICE, PRODUCER, ROOT, RUNNER,
    Reason, ReplayError, clean_revision, read_bounded, sha256, snapshot, write_json,
)


SELECTOR_TIMEOUT_SECONDS = 25


class ReplayProfile(NamedTuple):
    plan_path: Path
    results_path: Path
    schema: str
    command_id: str


PROFILES = {
    "verifier": ReplayProfile(
        Path("plans/oidf/native-verifier-request-replay.json"),
        Path("results/local/native-verifier-request"),
        "reallyme.identity.native_verifier_request_replay.v1",
        "native-verifier-request-replay",
    ),
    "wallet-browser": ReplayProfile(
        Path("plans/oidf/native-wallet-browser-request-replay.json"),
        Path("results/local/native-wallet-browser-request"),
        "reallyme.identity.native_wallet_browser_request_replay.v1",
        "native-wallet-browser-request-replay",
    ),
}


def run(identity_root: Path, binary: Path, profile: ReplayProfile = PROFILES["verifier"]) -> Path:
    if (sys.platform, platform.machine()) != ("darwin", "arm64"):
        raise ReplayError(Reason.ENVIRONMENT)
    framework_revision = clean_revision(ROOT)
    identity_root = identity_root.resolve(strict=True)
    plan_body = read_bounded(ROOT / profile.plan_path, MAX_LOG_BYTES)
    plan = json.loads(plan_body)
    if plan["schema"] != profile.schema:
        raise ReplayError(Reason.INPUT)
    if clean_revision(identity_root) != plan["identity_revision"]:
        raise ReplayError(Reason.SOURCE)

    fixture_bindings = [{
        "repository": RUNNER, "path": profile.plan_path.as_posix(), "sha256": sha256(plan_body),
    }]
    for fixture in plan.get("embedded_fixtures", []):
        if sha256(read_bounded(identity_root / fixture["path"], MAX_LOG_BYTES)) != fixture["sha256"]:
            raise ReplayError(Reason.SOURCE)
        fixture_bindings.append({
            "repository": PRODUCER, "path": fixture["path"], "sha256": fixture["sha256"],
        })

    selectors: dict[str, dict[str, str]] = {}
    for check in plan["observations"]:
        source = read_bounded(identity_root / check["path"], MAX_LOG_BYTES)
        if sha256(source) != check["source_sha256"] or check["symbol"].encode() not in source:
            raise ReplayError(Reason.SOURCE)
        selectors.setdefault(check["selector"], {})

    with tempfile.TemporaryDirectory(prefix="native-verifier-replay-") as temporary:
        executable = Path(temporary) / "verifier-tests"
        snapshot(binary, executable, maximum=MAX_INPUT_BYTES, digest=plan["binary_sha256"])
        executable.chmod(0o700)
        # These selectors use in-process handlers and their embedded synthetic
        # fixtures. Execute each distinct selector once and reuse its exact
        # result only for the requirement and class bindings in the plan.
        for selector in selectors:
            started = datetime.now(UTC).isoformat()
            outcome = subprocess.run(
                [executable, "--exact", selector], cwd=temporary,
                capture_output=True, timeout=SELECTOR_TIMEOUT_SECONDS, check=False,
            )
            stdout_lines = outcome.stdout.splitlines()
            if outcome.returncode != 0 or len(outcome.stdout) > MAX_LOG_BYTES or len(
                outcome.stderr
            ) > MAX_LOG_BYTES or b"running 1 test" not in stdout_lines or (
                f"test {selector} ... ok".encode("ascii") not in stdout_lines
            ):
                raise ReplayError(Reason.EXECUTION)
            selectors[selector] = {
                "stdout_sha256": sha256(outcome.stdout),
                "stderr_sha256": sha256(outcome.stderr),
                "started_at": started,
                "completed_at": datetime.now(UTC).isoformat(),
            }

    if clean_revision(ROOT) != framework_revision or clean_revision(identity_root) != plan[
        "identity_revision"
    ]:
        raise ReplayError(Reason.SOURCE)
    parent = ROOT / profile.results_path
    if parent.resolve() != parent or subprocess.run(
        ["/usr/bin/git", "-C", ROOT, "check-ignore", "--quiet", "--", profile.results_path],
        check=False, timeout=15,
    ).returncode != 0:
        raise ReplayError(Reason.OUTPUT)
    parent.mkdir(parents=True, exist_ok=True)

    run_id = secrets.token_hex(8)
    relative_output = profile.results_path / run_id
    output = ROOT / relative_output
    with tempfile.TemporaryDirectory(prefix=".write-", dir=parent) as temporary_output:
        staged = Path(temporary_output) / "batch"
        staged.mkdir(mode=0o700)
        (staged / "observations").mkdir()
        for check in plan["observations"]:
            command = check["requirement_id"].rsplit(".", 1)[-1]
            assertion = check.get("assertion_id", f"{command}.{check['evidence_class']}")
            observation_id = f"{profile.command_id.removesuffix('-replay')}-{run_id}-{assertion}"
            requirement = {
                "observation_id": observation_id,
                "requirement_id": check["requirement_id"],
                "requirement_sha256": check["requirement_sha256"],
            }
            execution = selectors[check["selector"]]
            result_filename = f"{assertion}-result.json"
            result_hash = write_json(staged / result_filename, {
                "$comment": NOTICE,
                "schema": "reallyme.identity.conformance_execution_result.v1",
                **requirement,
                "status": "passed", "exit_code": 0,
                "assertion_results": [{"assertion_id": assertion, "status": "passed"}],
                "stdout_sha256": execution["stdout_sha256"],
                "stderr_sha256": execution["stderr_sha256"],
            })
            identity = {"repository": PRODUCER, "source_revision": plan["identity_revision"]}
            write_json(staged / "observations" / f"{observation_id}.json", {
                "$comment": NOTICE,
                "schema": "reallyme.identity.conformance_execution_observation.v1",
                **requirement,
                "taxonomy_source_sha256": plan["taxonomy_source_sha256"],
                "evidence_class": check["evidence_class"], "case_kind": check["case_kind"],
                "producer": identity, "subject": identity,
                "runner": {
                    "repository": RUNNER, "source_revision": framework_revision,
                    "release_version": (ROOT / "VERSION").read_text(encoding="ascii").strip(),
                    "command_id": profile.command_id,
                    "command_manifest_path": profile.plan_path.as_posix(),
                    "command_manifest_sha256": sha256(plan_body),
                },
                "test": {
                    "repository": PRODUCER, "path": check["path"], "symbol": check["symbol"],
                    "selector": f"--exact {check['selector']}",
                    "source_sha256": check["source_sha256"], "assertion_ids": [assertion],
                },
                "fixtures": fixture_bindings,
                "environment": {
                    "platform": "macos", "architecture": "aarch64",
                    "toolchains": [{"name": "rust", "version": plan["rust_version"]}],
                },
                "outcome": {
                    "status": "passed", "exit_code": 0,
                    "result_path": (relative_output / result_filename).as_posix(),
                    "result_sha256": result_hash,
                    "started_at": execution["started_at"], "completed_at": execution["completed_at"],
                },
                "clean_source_tree": True, "metadata_only": True,
            })
        staged.rename(output)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity-root", required=True, type=Path)
    parser.add_argument("--verifier-test", "--test-binary", dest="test_binary", required=True, type=Path)
    parser.add_argument("--profile", choices=PROFILES, default="verifier")
    args = parser.parse_args()
    try:
        output = run(args.identity_root, args.test_binary, PROFILES[args.profile])
    except ReplayError as error:
        print(error, file=sys.stderr)
        return 65
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print(Reason.EXECUTION.value, file=sys.stderr)
        return 65
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
