#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay the pinned native mdoc reader tests and emit local observations."""

from __future__ import annotations

import argparse
import json
import platform
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

from run_native_credential_request import (
    GIT_REVISION, MAX_INPUT_BYTES, MAX_LOG_BYTES, NOTICE, ROOT, RUNNER, SHA256,
    Reason, ReplayError, clean_revision, read_bounded, sha256, snapshot, write_json,
)
from run_native_wallet_storage import execute


PRODUCER = "reallyme/rmdoc"
PLAN_PATH = Path("plans/native/mdoc-reader-replay.json")
RESULTS_PATH = Path("results/local/native-mdoc-reader")
PLAN_SCHEMA = "reallyme.identity.native_mdoc_reader_replay.v1"
COMMAND_ID = "native-mdoc-reader-replay"
REQUIREMENT_ID = "delivery:mdoc_reader_integration"
READER = "fresh_verified_sdk"
NATIVE = "test_native_batch"
SOURCES = {
    READER: "crates/mdoc-reader/tests/test_fresh_verified_sdk.rs",
    NATIVE: "crates/mdoc-ffi/tests/test_native_batch.rs",
}
FIXTURES = (
    "Cargo.lock",
    "fuzz/seeds/device_response/normal-empty",
    "fuzz/seeds/device_response/signature-document",
    "fuzz/seeds/session_setup/public-raw",
    "vectors/sdk_batch/request-aggregate-positive.binpb",
    "vectors/sdk_batch/response-aggregate-positive.binpb",
    "vectors/sdk_request/common.binpb",
    "vectors/sdk_request/draft-use-case.binpb",
)


class Case(NamedTuple):
    assertion: str
    evidence_class: str
    kind: str
    binary: str
    selector: str


CASES = (
    Case("selected-disclosures", "behavior_test", "positive", READER,
         "fresh_encrypted_exchanges_authenticate_and_project_only_requested_values"),
    Case("native-response-scope", "boundary_validation_test", "boundary", NATIVE,
         "actual_native_batch_scope_rejects_cross_operation_and_worker_and_releases_response"),
    Case("invalid-command", "invalid_input_test", "invalid_input", READER,
         "rejects_bad_commands_and_interruption_before_native_preparation"),
    Case("substituted-transcript", "substitution_test", "substitution", NATIVE,
         "native_batch_rejects_a_signature_bound_to_another_session"),
    Case("signer-status", "trust_test", "trust", NATIVE,
         "native_batch_requires_available_nonrevoked_document_signer_status"),
)


def load_plan(body: bytes) -> dict:
    plan = json.loads(body)
    revisions = ("rmdoc_revision", "codec_revision", "ssi_revision")
    digests = (
        "taxonomy_source_sha256", "requirement_sha256", "codec_archive_sha256",
        "ssi_archive_sha256", "local_lock_sha256",
    )
    if (
        not isinstance(plan, dict)
        or plan.keys() != {"$comment", "schema", "binaries", "rust_version", *revisions, *digests}
        or plan["$comment"] != NOTICE or plan["schema"] != PLAN_SCHEMA
        or plan["rust_version"] != "1.100.1"
        or not all(isinstance(plan[key], str) and GIT_REVISION.fullmatch(plan[key]) for key in revisions)
        or not all(isinstance(plan[key], str) and SHA256.fullmatch(plan[key]) for key in digests)
        or not isinstance(plan["binaries"], dict) or plan["binaries"].keys() != SOURCES.keys()
        or not all(isinstance(value, str) and SHA256.fullmatch(value) for value in plan["binaries"].values())
    ):
        raise ReplayError(Reason.INPUT)
    return plan


def emit(plan: dict, plan_digest: str, runner_revision: str, producer: Path, executions: dict) -> Path:
    parent = ROOT / RESULTS_PATH
    ignored = subprocess.run(
        ["/usr/bin/git", "-C", ROOT, "check-ignore", "--quiet", "--", RESULTS_PATH],
        check=False, timeout=15,
    )
    if parent.resolve() != parent or ignored.returncode != 0:
        raise ReplayError(Reason.OUTPUT)
    parent.mkdir(parents=True, exist_ok=True)
    relative = RESULTS_PATH / secrets.token_hex(8)
    identity = {"repository": PRODUCER, "source_revision": plan["rmdoc_revision"]}
    runner = {
        "repository": RUNNER, "source_revision": runner_revision,
        "release_version": read_bounded(ROOT / "VERSION", 128).decode("ascii").strip(),
        "command_id": COMMAND_ID, "command_manifest_path": PLAN_PATH.as_posix(),
        "command_manifest_sha256": plan_digest,
    }
    fixtures = [{"repository": RUNNER, "path": PLAN_PATH.as_posix(), "sha256": plan_digest}]
    fixtures.extend({
        "repository": PRODUCER, "path": name,
        "sha256": sha256(read_bounded(producer / name, MAX_INPUT_BYTES)),
    } for name in FIXTURES)
    sources = {binary: read_bounded(producer / path, MAX_LOG_BYTES) for binary, path in SOURCES.items()}

    with tempfile.TemporaryDirectory(prefix=".write-", dir=parent) as temporary:
        batch = Path(temporary) / "batch"
        batch.mkdir(mode=0o700)
        observations = batch / "observations"
        observations.mkdir()
        for case in CASES:
            symbol = f"fn {case.selector}("
            if symbol.encode("ascii") not in sources[case.binary]:
                raise ReplayError(Reason.SOURCE)
            observation_id = f"native-mdoc-reader-{relative.name}-{case.assertion}"
            requirement = {
                "observation_id": observation_id, "requirement_id": REQUIREMENT_ID,
                "requirement_sha256": plan["requirement_sha256"],
            }
            execution = executions[case.assertion]
            filename = f"{case.assertion}-result.json"
            result_digest = write_json(batch / filename, {
                "$comment": NOTICE, "schema": "reallyme.identity.conformance_execution_result.v1",
                **requirement, "status": "passed", "exit_code": 0,
                "assertion_results": [{"assertion_id": case.assertion, "status": "passed"}],
                "stdout_sha256": execution["stdout_sha256"], "stderr_sha256": execution["stderr_sha256"],
            })
            write_json(observations / f"{observation_id}.json", {
                "$comment": NOTICE, "schema": "reallyme.identity.conformance_execution_observation.v1",
                **requirement, "taxonomy_source_sha256": plan["taxonomy_source_sha256"],
                "evidence_class": case.evidence_class, "case_kind": case.kind,
                "producer": identity, "subject": identity, "runner": runner,
                "test": {
                    "repository": PRODUCER, "path": SOURCES[case.binary], "symbol": symbol,
                    "source_sha256": sha256(sources[case.binary]), "assertion_ids": [case.assertion],
                    "selector": f"--exact {case.selector}",
                },
                "fixtures": fixtures,
                "environment": {
                    "platform": "macos", "architecture": "aarch64",
                    "toolchains": [{"name": "rust", "version": plan["rust_version"]}],
                },
                "outcome": {
                    "status": "passed", "exit_code": 0, "result_path": (relative / filename).as_posix(),
                    "result_sha256": result_digest, "started_at": execution["started_at"],
                    "completed_at": execution["completed_at"],
                },
                "clean_source_tree": True, "metadata_only": True,
            })
        batch.rename(ROOT / relative)
    return ROOT / relative


def run(producer: Path, codec: Path, ssi: Path, effective_lock: Path, artifacts: Path) -> Path:
    if (sys.platform, platform.machine()) != ("darwin", "arm64"):
        raise ReplayError(Reason.ENVIRONMENT)
    producer = producer.resolve(strict=True)
    codec = codec.resolve(strict=True)
    ssi = ssi.resolve(strict=True)
    artifacts = artifacts.resolve(strict=True)
    runner_revision = clean_revision(ROOT)
    body = read_bounded(ROOT / PLAN_PATH, MAX_LOG_BYTES)
    plan = load_plan(body)
    revisions = (
        (producer, plan["rmdoc_revision"]), (codec, plan["codec_revision"]),
        (ssi, plan["ssi_revision"]), (ROOT, runner_revision),
    )
    if any(clean_revision(root) != revision for root, revision in revisions):
        raise ReplayError(Reason.SOURCE)
    with tempfile.TemporaryDirectory(prefix="native-mdoc-reader-") as temporary:
        work = Path(temporary)
        # The checked-in plan binds the local dependency archives and the lock
        # that resolved them. The producer's tracked lock is audited separately.
        for name, root in (("codec", codec), ("ssi", ssi)):
            archive = work / f"{name}.tar"
            with archive.open("xb") as stream:
                subprocess.run(
                    ["/usr/bin/git", "-C", root, "archive", "--format=tar", plan[f"{name}_revision"]],
                    stdout=stream, stderr=subprocess.DEVNULL, check=True, timeout=45,
                )
            if sha256(read_bounded(archive, MAX_INPUT_BYTES)) != plan[f"{name}_archive_sha256"]:
                raise ReplayError(Reason.SOURCE)
        snapshot(effective_lock, work / "Cargo.lock", maximum=MAX_INPUT_BYTES, digest=plan["local_lock_sha256"])
        for name, digest in plan["binaries"].items():
            destination = work / name
            snapshot(artifacts / name, destination, maximum=MAX_INPUT_BYTES, digest=digest)
            destination.chmod(0o700)
        executions = {
            case.assertion: execute(work / case.binary, {"selector": case.selector}, work, {})
            for case in CASES
        }
    if any(clean_revision(root) != revision for root, revision in revisions):
        raise ReplayError(Reason.SOURCE)
    return emit(plan, sha256(body), runner_revision, producer, executions)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rmdoc-root", required=True, type=Path)
    parser.add_argument("--codec-root", required=True, type=Path)
    parser.add_argument("--ssi-root", required=True, type=Path)
    parser.add_argument("--effective-lock", required=True, type=Path)
    parser.add_argument("--artifacts", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(run(args.rmdoc_root, args.codec_root, args.ssi_root, args.effective_lock, args.artifacts))
    except ReplayError as error:
        print(error, file=sys.stderr)
        return 65
    except (OSError, ValueError, subprocess.SubprocessError):
        print(Reason.EXECUTION.value, file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
