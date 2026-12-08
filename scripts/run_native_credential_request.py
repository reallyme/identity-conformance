#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay the reviewed native OpenID4VCI fixture and emit local observations."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PLAN_PATH = Path("plans/oidf/native-credential-request-replay.json")
RESULTS_PATH = Path("results/local/native-credential-request")
PRODUCER = "reallyme/identity"
RUNNER = "reallyme/identity-conformance"
REPLAY_CASES = ("complete", "substituted", "tampered", "lost-initial-response")
MAX_INPUT_BYTES = 128 * 1024 * 1024
MAX_KEY_BYTES = 64 * 1024
MAX_LOG_BYTES = 128 * 1024
RUN_TIMEOUT_SECONDS = 90
SHA256 = re.compile(r"[0-9a-f]{64}")
GIT_REVISION = re.compile(r"[0-9a-f]{40}")
NOTICE = (
    "SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n"
    "SPDX-License-Identifier: MIT OR Apache-2.0"
)


class Reason(str, Enum):
    SOURCE = "unverified_source"
    INPUT = "unverified_replay_input"
    ENVIRONMENT = "unsupported_replay_environment"
    EXECUTION = "replay_failed"
    OUTPUT = "evidence_write_failed"


class ReplayError(Exception):
    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)


def git_output(root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", os.fspath(root), *args],
        capture_output=True,
        timeout=15,
        check=False,
    )
    if completed.returncode != 0:
        raise ReplayError(Reason.SOURCE)
    return os.fsdecode(completed.stdout).strip()


def clean_revision(root: Path) -> str:
    if Path(git_output(root, "rev-parse", "--show-toplevel")) != root or git_output(
        root, "status", "--porcelain=v1", "--untracked-files=all"
    ):
        raise ReplayError(Reason.SOURCE)
    revision = git_output(root, "rev-parse", "HEAD")
    if not GIT_REVISION.fullmatch(revision):
        raise ReplayError(Reason.SOURCE)
    return revision


def read_bounded(path: Path, maximum: int) -> bytes:
    with path.open("rb") as stream:
        body = stream.read(maximum + 1)
    if len(body) > maximum:
        raise ReplayError(Reason.INPUT)
    return body


def sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def snapshot(source: Path, target: Path, *, maximum: int, digest: str | None) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Open only regular files. The private copy prevents later edits to a caller's
    # input path from changing what the already verified replay will execute.
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    digest_state = hashlib.sha256()
    with os.fdopen(fd, "rb") as original, target.open("xb") as copied:
        metadata = os.fstat(original.fileno())
        if not stat.S_ISREG(metadata.st_mode) or not 1 <= metadata.st_size <= maximum:
            raise ReplayError(Reason.INPUT)
        remaining = metadata.st_size
        while remaining:
            chunk = original.read(min(remaining, 128 * 1024))
            if not chunk:
                raise ReplayError(Reason.INPUT)
            digest_state.update(chunk)
            copied.write(chunk)
            remaining -= len(chunk)
        if original.read(1) or (digest is not None and digest_state.hexdigest() != digest):
            raise ReplayError(Reason.INPUT)
    target.chmod(0o600)


def run_replay(work: Path, selector: str) -> tuple[str, str, dict[str, dict[str, str]]]:
    replay_dir = work / "replay"
    replay_dir.mkdir(mode=0o700)
    (replay_dir / "tls").symlink_to(work / "tls", target_is_directory=True)
    for executable in (work / "host-test", work / "issuer/deferred_poll_fixture"):
        executable.chmod(0o700)

    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        child = subprocess.Popen(
            ["/bin/bash", work / "replay.sh", replay_dir, work / "issuer", work / "host-test"],
            cwd=work,
            env={"PATH": "/usr/bin:/bin:/opt/homebrew/bin", "LANG": "C", "TMPDIR": os.fspath(work)},
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        try:
            status = child.wait(timeout=RUN_TIMEOUT_SECONDS)
        finally:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
        stdout.seek(0)
        stderr.seek(0)
        stdout_body = stdout.read(MAX_LOG_BYTES + 1)
        stderr_body = stderr.read(MAX_LOG_BYTES + 1)

    expected = "".join(f"{case} passed\n" for case in REPLAY_CASES).encode("ascii")
    if status != 0 or stdout_body != expected or len(stderr_body) > MAX_LOG_BYTES:
        raise ReplayError(Reason.EXECUTION)

    log_digests = {}
    for case in REPLAY_CASES:
        wallet_log = read_bounded(replay_dir / f"wallet-{case}.log", MAX_LOG_BYTES)
        if f"test {selector} ... ok".encode("ascii") not in wallet_log.splitlines():
            raise ReplayError(Reason.EXECUTION)
        log_digests[case] = {
            "wallet_sha256": sha256(wallet_log),
            "issuer_stdout_sha256": sha256(read_bounded(replay_dir / f"issuer-{case}.log", MAX_LOG_BYTES)),
            "issuer_stderr_sha256": sha256(read_bounded(replay_dir / f"issuer-{case}.stderr", MAX_LOG_BYTES)),
        }
    return sha256(stdout_body), sha256(stderr_body), log_digests


def write_json(path: Path, value: object) -> str:
    content = (json.dumps(value, indent=2) + "\n").encode("utf-8")
    path.write_bytes(content)
    return sha256(content)


def run(arguments: argparse.Namespace) -> Path:
    if (sys.platform, platform.machine()) != ("darwin", "arm64"):
        raise ReplayError(Reason.ENVIRONMENT)

    framework_revision = clean_revision(ROOT)
    identity_root = arguments.identity_root.resolve(strict=True)
    issuer_root = arguments.issuer_root.resolve(strict=True)
    plan_body = read_bounded(ROOT / PLAN_PATH, MAX_LOG_BYTES)
    plan = json.loads(plan_body)
    if plan["schema"] != "reallyme.identity.native_credential_request_replay.v1":
        raise ReplayError(Reason.INPUT)
    if clean_revision(identity_root) != plan["identity_revision"] or clean_revision(
        issuer_root
    ) != plan["issuer_revision"]:
        raise ReplayError(Reason.SOURCE)
    if sha256(read_bounded(identity_root / plan["test_source"], MAX_LOG_BYTES)) != plan[
        "test_source_sha256"
    ] or sha256(read_bounded(issuer_root / "Cargo.lock", MAX_INPUT_BYTES)) != plan["inputs"][
        "issuer/Cargo.lock"
    ]:
        raise ReplayError(Reason.SOURCE)

    fixture_sources = {
        "replay.sh": arguments.replay_script,
        "host-test": arguments.host_test,
        **{
            name: arguments.issuer_fixture / name.removeprefix("issuer/")
            for name in plan["inputs"] if name.startswith("issuer/")
        },
        "tls/ca.pem": arguments.tls / "ca.pem",
        "tls/server.pem": arguments.tls / "server.pem",
    }
    if fixture_sources.keys() != plan["inputs"].keys():
        raise ReplayError(Reason.INPUT)

    started_at = datetime.now(UTC).isoformat()
    with tempfile.TemporaryDirectory(prefix="native-credential-replay-") as temporary:
        work = Path(temporary).resolve()
        for name, expected_digest in plan["inputs"].items():
            if not SHA256.fullmatch(expected_digest):
                raise ReplayError(Reason.INPUT)
            snapshot(fixture_sources[name], work / name, maximum=MAX_INPUT_BYTES, digest=expected_digest)
        # The listener needs the ephemeral test key. Keep it in the private run
        # directory, and bind the public leaf and trust anchor in the plan.
        snapshot(arguments.tls / "server.key", work / "tls/server.key", maximum=MAX_KEY_BYTES, digest=None)
        stdout_hash, stderr_hash, log_digests = run_replay(work, plan["selector"])
    completed_at = datetime.now(UTC).isoformat()

    if clean_revision(ROOT) != framework_revision or clean_revision(identity_root) != plan[
        "identity_revision"
    ] or clean_revision(issuer_root) != plan["issuer_revision"]:
        raise ReplayError(Reason.SOURCE)

    parent = ROOT / RESULTS_PATH
    if parent.resolve() != parent or subprocess.run(
        ["/usr/bin/git", "-C", ROOT, "check-ignore", "--quiet", "--", RESULTS_PATH],
        check=False,
        timeout=15,
    ).returncode != 0:
        raise ReplayError(Reason.OUTPUT)
    parent.mkdir(parents=True, exist_ok=True)

    run_id = secrets.token_hex(8)
    relative_output = RESULTS_PATH / run_id
    output = ROOT / relative_output
    with tempfile.TemporaryDirectory(prefix=".write-", dir=parent) as temporary_output:
        staged = Path(temporary_output) / "batch"
        staged.mkdir(mode=0o700)
        (staged / "observations").mkdir()
        bindings_hash = write_json(staged / "input-bindings.json", {
            "issuer_revision": plan["issuer_revision"],
            "input_sha256": plan["inputs"],
            "case_log_sha256": log_digests,
            "assertion_cases": {
                check["assertion_id"]: check["case"] for check in plan["observations"]
            },
        })
        for check in plan["observations"]:
            assertion = check["assertion_id"]
            if check["case"] not in log_digests:
                raise ReplayError(Reason.INPUT)
            observation_id = f"native-credential-request-{run_id}-{assertion}"
            requirement = {
                "observation_id": observation_id,
                "requirement_id": plan["requirement_id"],
                "requirement_sha256": plan["requirement_sha256"],
            }
            result_filename = f"{assertion}-result.json"
            result_hash = write_json(staged / result_filename, {
                "$comment": NOTICE,
                "schema": "reallyme.identity.conformance_execution_result.v1",
                **requirement,
                "status": "passed",
                "exit_code": 0,
                "assertion_results": [{"assertion_id": assertion, "status": "passed"}],
                "stdout_sha256": stdout_hash,
                "stderr_sha256": stderr_hash,
            })
            identity = {"repository": PRODUCER, "source_revision": plan["identity_revision"]}
            write_json(staged / "observations" / f"{observation_id}.json", {
                "$comment": NOTICE,
                "schema": "reallyme.identity.conformance_execution_observation.v1",
                **requirement,
                "taxonomy_source_sha256": plan["taxonomy_source_sha256"],
                "evidence_class": check["evidence_class"],
                "case_kind": check["case_kind"],
                "producer": identity,
                "subject": identity,
                "runner": {
                    "repository": RUNNER,
                    "source_revision": framework_revision,
                    "release_version": (ROOT / "VERSION").read_text(encoding="ascii").strip(),
                    "command_id": "native-credential-request-replay",
                    "command_manifest_path": PLAN_PATH.as_posix(),
                    "command_manifest_sha256": sha256(plan_body),
                },
                "test": {
                    "repository": PRODUCER,
                    "path": plan["test_source"],
                    "symbol": plan["selector"].rsplit("::", 1)[-1],
                    "selector": f"--ignored --exact {plan['selector']}",
                    "source_sha256": plan["test_source_sha256"],
                    "assertion_ids": [assertion],
                },
                "fixtures": [
                    {"repository": RUNNER, "path": PLAN_PATH.as_posix(), "sha256": sha256(plan_body)},
                    {"repository": RUNNER, "path": (relative_output / "input-bindings.json").as_posix(),
                     "sha256": bindings_hash},
                ],
                "environment": {
                    "platform": "macos", "architecture": "aarch64",
                    "toolchains": [{"name": "rust", "version": plan["rust_version"]}],
                },
                "outcome": {
                    "status": "passed", "exit_code": 0,
                    "result_path": (relative_output / result_filename).as_posix(),
                    "result_sha256": result_hash,
                    "started_at": started_at, "completed_at": completed_at,
                },
                "clean_source_tree": True,
                "metadata_only": True,
            })
        staged.rename(output)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity-root", required=True, type=Path)
    parser.add_argument("--issuer-root", required=True, type=Path)
    parser.add_argument("--issuer-fixture", required=True, type=Path)
    parser.add_argument("--replay-script", required=True, type=Path)
    parser.add_argument("--host-test", required=True, type=Path)
    parser.add_argument("--tls", required=True, type=Path)
    try:
        output = run(parser.parse_args())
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
