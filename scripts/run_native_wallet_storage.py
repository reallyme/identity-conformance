#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay the reviewed Identity Wallet storage cases and emit local observations."""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import os
import platform
import secrets
import signal
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from run_native_credential_request import (
    MAX_INPUT_BYTES, MAX_LOG_BYTES, NOTICE, PRODUCER, ROOT, RUNNER,
    Reason, ReplayError, clean_revision, git_output, read_bounded, sha256, snapshot, write_json,
)


PLAN_PATH = Path("plans/native/wallet-storage-replay.json")
RESULTS_PATH = Path("results/local/native-wallet-storage")
PLAN_SCHEMA = "reallyme.identity.native_wallet_storage_replay.v1"
COMMAND_ID = "native-wallet-storage-replay"
SOURCE_LIMIT = 1024 * 1024
TIMEOUT_SECONDS = 45


def execute(executable: Path, case: dict, work: Path, tools: dict[str, Path]) -> dict[str, str]:
    selector = case["selector"]
    command = [executable, "--exact", selector]
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "TMPDIR": os.fspath(work)}
    if case.get("environment"):
        command.append("--ignored")
        environment.update({
            key: os.pathsep.join(os.fspath(work / value) for value in values)
            for key, values in case["environment"].items()
        })
    if case.get("uses_node"):
        environment["PATH"] = os.pathsep.join((os.fspath(tools["node"].parent), environment["PATH"]))
    if case.get("uses_browser"):
        environment["REALLYME_IDENTITY_TEST_BROWSER"] = os.fspath(tools["chrome"])
    if case.get("uses_swift"):
        environment["REALLYME_SWIFT_TEST_HELPER"] = os.fspath(tools["swift_helper"])
    if case.get("uses_java"):
        environment["JAVA_HOME"] = os.fspath(tools["java"].parent.parent)
        environment["PATH"] = os.pathsep.join((os.fspath(tools["java"].parent), environment["PATH"]))
    # Each selector writes its synthetic database to this private directory.
    # Kill the process group on timeout so no binding helper can outlive it.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        started = datetime.now(UTC).isoformat()
        with subprocess.Popen(
            command, cwd=work, env=environment, stdin=subprocess.DEVNULL,
            stdout=stdout, stderr=stderr, start_new_session=True,
        ) as child:
            try:
                status = child.wait(timeout=TIMEOUT_SECONDS)
            finally:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait()
        completed = datetime.now(UTC).isoformat()
        stdout.seek(0)
        stderr.seek(0)
        output = stdout.read(MAX_LOG_BYTES + 1)
        diagnostic = stderr.read(MAX_LOG_BYTES + 1)
    lines = output.splitlines()
    if (
        status or len(output) > MAX_LOG_BYTES or len(diagnostic) > MAX_LOG_BYTES
        or b"running 1 test" not in lines or f"test {selector} ... ok".encode("ascii") not in lines
    ):
        raise ReplayError(Reason.EXECUTION)
    return {
        "started_at": started, "completed_at": completed,
        "stdout_sha256": sha256(output), "stderr_sha256": sha256(diagnostic),
    }


def verify_source(path: Path, binding: dict[str, str]) -> None:
    body = read_bounded(path / binding["path"], SOURCE_LIMIT)
    symbol = binding.get("symbol")
    if sha256(body) != binding["source_sha256"] or (symbol is not None and symbol.encode() not in body):
        raise ReplayError(Reason.SOURCE)


def emit(plan: dict, plan_sha256: str, runner_revision: str, executions: dict) -> Path:
    parent = ROOT / RESULTS_PATH
    ignored = subprocess.run(
        ["/usr/bin/git", "-C", ROOT, "check-ignore", "--quiet", "--", RESULTS_PATH],
        check=False, timeout=15,
    )
    if parent.resolve() != parent or ignored.returncode != 0:
        raise ReplayError(Reason.OUTPUT)
    parent.mkdir(parents=True, exist_ok=True)
    relative = RESULTS_PATH / secrets.token_hex(8)
    output = ROOT / relative
    identity = {"repository": PRODUCER, "source_revision": plan["identity_revision"]}
    runner = {
        "repository": RUNNER, "source_revision": runner_revision,
        "release_version": (ROOT / "VERSION").read_text(encoding="ascii").strip(),
        "command_id": COMMAND_ID, "command_manifest_path": PLAN_PATH.as_posix(),
        "command_manifest_sha256": plan_sha256,
    }
    fixtures = [{"repository": RUNNER, "path": PLAN_PATH.as_posix(), "sha256": plan_sha256}]
    fixtures.extend({
        "repository": PRODUCER, "path": binding["path"], "sha256": binding["source_sha256"],
    } for binding in plan["source_bindings"])
    with tempfile.TemporaryDirectory(prefix=".write-", dir=parent) as temporary:
        batch = Path(temporary) / "batch"
        batch.mkdir(mode=0o700)
        observation_dir = batch / "observations"
        observation_dir.mkdir()
        for check in plan["observations"]:
            assertion = check["assertion_id"]
            observation_id = f"native-wallet-storage-{relative.name}-{assertion}"
            requirement = {
                "observation_id": observation_id,
                "requirement_id": check["requirement_id"],
                "requirement_sha256": check["requirement_sha256"],
            }
            case = plan["cases"][check["case"]]
            execution = executions[check["case"]]
            filename = f"{assertion}-result.json"
            result_sha256 = write_json(batch / filename, {
                "$comment": NOTICE, "schema": "reallyme.identity.conformance_execution_result.v1",
                **requirement, "status": "passed", "exit_code": 0,
                "assertion_results": [{"assertion_id": assertion, "status": "passed"}],
                "stdout_sha256": execution["stdout_sha256"],
                "stderr_sha256": execution["stderr_sha256"],
            })
            flag = " --ignored" if case.get("environment") else ""
            write_json(observation_dir / f"{observation_id}.json", {
                "$comment": NOTICE,
                "schema": "reallyme.identity.conformance_execution_observation.v1",
                **requirement, "taxonomy_source_sha256": plan["taxonomy_source_sha256"],
                "evidence_class": check["evidence_class"], "case_kind": check["case_kind"],
                "producer": identity, "subject": identity, "runner": runner,
                "test": {
                    "repository": PRODUCER, "path": check["path"], "symbol": check["symbol"],
                    "source_sha256": check["source_sha256"], "assertion_ids": [assertion],
                    "selector": f"--exact {case['selector']}{flag}",
                },
                "fixtures": fixtures,
                "environment": {
                    "platform": "macos", "architecture": "aarch64",
                    "toolchains": [{"name": "rust", "version": plan["rust_version"]}],
                },
                "outcome": {
                    "status": "passed", "exit_code": 0,
                    "result_path": (relative / filename).as_posix(), "result_sha256": result_sha256,
                    "started_at": execution["started_at"], "completed_at": execution["completed_at"],
                },
                "clean_source_tree": True, "metadata_only": True,
            })
        batch.rename(output)
    return output


def asset_digest(path: Path) -> str:
    if path.resolve(strict=True) != path or not path.is_file():
        raise ReplayError(Reason.INPUT)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def tree_digest(root: Path) -> str:
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ReplayError(Reason.INPUT)
    digest = hashlib.sha256()
    for entry in sorted(root.rglob("*")):
        if entry.is_symlink():
            raise ReplayError(Reason.INPUT)
        if entry.is_dir():
            continue
        relative = entry.relative_to(root).as_posix()
        digest.update(json.dumps([relative, asset_digest(entry)], ensure_ascii=True).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def verify_build(identity: Path, build: Path, plan: dict) -> None:
    # The clean producer and the build tree differ only in the lockfile used
    # to resolve the local SSI source. The published lock remains in the audit.
    if (
        git_output(build, "rev-parse", "--show-toplevel") != os.fspath(build)
        or git_output(build, "rev-parse", "HEAD") != plan["identity_revision"]
        or git_output(build, "status", "--porcelain=v1", "--untracked-files=all") != "M Cargo.lock"
        or asset_digest(build / "Cargo.lock") != plan["local_lock_sha256"]
    ):
        raise ReplayError(Reason.SOURCE)
    if any(tree_digest(build / path) != digest for path, digest in plan.get("build_trees", {}).items()):
        raise ReplayError(Reason.INPUT)
    if clean_revision(identity) != plan["identity_revision"]:
        raise ReplayError(Reason.SOURCE)


def run(identity: Path, build: Path, artifacts: Path, tool_paths: dict[str, Path]) -> Path:
    if (sys.platform, platform.machine()) != ("darwin", "arm64"):
        raise ReplayError(Reason.ENVIRONMENT)
    identity = identity.resolve(strict=True)
    build = build.resolve(strict=True)
    artifacts = artifacts.resolve(strict=True)
    runner_revision = clean_revision(ROOT)
    plan_body = read_bounded(ROOT / PLAN_PATH, MAX_LOG_BYTES)
    plan = json.loads(plan_body)
    if plan["schema"] != PLAN_SCHEMA:
        raise ReplayError(Reason.INPUT)
    roots = {identity.parent / name: rev for name, rev in plan["sibling_revisions"].items()}
    if any(clean_revision(root) != revision for root, revision in roots.items()):
        raise ReplayError(Reason.SOURCE)
    verify_build(identity, build, plan)
    tools = {name: tool_paths[name].resolve(strict=True) for name in plan.get("tools", {})}
    if any(asset_digest(tools[name]) != digest for name, digest in plan.get("tools", {}).items()):
        raise ReplayError(Reason.ENVIRONMENT)
    for binding in [*plan["source_bindings"], *plan["observations"]]:
        verify_source(identity, binding)
    assertions = {check["assertion_id"] for check in plan["observations"]}
    if len(assertions) != len(plan["observations"]):
        raise ReplayError(Reason.INPUT)

    with tempfile.TemporaryDirectory(prefix="native-wallet-storage-") as temporary:
        work = Path(temporary)
        for name, digest in plan["artifacts"].items():
            source = artifacts / name
            destination = work / name
            try:
                if source.resolve(strict=True) != source:
                    raise ReplayError(Reason.INPUT)
                snapshot(source, destination, maximum=MAX_INPUT_BYTES, digest=digest)
            except OSError:
                raise ReplayError(Reason.INPUT) from None
            destination.chmod(0o700)
        # Child SDK fixtures are resolved relative to the manifest path baked
        # into the test executable, so the build tree itself must be verified.
        if plan.get("build_trees"):
            with (work / "runtime-tests").open("rb") as executable, mmap.mmap(
                executable.fileno(), 0, access=mmap.ACCESS_READ
            ) as contents:
                if contents.find(bytes(build / "crates/runtime")) < 0:
                    raise ReplayError(Reason.INPUT)
        executions = {
            name: execute(work / case["binary"], case, work, tools)
            for name, case in plan["cases"].items()
        }
    verify_build(identity, build, plan)
    if clean_revision(ROOT) != runner_revision or any(
        clean_revision(root) != revision for root, revision in roots.items()
    ):
        raise ReplayError(Reason.SOURCE)
    return emit(plan, sha256(plan_body), runner_revision, executions)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity-root", required=True, type=Path)
    parser.add_argument("--build-root", required=True, type=Path)
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--node", type=Path)
    parser.add_argument("--chrome", type=Path)
    parser.add_argument("--java", type=Path)
    parser.add_argument("--swift-helper", type=Path)
    args = parser.parse_args()
    tools = {name: value for name in ("node", "chrome", "java", "swift_helper") if (value := getattr(args, name)) is not None}
    try:
        print(run(args.identity_root, args.build_root, args.artifacts, tools))
    except ReplayError as error:
        print(error, file=sys.stderr)
        return 65
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print(Reason.EXECUTION.value, file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
