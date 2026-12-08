#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run bound OpenID4VP tests and replay the retained OIDF result assertions."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
import json
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import tempfile
import tomllib
from typing import NamedTuple

from run_native_credential_request import (
    MAX_INPUT_BYTES,
    MAX_LOG_BYTES,
    NOTICE,
    ROOT,
    RUNNER,
    Reason,
    ReplayError,
    clean_revision,
    read_bounded,
    sha256,
    write_json,
)


PRODUCER = "reallyme/openid4vp"
IDENTITY = "reallyme/identity"
SUBMISSION = "command:identity.openid4vp.authorization_response.submit"
COMMAND = "openid4vp-execution-replay"
RESULTS = Path("results/local") / COMMAND
CAMPAIGN = Path("conformance/oidf/evidence/local-2026-12-08/suite-observations.json")
MATRIX = Path("conformance/oidf/profile-matrix.json")
COLLECTOR = Path("conformance/scripts/collect_oidf_local_observation.py")
CATALOGUE = Path("taxonomy/conformance/oidf-module-coverage.yaml")
CLAIM_PREFIXES = (
    "claim-rule:claim_models.claims_path_pointer.",
    "claim-rule:claim_models.restricted_identifier.",
)
COMMANDS = frozenset({
    "command:identity.mdoc.create_session_transcript",
    "command:identity.dcql.explain_match",
    "command:identity.openid4vp.authorization_request.send",
    "command:identity.openid4vp.error.normalize",
})
KINDS = {
    "behavior_test": "positive",
    "invalid_input_test": "invalid_input",
    "round_trip_test": "round_trip",
    "conformance_result": "interoperability",
}
TEST_SYMBOL = re.compile(r"fn ([A-Za-z0-9_]+)\(")
REVISION = re.compile(r"[0-9a-f]{40}")
COMPONENT = re.compile(r"[a-z][a-z0-9-]*")
OPENID4VP_SOURCE_LOCK = Path("conformance/oidf/build-sources.toml")
SUBMISSION_SOURCE_LOCK = Path("contracts/coverage/openid4vp-submission-build.toml")
SUBMISSION_PACKAGES = (
    "--package", "reallyme-identity-oidf-openid4vp-wallet-harness",
    "--package", "reallyme-identity-oidf-openid4vp-wallet-host",
)


class Execution(NamedTuple):
    started_at: str
    completed_at: str
    stdout_sha256: str
    stderr_sha256: str


def now() -> str:
    return datetime.now(UTC).isoformat()


def read_json(path: Path):
    return json.loads(read_bounded(path, MAX_INPUT_BYTES))


def confined_file(root: Path, relative: str) -> Path:
    path = root / relative
    if not path.is_relative_to(root) or path.resolve(strict=True) != path or not path.is_file():
        raise ReplayError(Reason.SOURCE)
    return path


def execute(argv, cwd, timeout: int, maximum: int = MAX_LOG_BYTES):
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        started = now()
        result = subprocess.run(
            argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            timeout=timeout, check=False,
        )
        completed = now()
        stdout.seek(0)
        stderr.seek(0)
        out = stdout.read(maximum + 1)
        err = stderr.read(maximum + 1)
    if result.returncode != 0 or len(out) > maximum or len(err) > maximum:
        raise ReplayError(Reason.EXECUTION)
    return out, Execution(started, completed, sha256(out), sha256(err))


def build_fixtures(root: Path, owner: str, config: Path | None):
    if config is None:
        if owner == IDENTITY:
            raise ReplayError(Reason.SOURCE)
        return []

    source_lock = SUBMISSION_SOURCE_LOCK if owner == IDENTITY else OPENID4VP_SOURCE_LOCK
    paths = (Path("Cargo.lock"), source_lock)
    lock = tomllib.loads(read_bounded(confined_file(root, source_lock.as_posix()), MAX_LOG_BYTES).decode())
    sources = lock.get("sources")
    if set(lock) != {"sources"} or not isinstance(sources, dict) or "ssi" not in sources:
        raise ReplayError(Reason.SOURCE)
    allowed = {root}
    for component, revision in sources.items():
        if not COMPONENT.fullmatch(component) or not isinstance(revision, str) or not REVISION.fullmatch(revision):
            raise ReplayError(Reason.SOURCE)
        checkout = root.parent / component
        if checkout.resolve(strict=True) != checkout or clean_revision(checkout) != revision:
            raise ReplayError(Reason.SOURCE)
        allowed.add(checkout)
    settings = tomllib.loads(read_bounded(config, MAX_LOG_BYTES).decode())
    if set(settings) != {"patch"} or set(settings["patch"]) != {"crates-io"}:
        raise ReplayError(Reason.SOURCE)
    for patch in settings["patch"]["crates-io"].values():
        if set(patch) != {"path"} or not isinstance(patch["path"], str):
            raise ReplayError(Reason.SOURCE)
        source = Path(patch["path"])
        if source.resolve(strict=True) != source or not any(source.is_relative_to(path) for path in allowed):
            raise ReplayError(Reason.SOURCE)

    return [{
        "repository": owner, "path": path.as_posix(),
        "sha256": sha256(read_bounded(confined_file(root, path.as_posix()), MAX_INPUT_BYTES)),
    } for path in paths]


def test_targets(root: Path, owner: str, config: Path | None):
    cargo = ["cargo"]
    if config is not None:
        cargo.extend(("--config", config))
    scope = SUBMISSION_PACKAGES if owner == IDENTITY else ("--workspace", "--all-features")
    compiled, _ = execute(
        [*cargo, "test", "--locked", "--offline", *scope,
         "--no-run", "--message-format=json"],
        root, 900, MAX_INPUT_BYTES,
    )
    targets = {}
    for line in compiled.splitlines():
        entry = json.loads(line)
        executable = entry.get("executable")
        if entry.get("reason") == "compiler-artifact" and entry.get("profile", {}).get("test") and executable:
            source = Path(entry["target"]["src_path"])
            if source.is_relative_to(root):
                targets[source] = Path(executable)
    return targets


def locate_executables(root, source, targets):
    parts = source.relative_to(root).parts
    if "tests" in parts:
        index = parts.index("tests")
        test_path = root.joinpath(*parts[:index + 1], Path(parts[index + 1]).with_suffix(".rs"))
        if test_path in targets:
            return (targets[test_path],)
    if "src" in parts:
        directory = root.joinpath(*parts[:parts.index("src") + 1])
        return tuple(exe for candidate, exe in targets.items() if candidate.parent == directory)
    raise ReplayError(Reason.SOURCE)


def run_rust_test(root, source, symbol, targets, listings, results):
    match = TEST_SYMBOL.fullmatch(symbol)
    if not match:
        raise ReplayError(Reason.INPUT)
    test_name = match.group(1)
    matches = []
    for target in locate_executables(root, source, targets):
        if target not in listings:
            listing, _ = execute([target, "--list", "--format", "terse"], root, 30)
            listings[target] = [
                line.removesuffix(": test") for line in listing.decode().splitlines()
                if line.endswith(": test")
            ]
        matches.extend((target, selector) for selector in listings[target]
                       if selector.rsplit("::", 1)[-1] == test_name)
    if len(matches) != 1:
        raise ReplayError(Reason.SOURCE)
    target, selector = matches[0]
    key = (target, selector)
    if key not in results:
        output, execution = execute([target, "--exact", selector], root, 60)
        if (
            f"test {selector} ... ok".encode() not in output.splitlines()
            or b"test result: ok. 1 passed; 0 failed;" not in output
        ):
            raise ReplayError(Reason.EXECUTION)
        results[key] = execution
    return f"--exact {selector}", results[key]


def replay_oidf(root, taxonomy, sources):
    report = confined_file(root, CAMPAIGN.as_posix())
    with tempfile.TemporaryDirectory(prefix="openid4vp-oidf-replay-") as work:
        output = Path(work) / "suite-observations.json"
        command = [sys.executable, root / COLLECTOR, "--matrix", root / MATRIX, "--output", output]
        for profile, archive in sources:
            command.extend(("--source", profile, archive))
        _, execution = execute(command, root, 120)
        actual = read_bounded(output, MAX_INPUT_BYTES)
        if actual != read_bounded(report, MAX_INPUT_BYTES):
            raise ReplayError(Reason.EXECUTION)
        campaign = json.loads(actual)
    raw_catalogue, _ = execute(
        ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load_file(ARGV.fetch(0)))",
         taxonomy / CATALOGUE],
        taxonomy, 30, MAX_INPUT_BYTES,
    )
    catalogue = json.loads(raw_catalogue)["oidf_module_coverage"]["requirements"]
    run_modules = {m["module_id"] for suite in campaign["suites"] for m in suite["modules"]}
    return catalogue, run_modules, execution


def selected(requirement_id: str) -> bool:
    return requirement_id.startswith(("oidf:vp_", *CLAIM_PREFIXES)) or requirement_id in COMMANDS


def bound_checks(inventory, ledger, owner=PRODUCER):
    if inventory["taxonomy_source_sha256"] != ledger["taxonomy_source_sha256"] or ledger["repository"] != owner:
        raise ReplayError(Reason.SOURCE)
    in_scope = (lambda key: key == SUBMISSION) if owner == IDENTITY else selected
    required = {r["requirement_id"]: r for r in inventory["requirements"]
                if r["owner_repository"] == owner and in_scope(r["requirement_id"])}
    checks = []
    for row in ledger["requirements"]:
        key = row["requirement_id"]
        if key not in required:
            continue
        item = required.pop(key)
        if row["status"] != "implemented" or item["requirement_sha256"] != row["requirement_sha256"]:
            raise ReplayError(Reason.SOURCE)
        executable = set(item["required_evidence"]) & KINDS.keys()
        evidence = [e for e in row["evidence"] if e["class"] in executable]
        if {e["class"] for e in evidence} != executable or len(evidence) != len(executable):
            raise ReplayError(Reason.SOURCE)
        checks.extend((item, locator) for locator in evidence)
    if required or not checks:
        raise ReplayError(Reason.SOURCE)
    return checks


def emit(staged, relative_output, check, evidence, run_id, provenance, selector, execution):
    identifier = check["requirement_id"]
    digest = check["requirement_sha256"]
    evidence_class = evidence["class"]
    assertion = "check-" + sha256(f"{identifier}/{evidence_class}".encode())[:24]
    observation_id = f"{COMMAND}-{run_id}-{assertion}"
    binding = {
        "observation_id": observation_id, "requirement_id": identifier, "requirement_sha256": digest,
    }
    result_file = f"{assertion}-result.json"
    result_digest = write_json(staged / result_file, {
        "$comment": NOTICE, "schema": "reallyme.identity.conformance_execution_result.v1",
        **binding, "status": "passed", "exit_code": 0,
        "assertion_results": [{"assertion_id": assertion, "status": "passed"}],
        "stdout_sha256": execution.stdout_sha256, "stderr_sha256": execution.stderr_sha256,
    })
    write_json(staged / "observations" / f"{observation_id}.json", {
        "$comment": NOTICE, "schema": "reallyme.identity.conformance_execution_observation.v1",
        **binding, **provenance, "evidence_class": evidence_class, "case_kind": KINDS[evidence_class],
        "test": {
            "repository": provenance["producer"]["repository"],
            "path": evidence["path"], "symbol": evidence["symbol"],
            "selector": selector, "source_sha256": evidence["source_sha256"],
            "assertion_ids": [assertion],
        },
        "outcome": {
            "status": "passed", "exit_code": 0, "result_path": (relative_output / result_file).as_posix(),
            "result_sha256": result_digest, "started_at": execution.started_at,
            "completed_at": execution.completed_at,
        },
        "clean_source_tree": True, "metadata_only": True,
    })


def run(producer: Path, taxonomy: Path, ledger_path: Path, exports, owner=PRODUCER, config=None):
    if (sys.platform, platform.machine()) != ("darwin", "arm64"):
        raise ReplayError(Reason.ENVIRONMENT)
    producer_revision = clean_revision(producer)
    framework_revision = clean_revision(ROOT)
    clean_revision(taxonomy)
    inventory = read_json(taxonomy / "conformance/inventory/requirements.json")
    ledger = read_json(ledger_path)
    if ledger["generated_by"]["source_revision"] != producer_revision:
        raise ReplayError(Reason.SOURCE)
    checks = bound_checks(inventory, ledger, owner)
    fixtures = build_fixtures(producer, owner, config)
    targets = test_targets(producer, owner, config)
    archive = replay_oidf(producer, taxonomy, exports) if owner == PRODUCER else None
    identity = {"repository": owner, "source_revision": producer_revision}
    manifest = Path(__file__).resolve().relative_to(ROOT)
    version, _ = execute(["rustc", "--version"], producer, 30)
    provenance = {
        "taxonomy_source_sha256": inventory["taxonomy_source_sha256"],
        "producer": identity, "subject": identity,
        "runner": {
            "repository": RUNNER, "source_revision": framework_revision, "command_id": COMMAND,
            "release_version": (ROOT / "VERSION").read_text(encoding="ascii").strip(),
            "command_manifest_path": manifest.as_posix(),
            "command_manifest_sha256": sha256(read_bounded(ROOT / manifest, MAX_LOG_BYTES)),
        },
        "environment": {"platform": "macos", "architecture": "aarch64",
                        "toolchains": [{"name": "rust", "version": version.decode().split()[1]}]},
        "fixtures": fixtures,
    }

    parent = ROOT / RESULTS
    if parent.resolve() != parent or subprocess.run(
        ["/usr/bin/git", "-C", ROOT, "check-ignore", "--quiet", "--", RESULTS],
        check=False, timeout=15,
    ).returncode != 0:
        raise ReplayError(Reason.OUTPUT)
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    run_id = secrets.token_hex(8)
    relative_output = RESULTS / run_id
    listings, native_results = {}, {}
    with tempfile.TemporaryDirectory(prefix=".write-", dir=parent) as work:
        staged = Path(work) / "batch"
        (staged / "observations").mkdir(parents=True, mode=0o700)
        for item, evidence in checks:
            path = confined_file(producer, evidence["path"])
            binding = read_bounded(path, MAX_INPUT_BYTES)
            if sha256(binding) != evidence["source_sha256"] or evidence["symbol"].encode() not in binding:
                raise ReplayError(Reason.SOURCE)
            if evidence["class"] == "conformance_result":
                if archive is None:
                    raise ReplayError(Reason.SOURCE)
                catalogue, observed, execution = archive
                requirement = catalogue[item["requirement_id"].removeprefix("oidf:")]
                modules = [name for name in observed if re.fullmatch(requirement["module_pattern"], name)]
                if len(modules) != requirement["expected_module_count"] or evidence["symbol"] not in modules:
                    raise ReplayError(Reason.EXECUTION)
                selector = "archive replay " + item["requirement_id"]
                current = {**provenance, "fixtures": [{
                    "repository": PRODUCER, "path": CAMPAIGN.as_posix(),
                    "sha256": sha256(read_bounded(producer / CAMPAIGN, MAX_INPUT_BYTES)),
                }]}
            else:
                selector, execution = run_rust_test(
                    producer, path, evidence["symbol"], targets, listings, native_results,
                )
                current = provenance
            emit(staged, relative_output, item, evidence, run_id, current, selector, execution)
        if (clean_revision(producer) != producer_revision or clean_revision(ROOT) != framework_revision
                or build_fixtures(producer, owner, config) != fixtures):
            raise ReplayError(Reason.SOURCE)
        staged.rename(ROOT / relative_output)
    return ROOT / relative_output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer-root", type=Path, required=True)
    parser.add_argument("--taxonomy-root", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--source", nargs=2, action="append", default=[], metavar=("PROFILE", "ZIP"))
    parser.add_argument("--cargo-config", type=Path)
    parser.add_argument("--identity-submission", action="store_true")
    args = parser.parse_args()
    if args.identity_submission and (args.source or args.cargo_config is None):
        parser.error("Identity submission requires a pinned Cargo configuration and uses native tests.")
    if not args.identity_submission and not args.source:
        parser.error("OpenID4VP replay requires the retained OIDF exports.")
    try:
        output = run(
            args.producer_root.resolve(strict=True), args.taxonomy_root.resolve(strict=True),
            args.ledger, args.source, IDENTITY if args.identity_submission else PRODUCER,
            args.cargo_config.resolve(strict=True) if args.cargo_config else None,
        )
    except ReplayError as error:
        print(error, file=sys.stderr)
        return 65
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        print(Reason.EXECUTION.value, file=sys.stderr)
        return 65
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
