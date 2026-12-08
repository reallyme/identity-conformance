#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Validate a candidate OIDF suite against the submission lock and upstream Git objects."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from enum import Enum
from pathlib import Path

from verify_eu_normative_ledgers import REPOSITORY_ROOT, EuLedgerError, exact_object, git_source
from verify_oidf_normative_ledger import OidfLedgerError, load_object


PLAN = REPOSITORY_ROOT / "plans/oidf/suite-qualification.json"
SUBMISSION_LOCK = REPOSITORY_ROOT / "upstream/oidf/conformance-suite.lock.json"
REVIEW_ROLES = {
    ("openid4vci", "issuer"), ("openid4vci", "wallet"),
    ("openid4vp", "verifier"), ("openid4vp", "wallet"),
}
SUITE_REF = re.compile(r"release-v([0-9]+)\.([0-9]+)\.([0-9]+)")
SOURCE_PATH = re.compile(r"src/main/java/net/openid/conformance/(?:[A-Za-z0-9_]+/)+[A-Za-z0-9_]+\.java")
INVENTORY_SCOPES = {
    "certification": "certification",
    "engineering": "non_certification_final_engineering",
}
INVENTORY_COUNTS = ("plan_configuration_count", "module_execution_count")
SOURCE_BINDING_COUNTS = ("module_count", "direct_requirement_trace_count", "direct_requirement_token_count")


class QualificationReason(Enum):
    INVALID_PLAN = "invalid_plan"
    BASELINE_MISMATCH = "baseline_mismatch"
    CANDIDATE_MISMATCH = "candidate_mismatch"
    INVALID_ARTIFACT = "invalid_artifact"
    INVALID_INVENTORY = "invalid_inventory"
    INVALID_SOURCE_BINDINGS = "invalid_source_bindings"
    INVALID_PROFILE_REVIEW = "invalid_profile_review"


class QualificationError(Exception):
    def __init__(self, reason: QualificationReason) -> None:
        self.reason = reason
        super().__init__(reason.value)


def release_version(ref: object) -> tuple[int, ...]:
    match = SUITE_REF.fullmatch(ref) if isinstance(ref, str) and len(ref) <= 24 else None
    if match is None:
        raise QualificationError(QualificationReason.INVALID_PLAN)
    return tuple(int(part) for part in match.groups())


def resolve_release(repository: Path, ref: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repository), "rev-parse", "--verify", f"refs/tags/{ref}^{{commit}}"],
            check=True, capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        raise QualificationError(QualificationReason.CANDIDATE_MISMATCH) from error
    return result.stdout.strip()


def canonical_sha256(document: object) -> str:
    payload = json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_candidate_inventories(
    value: object, candidate: dict[str, object], snapshots: Path | None,
) -> None:
    inventories = exact_object(value, set(INVENTORY_SCOPES))
    for mode, scope in INVENTORY_SCOPES.items():
        expected = exact_object(inventories[mode], {"canonical_sha256", *INVENTORY_COUNTS})
        digest = expected["canonical_sha256"]
        if (
            not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or not all(type(expected[key]) is int and expected[key] > 0 for key in INVENTORY_COUNTS)
        ):
            raise QualificationError(QualificationReason.INVALID_INVENTORY)
        if snapshots is None:
            continue
        inventory = load_object(snapshots / f"{mode}-modules.json")
        if (
            inventory.get("suite_ref") != candidate["ref"]
            or inventory.get("suite_commit") != candidate["commit"]
            or inventory.get("inventory_scope") != scope
            or any(inventory.get(key) != expected[key] for key in INVENTORY_COUNTS)
            or canonical_sha256(inventory) != digest
        ):
            raise QualificationError(QualificationReason.INVALID_INVENTORY)


def verify_candidate_source_bindings(
    value: object, repository_url: str, candidate: dict[str, object], path: Path | None,
) -> None:
    expected = exact_object(value, {"canonical_sha256", *SOURCE_BINDING_COUNTS})
    digest = expected["canonical_sha256"]
    if (
        not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or not all(type(expected[key]) is int and expected[key] > 0 for key in SOURCE_BINDING_COUNTS)
        or expected["direct_requirement_trace_count"] > expected["module_count"]
        or expected["direct_requirement_token_count"] < expected["direct_requirement_trace_count"]
    ):
        raise QualificationError(QualificationReason.INVALID_SOURCE_BINDINGS)
    if path is None:
        return
    bindings = load_object(path)
    counts = bindings.get("counts")
    if (
        bindings.get("schema") != "reallyme.identity.oidf_suite_source_bindings.v1"
        or bindings.get("suite") != {
            "repository": repository_url, "ref": candidate["ref"], "commit": candidate["commit"],
        }
        or not isinstance(counts, dict)
        or any(counts.get(key) != expected[key] for key in SOURCE_BINDING_COUNTS)
        or canonical_sha256(bindings) != digest
    ):
        raise QualificationError(QualificationReason.INVALID_SOURCE_BINDINGS)


def verify_qualification(
    document: object, lock: dict[str, object], repository: Path | None, snapshots: Path | None = None,
    source_bindings: Path | None = None,
) -> int:
    plan = exact_object(
        document, {
            "$comment", "schema", "suite_repository", "baseline", "candidate", "execution_evidence",
            "certification_claim", "source_artifacts", "candidate_inventories", "candidate_source_bindings",
            "profile_reviews", "promotion_requirements",
        },
    )
    suite_repository = "https://gitlab.com/openid/conformance-suite.git"
    if (
        plan["schema"] != "reallyme.identity.oidf_suite_qualification.v1"
        or plan["suite_repository"] != suite_repository
        or plan["execution_evidence"] is not False
        or plan["certification_claim"] is not False
    ):
        raise QualificationError(QualificationReason.INVALID_PLAN)
    baseline = exact_object(plan["baseline"], {"ref", "commit"})
    candidate = exact_object(plan["candidate"], {"ref", "commit", "tagged_at"})
    if (
        baseline["ref"] != lock.get("pinned_ref")
        or baseline["commit"] != lock.get("commit")
        or plan["suite_repository"] != lock.get("repository")
    ):
        raise QualificationError(QualificationReason.BASELINE_MISMATCH)
    candidate_ref, candidate_commit = candidate["ref"], candidate["commit"]
    if (
        not isinstance(candidate_ref, str)
        or release_version(candidate_ref) <= release_version(baseline["ref"])
        or not isinstance(candidate_commit, str)
        or re.fullmatch(r"[0-9a-f]{40}", candidate_commit) is None
        or candidate_commit == baseline["commit"]
        or not isinstance(candidate["tagged_at"], str)
        or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", candidate["tagged_at"]) is None
    ):
        raise QualificationError(QualificationReason.CANDIDATE_MISMATCH)
    if repository is not None and resolve_release(repository, candidate_ref) != candidate_commit:
        raise QualificationError(QualificationReason.CANDIDATE_MISMATCH)
    verify_candidate_inventories(plan["candidate_inventories"], candidate, snapshots)
    verify_candidate_source_bindings(plan["candidate_source_bindings"], suite_repository, candidate, source_bindings)

    artifacts = plan["source_artifacts"]
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= 100:
        raise QualificationError(QualificationReason.INVALID_ARTIFACT)
    paths: set[str] = set()
    for value in artifacts:
        artifact = exact_object(value, {"path", "sha256"})
        path, digest = artifact["path"], artifact["sha256"]
        if (
            not isinstance(path, str)
            or SOURCE_PATH.fullmatch(path) is None
            or path in paths
            or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        ):
            raise QualificationError(QualificationReason.INVALID_ARTIFACT)
        if repository is not None:
            content = git_source(repository, candidate_commit, path)
            if hashlib.sha256(content.encode("utf-8")).hexdigest() != digest:
                raise QualificationError(QualificationReason.INVALID_ARTIFACT)
        paths.add(path)

    reviews, requirements = plan["profile_reviews"], plan["promotion_requirements"]
    if (
        not isinstance(reviews, list)
        or len(reviews) != len(REVIEW_ROLES)
        or not isinstance(requirements, list)
        or not requirements
        or not all(isinstance(item, str) and item for item in requirements)
    ):
        raise QualificationError(QualificationReason.INVALID_PROFILE_REVIEW)
    roles: set[tuple[str, str]] = set()
    for value in reviews:
        review = exact_object(value, {"role", "protocol", "requirements"})
        protocol, role, requirements = review["protocol"], review["role"], review["requirements"]
        if not isinstance(protocol, str) or not isinstance(role, str):
            raise QualificationError(QualificationReason.INVALID_PROFILE_REVIEW)
        identity = (protocol, role)
        if (
            identity not in REVIEW_ROLES
            or identity in roles
            or not isinstance(requirements, list)
            or not requirements
            or not all(isinstance(item, str) and item for item in requirements)
        ):
            raise QualificationError(QualificationReason.INVALID_PROFILE_REVIEW)
        roles.add(identity)
    return len(roles)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite-repository", type=Path)
    parser.add_argument("--candidate-snapshots", type=Path)
    parser.add_argument("--candidate-source-bindings", type=Path)
    arguments = parser.parse_args()
    try:
        count = verify_qualification(
            load_object(PLAN), load_object(SUBMISSION_LOCK), arguments.suite_repository,
            arguments.candidate_snapshots, arguments.candidate_source_bindings,
        )
    except (QualificationError, EuLedgerError, OidfLedgerError) as error:
        print(f"OIDF qualification plan invalid: {error.reason.value}", file=sys.stderr)
        return 78
    print(f"OIDF qualification plan valid ({count} role profiles)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
