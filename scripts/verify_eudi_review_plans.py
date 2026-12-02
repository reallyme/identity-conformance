#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check the TS5 registrar cases and the FCAF draft coverage against pinned sources."""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from collections import Counter
from enum import Enum
from pathlib import Path

from verify_eu_normative_ledgers import (
    REPOSITORY_ROOT,
    EuLedgerError,
    exact_object,
    git_source,
    load_object,
    source_index,
)


PLAN_DIR = REPOSITORY_ROOT / "plans/eudi"
TS5_REPOSITORY = "eudi-doc-standards-and-technical-specifications"
FCAF_REPOSITORY = "eudi-doc-functional-conformance-assessment"
FCAF_PREVIOUS = "9b48f501f7f9870a0c8d9ed81f16671cdf6458dd"
FCAF_SUBMITTED = "814b722db321233aa7094c235a9dd97fa3ded0ba"
FCAF_CASE_ROOT = "docs/fcaf/suts/wallet_solution/"
FCAF_CASE_ID = re.compile(r"WS_(?:AP|RP)_[A-Za-z_]+_[0-9]{3}[a-z]?")
COVERAGE_REF = re.compile(r"(?:oidf|taxonomy):[a-z][a-z0-9_.]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
TECHNICAL_SPEC_ROOT = "docs/technical-specifications/"
TS5_PROSE = TECHNICAL_SPEC_ROOT + "ts5-common-formats-and-api-for-rp-registration-information.md"
TS5_OPENAPI = TECHNICAL_SPEC_ROOT + "api/ts5-openapi31-registrar-api.yml"
TS5_JSON_SCHEMA = TECHNICAL_SPEC_ROOT + "api/ts5-json-common-rp-data-model.json"
TS5_CLAUSES = {
    "service_fields": (TS5_PROSE, 135, 154),
    "list_search": (TS5_PROSE, 350, 354),
    "party_lookup": (TS5_PROSE, 356, 360),
    "intended_use_check": (TS5_PROSE, 362, 366),
    "service_lookup": (TS5_PROSE, 368, 372),
    "signed_intended_use_result": (TS5_OPENAPI, 457, 479),
    "registrar_lifecycle_schema": (TS5_OPENAPI, 277, 385),
    "common_lifecycle_schema": (TS5_JSON_SCHEMA, 434, 539),
}
TS5_SERVICE_CONTRACT = {
    "required": ["serviceIdentifier", "status", "createdAt"],
    "optional": ["suspendedAt", "revokedAt"],
    "status_values": ["active", "suspended", "revoked"],
    "date_format": "YYYY-MM-DD",
}
TS5_CASES = {
    "service_lifecycle_valid": ("service_lookup", "known_service", "signed_service"),
    **{
        f"service_{scenario}": ("service_lookup", scenario, "invalid_service_fields")
        for scenario in (
            "missing_service_identifier",
            "missing_status",
            "missing_created_at",
            "invalid_status",
            "invalid_lifecycle_date",
            "timestamp_in_lifecycle_date",
        )
    },
    "party_missing": ("party_lookup", "unknown_party", "http_404"),
    "service_parent_missing": ("service_lookup", "unknown_party", "http_404"),
    "service_missing": ("service_lookup", "unknown_service", "http_404"),
    "search_no_match": ("list_search", "no_match", "signed_empty_list"),
    "intended_use_active_match": ("intended_use_check", "active_match", "signed_registered_true"),
    "intended_use_no_match": ("intended_use_check", "no_match", "signed_registered_false"),
    "intended_use_revoked_match": ("intended_use_check", "revoked_match", "signed_registered_false"),
    "intended_use_unknown_party": ("intended_use_check", "unknown_party", "http_404"),
}
VP_SPEC = "openid4vp_1_0_errata_1_haip_1_0"
SD_JWT_SPEC = "sd_jwt_vc_draft_16"
FCAF_SPECIFICATIONS = {
    VP_SPEC: {"openid4vp": "1.0 errata set 1", "haip": "1.0"},
    SD_JWT_SPEC: {"sd_jwt_vc": "draft-ietf-oauth-sd-jwt-vc-16", "sd_jwt": "RFC 9901"},
}
FCAF_CASE_COUNTS = {VP_SPEC: 29, SD_JWT_SPEC: 52}
REVIEW_CHECKOUTS = {
    "openid4vp-mdl-age": ("openid-certification/OpenID4VP", "editor_draft"),
    "openid4vci-server-to-server": ("openid-certification/OpenID4VCI", "editor_draft"),
    "openid4vci-issuer-metadata-errata": ("openid-certification/OpenID4VCI", "editor_draft"),
    "eudi-arf-issuance-correction": (
        "eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework",
        "post_release_source",
    ),
    "eudi-age-verification-1.1.0": (
        "eu-digital-identity-wallet/av-doc-technical-specification",
        "untagged_profile",
    ),
    "eudi-reference-status-purpose": (
        "eu-digital-identity-wallet/eudi-lib-ios-iso18013-security",
        "reference_implementation",
    ),
    "eudi-reference-list-signer": (
        "eu-digital-identity-wallet/eudi-lib-ios-iso18013-security",
        "reference_implementation",
    ),
    "eudi-reference-status-cache": (
        "eu-digital-identity-wallet/eudi-lib-ios-statium-swift",
        "reference_implementation",
    ),
    "eudi-reference-mdoc-protected-header": (
        "eu-digital-identity-wallet/eudi-lib-ios-iso18013-data-model",
        "reference_implementation",
    ),
    "eudi-av-longfellow-issuer-order": (
        "eu-digital-identity-wallet/av-lib-ios-longfellow-zkp",
        "reference_implementation",
    ),
}


class ReviewPlanErrorReason(Enum):
    INVALID_PLAN = "invalid_plan"
    INVALID_CLAUSE = "invalid_clause"
    INVALID_CASE = "invalid_case"
    INVALID_COVERAGE_MAPPING = "invalid_coverage_mapping"
    SOURCE_UNAVAILABLE = "source_unavailable"
    SOURCE_MISMATCH = "source_mismatch"


class ReviewPlanError(Exception):
    def __init__(self, reason: ReviewPlanErrorReason) -> None:
        self.reason = reason
        super().__init__(reason.value)


def reject_claims(plan: dict[str, object]) -> None:
    if plan["execution_evidence"] is not False or plan["certification_claim"] is not False:
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_PLAN)


def verify_ts5_plan(document: object, source_commit: str, repository: Path | None) -> int:
    plan = exact_object(
        document, {
            "$comment", "schema", "parent_plan", "source", "source_clauses",
            "service_contract", "cases", "execution_evidence", "certification_claim",
        },
    )
    reject_claims(plan)
    if (
        plan["schema"] != "reallyme.identity.eudi_ts5_registrar_read_cases.v1"
        or plan["parent_plan"] != "plans/eudi/relying-party-requirement-tests.json"
        or plan["source"] != {"repository": TS5_REPOSITORY, "commit": source_commit, "version": "1.6.1"}
        or plan["service_contract"] != TS5_SERVICE_CONTRACT
    ):
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_PLAN)

    source_clauses = exact_object(plan["source_clauses"], set(TS5_CLAUSES))
    source_text: dict[str, list[str]] = {}
    for name, (source_path, start, end) in TS5_CLAUSES.items():
        clause = exact_object(source_clauses[name], {"path", "start_line", "end_line", "sha256"})
        digest = clause["sha256"]
        if (
            (clause["path"], clause["start_line"], clause["end_line"]) != (source_path, start, end)
            or not isinstance(digest, str)
            or SHA256.fullmatch(digest) is None
        ):
            raise ReviewPlanError(ReviewPlanErrorReason.INVALID_CLAUSE)
        if repository is not None:
            if source_path not in source_text:
                source_text[source_path] = git_source(repository, source_commit, source_path).splitlines()
            lines = source_text[source_path]
            normalized = "\n".join(lines[start - 1:end]) + "\n"
            if len(lines) < end or hashlib.sha256(normalized.encode("utf-8")).hexdigest() != digest:
                raise ReviewPlanError(ReviewPlanErrorReason.SOURCE_MISMATCH)

    cases = plan["cases"]
    if not isinstance(cases, list) or len(cases) != len(TS5_CASES):
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_CASE)
    seen: set[str] = set()
    for value in cases:
        case = exact_object(value, {"case_id", "endpoint", "scenario", "outcome", "source_clauses"})
        case_id = case["case_id"]
        if not isinstance(case_id, str) or case_id not in TS5_CASES or case_id in seen:
            raise ReviewPlanError(ReviewPlanErrorReason.INVALID_CASE)
        endpoint, scenario, outcome = TS5_CASES[case_id]
        citations = [endpoint]
        if outcome in {"signed_service", "invalid_service_fields"}:
            citations.insert(0, "service_fields")
        if endpoint == "intended_use_check":
            citations.append("signed_intended_use_result")
        if (
            (case["endpoint"], case["scenario"], case["outcome"]) != (endpoint, scenario, outcome)
            or case["source_clauses"] != citations
        ):
            raise ReviewPlanError(ReviewPlanErrorReason.INVALID_CASE)
        seen.add(case_id)
    return len(seen)


def fcaf_source_cases(repository: Path) -> set[str]:
    try:
        result = subprocess.run(
            [
                "git", "-C", str(repository), "diff", "--name-only", "--no-renames",
                "--diff-filter=A", "-z", FCAF_PREVIOUS, FCAF_SUBMITTED, "--", FCAF_CASE_ROOT,
            ],
            capture_output=True,
            check=True,
            timeout=30,
        )
        paths = result.stdout.decode("utf-8").split("\x00")
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        raise ReviewPlanError(ReviewPlanErrorReason.SOURCE_UNAVAILABLE) from error
    cases: set[str] = set()
    for source_path in paths:
        path = Path(source_path)
        if path.suffix != ".md" or FCAF_CASE_ID.fullmatch(path.stem) is None:
            continue
        role = "attestation_provider" if path.stem.startswith("WS_AP_") else "relying_party"
        if path.stem in cases or not source_path.startswith(f"{FCAF_CASE_ROOT}{role}/"):
            raise ReviewPlanError(ReviewPlanErrorReason.SOURCE_MISMATCH)
        content = git_source(repository, FCAF_SUBMITTED, source_path)
        if not content.startswith(f"# {path.stem}\n"):
            raise ReviewPlanError(ReviewPlanErrorReason.SOURCE_MISMATCH)
        cases.add(path.stem)
    return cases


def verify_fcaf_plan(document: object, baseline: str, repository: Path | None) -> int:
    plan = exact_object(
        document, {
            "$comment", "schema", "source", "released_baseline", "execution_evidence",
            "certification_claim", "mapping_status", "specifications", "groups",
        },
    )
    reject_claims(plan)
    if (
        plan["schema"] != "reallyme.identity.eudi_fcaf_draft_coverage.v1"
        or plan["source"] != {
            "repository": FCAF_REPOSITORY, "branch": "submitted",
            "previous_commit": FCAF_PREVIOUS, "commit": FCAF_SUBMITTED,
        }
        or plan["released_baseline"] != baseline
        or plan["mapping_status"] != "related_coverage_requires_case_review"
        or plan["specifications"] != FCAF_SPECIFICATIONS
    ):
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_PLAN)

    groups = plan["groups"]
    if not isinstance(groups, list) or not groups or len(groups) > sum(FCAF_CASE_COUNTS.values()):
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_COVERAGE_MAPPING)
    group_ids: set[str] = set()
    case_ids: set[str] = set()
    counts: Counter[str] = Counter()
    for value in groups:
        group = exact_object(value, {"group_id", "specification", "related_coverage", "case_ids"})
        group_id, spec = group["group_id"], group["specification"]
        references, cases = group["related_coverage"], group["case_ids"]
        if (
            not isinstance(group_id, str)
            or re.fullmatch(r"[a-z][a-z0-9_]+", group_id) is None
            or group_id in group_ids
            or not isinstance(spec, str)
            or spec not in FCAF_CASE_COUNTS
            or not isinstance(references, list)
            or not references
            or not all(isinstance(ref, str) and COVERAGE_REF.fullmatch(ref) for ref in references)
            or len(set(references)) != len(references)
            or not isinstance(cases, list)
            or not cases
            or not all(isinstance(case, str) and FCAF_CASE_ID.fullmatch(case) for case in cases)
            or cases != sorted(set(cases))
            or case_ids.intersection(cases)
        ):
            raise ReviewPlanError(ReviewPlanErrorReason.INVALID_COVERAGE_MAPPING)
        group_ids.add(group_id)
        case_ids.update(cases)
        counts[spec] += len(cases)
    if counts != FCAF_CASE_COUNTS:
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_COVERAGE_MAPPING)
    if repository is not None:
        if case_ids != fcaf_source_cases(repository):
            raise ReviewPlanError(ReviewPlanErrorReason.SOURCE_MISMATCH)
        references = git_source(repository, FCAF_SUBMITTED, "docs/fcaf/references.md")
        for citation in (
            "| [OpenID4VP] | 1.0 (errata set 1) |",
            "| [HAIP] | 1.0 |",
            "| [SD-JWT VC] | draft-16 |",
            "| [RFC9901] |",
        ):
            if citation not in references:
                raise ReviewPlanError(ReviewPlanErrorReason.SOURCE_MISMATCH)
    return len(case_ids)


def verify_revision_plan(document: object, checkout_root: Path | None) -> int:
    plan = exact_object(
        document,
        {"$comment", "schema", "released_baselines", "sources", "cases", "execution_evidence", "certification_claim"},
    )
    reject_claims(plan)
    sources, cases = plan["sources"], plan["cases"]
    if (
        plan["schema"] != "reallyme.identity.eudi_protocol_revision_review.v1"
        or plan["released_baselines"] != {
            "openid4vp": "1.0-final", "openid4vci": "1.0-final",
            "arf": "v3.0.0", "age_verification": "v1.0.6",
        }
        or not isinstance(sources, list)
        or len(sources) != len(REVIEW_CHECKOUTS)
        or not isinstance(cases, list)
        or not 1 <= len(cases) <= 100
    ):
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_PLAN)

    source_ids: set[str] = set()
    for value in sources:
        source = exact_object(value, {"source_id", "checkout", "commit", "maturity", "artifacts"})
        source_id, commit, artifacts = source["source_id"], source["commit"], source["artifacts"]
        if (
            not isinstance(source_id, str)
            or source_id in source_ids
            or REVIEW_CHECKOUTS.get(source_id) != (source["checkout"], source["maturity"])
            or not isinstance(commit, str)
            or re.fullmatch(r"[0-9a-f]{40}", commit) is None
            or not isinstance(artifacts, list)
            or not 1 <= len(artifacts) <= 10
        ):
            raise ReviewPlanError(ReviewPlanErrorReason.INVALID_PLAN)
        source_ids.add(source_id)
        paths: set[str] = set()
        for entry in artifacts:
            artifact = exact_object(entry, {"path", "sha256"})
            path, digest = artifact["path"], artifact["sha256"]
            if (
                not isinstance(path, str)
                or re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", path) is None
                or any(part in {".", ".."} for part in path.split("/"))
                or path in paths
                or not isinstance(digest, str)
                or SHA256.fullmatch(digest) is None
            ):
                raise ReviewPlanError(ReviewPlanErrorReason.INVALID_CLAUSE)
            paths.add(path)
            if checkout_root is not None:
                checkout, _ = REVIEW_CHECKOUTS[source_id]
                content = git_source(checkout_root / checkout, commit, path)
                if hashlib.sha256(content.encode("utf-8")).hexdigest() != digest:
                    raise ReviewPlanError(ReviewPlanErrorReason.SOURCE_MISMATCH)

    case_ids: set[str] = set()
    covered_sources: set[str] = set()
    for value in cases:
        case = exact_object(value, {"case_id", "source_id", "scope", "expected", "owner", "verification"})
        case_id, source_id = case["case_id"], case["source_id"]
        if (
            not isinstance(case_id, str)
            or re.fullmatch(r"[a-z][a-z0-9_]+", case_id) is None
            or case_id in case_ids
            or not isinstance(source_id, str)
            or source_id not in source_ids
            or not isinstance(case["scope"], str)
            or not case["scope"]
            or not isinstance(case["expected"], str)
            or not case["expected"]
            or not isinstance(case["owner"], str)
            or re.fullmatch(r"reallyme/[a-z0-9-]+", case["owner"]) is None
            or case["verification"] not in ("regression_case", "source_review", "deployment_case")
        ):
            raise ReviewPlanError(ReviewPlanErrorReason.INVALID_CASE)
        case_ids.add(case_id)
        covered_sources.add(source_id)
    if covered_sources != source_ids:
        raise ReviewPlanError(ReviewPlanErrorReason.INVALID_CASE)
    return len(case_ids)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", choices=("ts5", "fcaf", "revisions"))
    parser.add_argument("--source-repository", required=True, type=Path)
    arguments = parser.parse_args()
    try:
        sources = source_index()
        if arguments.plan == "ts5":
            pin = sources.get("eudi-technical-specifications", {}).get("commit")
            if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{40}", pin) is None:
                raise ReviewPlanError(ReviewPlanErrorReason.INVALID_PLAN)
            count = verify_ts5_plan(
                load_object(PLAN_DIR / "ts5-registrar-read-cases.json"), pin, arguments.source_repository,
            )
        elif arguments.plan == "fcaf":
            baseline = sources.get("eudi-fcaf", {}).get("ref")
            if not isinstance(baseline, str):
                raise ReviewPlanError(ReviewPlanErrorReason.INVALID_PLAN)
            count = verify_fcaf_plan(
                load_object(PLAN_DIR / "fcaf-draft-coverage.json"), baseline, arguments.source_repository,
            )
        else:
            count = verify_revision_plan(
                load_object(PLAN_DIR / "protocol-revision-review.json"), arguments.source_repository,
            )
    except (ReviewPlanError, EuLedgerError) as error:
        print(f"EUDI review plan validation failed: {error.reason.value}", file=sys.stderr)
        return 78
    print(f"EUDI {arguments.plan} review plan valid ({count} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
