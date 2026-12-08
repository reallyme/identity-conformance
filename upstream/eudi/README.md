# EUDI upstream references

These locks select the public EU sources used for ReallyMe Wallet and eIDAS 2.0
work: governing material, test assets, and interoperability targets. They cover
the sources relevant to this framework rather than the full EU Digital Identity
Wallet organization.

`sources.lock.json` covers:

- the released ARF, draft FCAF, technical-specification catalog, attestation
  rulebooks, and Age Verification specification, including its ZKP profile;
- the official wallet UI test application, ITB, issuer wallet tester, and RQES
  wallet-driven tester;
- the Android and iOS reference wallets and their core libraries;
- PID issuance, wallet-provider, verifier, trust-list, status-list, and
  status-validation reference components;
- the RQES wallet libraries, CSC libraries, QTSP, external SCA, and relying-party
  reference stack; and
- the source of the official documentation portal.

Each Git source records a ref and its resolved commit. The weekly check compares
it with the latest release, tag, or default branch, as specified by the source's
update policy. Local checkouts belong under
`upstream/eudi/checkouts/`, which is ignored.

FCAF remains a pre-1.0 assessment baseline. The issuer Wallet tester targets
OpenID4VCI draft 13 and is kept only for legacy compatibility. The documentation
portal is monitored for changes but does not determine a result.

The [FCAF submitted draft mapping](../../plans/eudi/fcaf-draft-coverage.json)
retains 81 initial case mappings and verifies the December submitted draft at
`7339dbfa`. Its delta includes 10 added, 3 withdrawn, 156 modified, and 64
renamed or moved cases. The Attestation Provider baseline lists 66 cases and
the Relying Party baseline lists 64. The verifier checks both sets of links
and the separate site-linter revision. The reference catalogue uses OpenID4VP,
OpenID4VCI and HAIP 1.0, plus SD-JWT VC draft-13.

The submitted cases distinguish required and optional Credential Request
encryption and separately evaluate EUDI and issuer-advertised proof algorithms.
If the Wallet cannot authenticate a Request Object and has no trusted endpoint
for its response, the Relying Party cases expect it to stop without replying.
The tagged assessment methodology remains `v0.0.10`. Draft coverage mappings
require a run of the applicable cases before they support execution evidence.

The [rulebook template revision](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/288d7b5d0cf6688a844bf596935fd2ae359fc9ba/template/attestation-rulebook-template.md)
records the Commission's proposed category value for non-qualified EAAs and
removes the template's guidance for `cryptographically_bound_to`. Validate
published profiles against their applicable specification. ETSI TS 119 472-1
v1.2.1 forbids the category attribute for non-qualified attestations.

The trust and status interoperability inventory pins the ETSI TS 119 602
consultation library at the upstream `v0.5.1-alpha.1` tag.

The [protocol revision review](../../plans/eudi/protocol-revision-review.json)
records the OpenID editor errata, the server-to-server issuance draft, the ARF
changes, and the untagged Age Verification profile. It also records the EUDI
reference behavior for signed mdoc bytes, Longfellow proof inputs, and status
trust and caching. Verify the source digests with
`python3 scripts/verify_eudi_review_plans.py revisions
--source-repository PATH`. Pass the directory containing the
`openid-certification` and `eu-digital-identity-wallet` checkouts as `PATH`.

## Pinning and execution

A pin identifies the reviewed source revision.
`plans/eudi/upstream-coverage.json` records whether its software or tests ran.

The current relying-party lane runs ReallyMe-owned TS5/TS6 controls and verifies
the selected EU checkouts. The current Wallet lane runs the wallet component
package and binds its attestation to the complete EU source lock. A separate
upstream-assets lane verifies the exact Wallet UI feature inventory, ITB suite
and case references, FCAF Wallet methodology files, Age Verification profile
and ZKP annex, and RQES tester service structure.

The upstream-assets lane validates those source inventories. It does not run
their cases against a Wallet.

Those external suites need real deployment inputs:

- the UI suite needs published Android and iOS builds, device infrastructure,
  and a macOS runner for iOS;
- ITB needs a deployed wallet and testbed;
- RQES needs deployed wallet, QTSP, external-SCA, and relying-party services;
  and
- Age Verification needs a deployed profile and a dedicated adapter.

The Wallet UI inventory uses tag `2026.Q4`. Android has 119 feature files
and 551 scenario definitions. iOS has 119 feature files and 545 scenario
definitions. The inventory counts each Scenario Outline once. The iOS
periodic status feature covers revocation. Suspension and reinstatement
require separate execution evidence. [Q4 release](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application/tree/31b0ed9f07458cd50c0d92ef59e84091515b5c88)

For any future evidence import, verify each platform's original results,
the selected scenarios, the exact Wallet build, and the environment that
actually ran. The tagged Android workflow omits the selected environment
from its Maven test invocation. The tagged merge workflow suppresses errors
when copying platform result files. Manual status tags record review input,
and the merged report alone cannot establish complete device execution.
[Android workflow](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application/blob/31b0ed9f07458cd50c0d92ef59e84091515b5c88/.github/workflows/android_execution_with_browserstack.yml) ·
[Report merge workflow](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application/blob/31b0ed9f07458cd50c0d92ef59e84091515b5c88/.github/workflows/merge_reports.yml)

Until those adapters and environments exist, the coverage plan rejects any
claim that the external suites ran. The RQES tester's Python requirements are
not installed because they need a separate security review.

## Publications and law

`references/eudi-publications.lock.json` records the downloadable RFC, W3C, and
ETSI publications used by the Wallet work, together with their SHA-256 and byte
length. OpenID Final and ETSI 119472/119612 remain in their existing locks.

ISO/IEC 18013-5, 18013-6, 18013-7, and 23220-2 are copyright-restricted. They
are pinned by exact standard number, edition, publication date, and official
catalog URL; their full text is not copied here. The Digital Credentials API is
recorded as a dated Working Draft and cannot support a certification claim.

`legal-sources.lock.json` records the ELI and CELEX identifiers for the eIDAS
regulation, the European Digital Identity Framework amendment, Wallet
implementing regulations, qualified and public-sector EAA rules, and the 2026
amendments. Law and adopted implementing acts take priority over the engineering
references in this directory.
