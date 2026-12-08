# OIDF upstream source

`openid-conformance-suite/` is an ignored local checkout of the OpenID
Foundation conformance suite. Keep it at the release and commit in
`conformance-suite.lock.json`. Do not commit the checkout, credentials,
configuration, database, or test output.

`conformance-suite.lock.json` is authoritative for the submission repository,
release tag, and commit.

`specifications.lock.json` separately records the official OpenID4VCI,
OpenID4VP, and HAIP 1.0 Final publications by URL, byte length, and SHA-256.
Where the specification repository exposes a matching final tag, the lock also
records its exact source commit. HAIP has no final source tag, so its official
published Final document—not the working repository—is the certification
authority. The current HAIP working revision is retained only as a
non-certification engineering reference.

Fetch and verify the checkout from the repository root:

```sh
scripts/fetch_oidf_conformance_suite.sh
```

The fetcher clones the pinned tag only when the checkout is missing. It will not
replace or reset an existing checkout. Generate the plan and module inventories
with:

```sh
scripts/export_oidf_certification_modules.sh
scripts/export_oidf_certification_modules.sh \
  upstream/oidf/openid-conformance-suite \
  plans/oidf/engineering.json \
  upstream/oidf/snapshots/engineering-modules.json
```

The weekly update workflow reports the latest suite release, master commit,
publication digests, and source-tag commits. It does not edit the locks. After
review, update the locks, fetch the selected commit, regenerate both snapshots,
and run release readiness.

The [suite qualification plan](../../plans/oidf/suite-qualification.json)
records the tagged 5.3.5 candidate, its affected role profiles, and the
inventories regenerated with its VariantService. The selected certification
and engineering configurations and module inventories match the submission
baseline. Verify the source revisions against a local suite clone
with `python3 scripts/verify_oidf_suite_qualification.py --suite-repository PATH`.
Pass `--candidate-snapshots DIR` to also check regenerated
`certification-modules.json` and `engineering-modules.json` files. Pass
`--candidate-source-bindings FILE` to verify the taxonomy source bindings
regenerated from those modules. The digests cover the full JSON structure
using sorted object keys so whitespace and object key order do not affect
verification. Upgrade the submission target after the affected product
profiles have run.

For 36 Wallet FAPI2 cases across mdoc and SD-JWT VC, the suite acts as
the issuer and omits `authorization_details` from the Token Response even
when the Wallet uses it to request issuance. The omission is present in
`release-v5.3.5` and in GitLab master at `f3711e8e`. All 36 passed in a
local rehearsal after the suite returned the approved details and verified
the granted identifier on the subsequent Credential Request. An unmodified
suite rerun remains pending. [OpenID4VCI 1.0 Final §6.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-6.2)

Running the suite itself requires its documented MongoDB, Java/Maven, Python,
TLS, and product-under-test configuration.

After configuring a local or hosted suite and the four role-specific product
configuration files, run the complete selected matrices through the upstream
`scripts/run-test-plan.py` with:

```sh
scripts/run_oidf_final_matrix.sh all
```

## Licensing

The ignored suite checkout and the source-derived metadata in `snapshots/` are
subject to the upstream OpenID Foundation MIT License. See `LICENSE.txt` and
`THIRD_PARTY_NOTICES.md`. ReallyMe's plan selection and packaging are licensed
under `MIT OR Apache-2.0`.

## Development-branch engineering assessment

`engineering-master.lock.json` pins the reviewed master revision. The separate
`plans/oidf/engineering-master.json` matrix has the same 26
engineering configurations as the released-suite matrix. Verify that the
matrix matches the pinned revision:

```sh
python3 scripts/verify_oidf_certification_parameters.py /path/to/conformance-suite \
  --manifest plans/oidf/engineering-master.json
```

The 8 December source review compared the released 5.3.5 candidate with
[master at `f3711e8e`](https://gitlab.com/openid/conformance-suite/-/commit/f3711e8eedea61ab1c0684587d98f823abd23ac7).
Master adds a JWS certificate-thumbprint key-selection correction alongside
Federation endpoint and dependency changes. The shared JWS change is pinned
for review in the [protocol revision plan](../../plans/eudi/protocol-revision-review.json).
The [EU PKI review revision](https://gitlab.com/openid/conformance-suite/-/commit/1bddc3bbead9f97e852bc51e4abe27305d2fa7e0)
adds LoTE signer and certificate digest checks, purpose-specific trust sources,
and status-signing keys bound to the credential issuer or an explicitly
trusted status issuer. The protocol revision plan pins the affected tests
and mDL and SD-JWT PID configurations for qualification.

Run it with the role configurations and suite endpoint required by the runner:

```sh
OIDF_CONFORMANCE_SUITE_DIR=/path/to/conformance-suite \
  scripts/run_oidf_final_matrix.sh engineering-master
```
The verified manifest defines a test target, not a product result.
Certification and the recorded release snapshots use the official release
lock.
