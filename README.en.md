# AdmissionFence

[Português — detailed guide](README.md) | English

Offline validating admission webhook coverage and regression gate for Kubernetes. It evaluates **finite, reviewed request scenarios** against independently trusted webhook identities, not live clusters. It does not prove security or validate the webhook implementation.

## Features

- Match operations, API groups, versions, resources, subresources and scope; distinguish `*` from `*/*`.
- Namespace and old/new object label selectors, including set-based operators.
- Exact and explicitly catalogued Equivalent matches. Incomplete equivalence and unevaluated CEL produce conditional, not definite, coverage.
- Nominal fail-closed/fail-open classification, minimum coverage per scenario, loss of named coverage between snapshots.
- Strict bounded normalized JSON, deterministic findings, text/JSON/SARIF, exit 0/1/2. No runtime dependencies or network access.

## Install and run

Python 3.11+. Verify the release wheel against SHA256SUMS before installation. For development:

```bash
python -m pip install .
admissionfence audit --policy examples/policy.json --snapshot examples/baseline.json
admissionfence compare --policy examples/policy.json --baseline examples/baseline.json --snapshot examples/candidate.json --format json
python -m unittest discover -s tests -v
```

Synthetic baseline: zero findings. Candidate: 15 absolute findings; compare: 25 including ten lost named coverage findings. Exit 0: no threshold finding within model; 1: blocked; 2: invalid/incomplete, block too. Default threshold high requires every declared trusted identity to be nominally fail-closed; critical checks the minimum only. Compare excludes unchanged findings, so also audit the absolute candidate.

## Rules

| ID | Level | Meaning |
|---|---|---|
| AF001 | critical | Minimum definite fail-closed coverage not met |
| AF002 | high | Matched trusted webhook is fail-open |
| AF003 | high | Conditional CEL or incomplete equivalence |
| AF004 | high | Trusted identity absent or excluded |
| AF005 | high | Prior definite coverage lost |

## Trust and limitations

Inputs are not Kubernetes manifests; use the strict documented normalized format with explicitly supplied matchConditions. Collect full rules, selectors and conditions through a separately reviewed process. Labels describe the effective objects at validation time, after mutations. Equivalence mapping and identity trust are operator evidence, not verified by this tool. Exclude virtual authn/authz resources, static policies, and Namespace subresources from scope. No CEL execution, actual endpoint/TLS checks, webhook response simulation, live discovery, RBAC analysis, VAP or mutating webhook support. Multiple names do not prove independent endpoints. No independent security audit. Use integration testing and review actual admission behavior.

[Architecture](docs/ARCHITECTURE.md) · [Schema](docs/SCHEMA.md) · [Threat model](docs/THREAT_MODEL.md) · [Operations](docs/OPERATIONS.md) · [Validation](docs/VALIDATION.md) · [Security](SECURITY.md) · [MIT license](LICENSE)
