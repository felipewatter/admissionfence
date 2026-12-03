# Threat model

Trusted: independently reviewed policy, complete projected validating webhook configuration snapshots, served resource equivalence catalog, labels at validating stage, cluster administrator, host, installed package. Untrusted: snapshot JSON structure and proposed changes. No claim of authenticated provenance.

| Threat | Control | Residual risk |
|---|---|---|
| Candidate deletes or narrows known control | Independent trusted identities and scenario matcher | Missing scenario may hide impact |
| Selector and subresource coverage drift | Explicit old/new labels and GVR matching | No live mutation or discovery |
| Failure-mode regression | Ignore diagnosed; compare lost fail-closed identity | Does not prove the webhook enforces intended business rule |
| Hidden conditional behavior | CEL always conditional; incomplete equivalents conservative | No CEL execution or user-aware reasoning |
| Duplicate/malformed input | Strict JSON and type validation, bounded records | Not a full Kubernetes schema validator |
| CPU/memory exhaustion | File and matching budgets | Not designed as a hostile multi-tenant API |
| Path or log injection | Final symlinks refused, generic errors, bounded identifiers | No filesystem sandbox; caller controls path |
| Tampered policy or forged evidence | Separate trust boundary in operating process | No authentication, signatures or freshness check |
| Pipeline compromise | Pinned actions, read-only CI, gated release, checksum | Build tools/platform administrators trusted |

Non-goals: Kubernetes access, attack simulation, admission bypass exploitation, webhook endpoint health/TLS, CEL execution, RBAC, static or native admission policies, real denial testing. A passing gate is evidence for listed cases only. Validate with API server integration tests and reviewed recovery plans; avoid treating fail-closed as a universal availability recommendation. Do not upload real cluster evidence publicly.
