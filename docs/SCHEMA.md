# Normalized schema v1

Strict local UTF-8 JSON, up to 4 MiB per file. Unknown/missing fields, duplicate keys, floating numbers, NaN, bool-as-integer and unsupported values rejected. DNS names lowercase, label keys and values constrained to Kubernetes-style names, canonical resource components. This is a supported subset, not full Kubernetes API schema validation. No raw YAML or full manifests accepted.

## Policy

`schema_version`: integer 1; `cases`: 1–512 objects, unique IDs.

| Field | Constraint |
|---|---|
| id | ASCII token up to 63 chars |
| target | object `{group,version,resource}`; group empty for core; resource optionally `resource/subresource` |
| equivalents | 0–32 unique GVR objects, not target, same subresource suffix |
| equivalents_complete | bool; trusted statement about catalog completeness |
| operation | CREATE/UPDATE/DELETE/CONNECT (PATCH uses UPDATE admission operation) |
| scope | Namespaced or Cluster |
| namespace_labels | map for namespaced requests and core Namespace objects, null otherwise |
| old_labels, new_labels | known label maps or null for absent/nonlabelable object; CREATE old null/new map, UPDATE both maps, DELETE old map/new null; CONNECT explicit context |
| trusted_webhooks | 1–64 unique DNS names |
| min_fail_closed | integer 1..trusted identity count |

For core `namespaces` the supplied namespace labels must equal new labels on create/update or old labels on delete. Namespace subresources and virtual authn/authz APIs are outside supported scope. For each case, catalog must describe actually served, equivalent resources; never invent aliases. Supply effective labels seen at validating stage. A label map may have up to 128 entries, key may have a DNS prefix; value may be empty. Null is not an unknown value. Unknown evidence should stop the pipeline before evaluation.

## Snapshot

`schema_version`: 1; `webhooks`: 0–256 projected validating webhook records, unique DNS names. Required `name`, `rules`, `matchConditions`. Optional `namespaceSelector`, `objectSelector` (empty selector by default), `failurePolicy` (Fail by default), `matchPolicy` (Equivalent by default). `matchConditions`: 0–64 `{name,expression}` records, unique names, expression 1–4096 chars, not executed. `rules`: 0–64 records each with `apiGroups`, `apiVersions`, `resources`, `operations` and optional `scope` (`*` default). Arrays are nonempty, unique, bounded by 64 (operations by 5). Group/version/operation wildcard stands alone; resources support `*`, `*/*`, `resource/*`, `*/subresource`, literal resource or subresource. MatchLabels is map; matchExpressions array of up to 128 `{key,operator,values?}`; values nonempty for In/NotIn and empty/omitted for Exists/DoesNotExist. Do not omit actual conditions or selectors.

## Output

`schema_version`, `mode`, `threshold`, `gate`, `finding_count`, `findings`, `cases`. Each case has id, min_fail_closed, fail_closed, outcomes (name,state,reason). States: absent, excluded, conditional, fail-open, fail-closed. Findings: rule, severity, case, webhook (null for minimum), message, fingerprint (SHA-256 compact JSON [rule,case,webhook]). Compare additionally baseline_cases, baseline_finding_count, candidate_finding_count, candidate_findings. SARIF 2.1.0 with result properties. No signatures or secret values. Protect names as operational metadata.
