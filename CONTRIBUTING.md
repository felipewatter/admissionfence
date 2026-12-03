# Contributing

Use a branch and pull request. Describe matching semantics, assumptions, threat impact and tests. Prefer synthetic inputs. Run `python -m unittest discover -s tests -v` and verify build and isolated installation. Keep inputs strict, deterministic and bounded; don't introduce network access or execute CEL. Update schema, README and changelog when behavior changes. Preserve release tags and require successful CI. Report vulnerabilities privately per SECURITY.md.
