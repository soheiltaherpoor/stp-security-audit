# Report intake · 2.0

Keep inputs outside source control. Use one private directory per build and record the mapping of SRC-001, SRC-002, etc. to input order locally. Use an isolated Python 3.10+ runtime, a private working directory and new destinations.

```sh
umask 077
python3 -I scripts/ingest.py /private/draft.json trivy=/private/trivy.json semgrep=/private/semgrep.json gitleaks=/private/leaks.json
python3 -I scripts/report.py /private/draft.json /private/summary
```

All inputs are existing UTF-8 JSON files. Use explicit labels. Repeated labels are allowed for separate jobs. No automatic discovery, network access, installation, or scanner execution. Up to 64 sources and 32 MB per file. Rejects duplicate keys, missing required structures and unreadable files. Shape checks are partial. An empty array cannot identify its producer. On error, correct the source selection or document omitted inputs before retrying.

| Label | Supported shape |
|---|---|
| trivy | Results with Vulnerabilities, Misconfigurations, Secrets, Licenses or Packages |
| semgrep | results with check_id and extra, optional errors |
| gitleaks | array with RuleID, count only |
| codeql, sarif | SARIF 2.1.0 runs with inline results |
| checkov | single or multiple results objects with failed_checks |
| grype | matches with vulnerability, optional ignoredMatches |
| syft, cyclonedx, spdx | native artifacts, top-level components or SPDX 2 packages, inventory only |
| bandit | results with test_id and issue_severity |
| pip-audit | dependencies or array with vulns or skip_reason |
| osv-scanner | results → packages → vulnerabilities |
| hadolint | array with code and level |

Only aggregate counters and a closed set of source levels leave the importer. Missing counters mean zero observed records for the supported fields. Raw text, package names, code, secret values, filenames and links are discarded. Source levels are not normalized business severity. A count may include suppressed, repeated or non-failing results. Do not sum across sources as unique findings. Even an empty report stays REVIEW. Treat failed or skipped jobs as evidence gaps.

For final triage use the original authorized evidence locally and follow triage.md. Maintain a separate reviewed input with scope and revision, stable control IDs, sanitized evidence references and actual outcomes. Keep unresolved sources unknown. Never change all statuses automatically. Run report.py again into another fresh directory with that input.
