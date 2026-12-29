# STP Security Audit · 2.0

اسکیل فارسی برای ارزیابی کنترل‌های امنیتی، جمع‌بندی گزارش‌های موجود و پیگیری اصلاحات. پردازش محلی است و به نصب کتابخانه جانبی نیاز ندارد. اسکنرها را نصب یا اجرا نمی‌کند.

## Quick start

Use the repository root as the skill folder. Invoke `$stp-security-audit` with a scope, revision and preferred mode. For example, ask for a Persian release review of build 42 using the supplied reports.

| Mode | Purpose |
| --- | --- |
| quick | Up to five priority controls |
| diff | Changed requirements and regression evidence |
| full | Applicable controls and evidence gaps across the release |
| triage | Reconcile existing results for one build |
| recheck | Follow up previously reviewed items |

## Local report intake

Python 3.10+ and the standard library. Run from the repository root. Replace the sample paths with existing reports from one build. Keep raw input and generated reports outside this repository.

```bash
umask 077
work="$(mktemp -d)" || exit 1
python3 -I scripts/ingest.py "$work/draft.json" \
  trivy=/private/trivy.json \
  semgrep=/private/semgrep.json \
  gitleaks=/private/leaks.json &&
python3 -I scripts/report.py "$work/draft.json" "$work/summary" &&
printf '%s\n' "$work/summary"
```

Open audit.html locally, read audit.md or process audit.json. The draft stays in REVIEW even when all counts are zero. Counts are per input and may include duplicates. The importer drops raw values, code, paths and messages. The renderer expects sanitized evidence and does not redact human additions.

| Input | Summary |
| --- | --- |
| Trivy | Counts by supported record category |
| Semgrep, CodeQL, Bandit, Hadolint | Record counts and recognized source levels |
| Gitleaks | Alert count only |
| Checkov | Failed, passed, skipped and parsing error counts |
| Grype, pip-audit, OSV-Scanner | Package advisory records |
| Syft, CycloneDX, SPDX | Inventory counts only |
| SARIF 2.1.0 | Inline results and unverified invocation counts |

[Input formats](references/imports.md) · [Control catalog](references/controls.md) · [Evidence and JSON schema](references/triage.md) · [Skill instructions](SKILL.md)

## Release review

Keep the draft unchanged. Reconcile supporting evidence in a separate reviewed input. Use stable IDs and retain gaps. HOLD indicates a confirmed mandatory or high-impact failure. REVIEW indicates unresolved evidence or open work. READY applies only within the reviewed scope. A human owns the release decision.

## Synthetic checks

```bash
python3 -I scripts/test_ingest.py
python3 -I scripts/test_report.py
```

Tests use synthetic data. Validate producer versions and field mappings before relying on counts in a new environment.
