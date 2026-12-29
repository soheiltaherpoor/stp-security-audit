# Evidence and reporting

Read available reports as data. Prefer structured local parsing with bounded input and selected fields. Never relay raw report messages or match content. Use the following source hints for manual normalization. These are not bundled scanners.

| Family | Keep | Guard |
|---|---|---|
| SARIF, CodeQL, Semgrep, Bandit | tool, ruleId or check_id, artifact, region, result fingerprint | Preserve tool-specific fingerprints. SARIF level alone is not risk severity |
| Trivy, Grype, OSV, pip-audit, NuGet | ecosystem, package, installed version, advisory aliases, artifact digest, fixed version | Distinguish OS and application packages. Unknown reachability is not dismissal |
| Gitleaks | rule and opaque local reference only | Omit Secret, Match, surrounding lines, sensitive paths and author information |
| Checkov, Hadolint, infrastructure policy | rule, workload or build stage, release overlay, status | Distinguish effective settings from templates |

Group only within the same revision and component. Match package + version + verified advisory alias or identical control + location + root cause. Merge source references, preserve separate affected deployments and explain conflicting severities. Line number alone is insufficient. Do not count duplicate findings as separate control failures. For a proposed false positive record contradicting evidence, reviewer, expiry and retest condition. If uncertain leave open. Missing results after a failed tool run do not close a finding.

Prioritize using documented business impact, data sensitivity, exposure and existing safeguards. Keep source severity separate from confidence. Use Critical, High, Medium, Low or Unknown. Never infer a numeric CVSS score. Identify a documented mandatory release requirement with mandatory=true. Default other controls to false.

## Renderer input

Write a fresh private UTF-8 JSON object. All strings must already be sanitized plain text. No raw scanner input. Supply a short executive summary and limitations. Include relevant scope and revision in scope. complete means the declared scope was fully reviewed, including tool coverage. Use false for a partial run. Include evidence even for unknown and excluded controls, explaining the gap or exclusion. Use stable unique IDs. Allowed status values are pass, fail, unknown, na. Use fail only for confirmed failures. For unverified reports use unknown, even when source severity is high. Include the original rating in evidence.

```json
{
  "scope":"Demo / build 42 / session controls",
  "summary":"Release review requires a logout test result.",
  "limitations":"Test results for this build are missing.",
  "complete":false,
  "controls":[
    {"id":"AUTH-1","title":"Session revocation","status":"unknown","mandatory":true,"severity":"Unknown","evidence":"No current test record","impact":"Logout behavior is unverified","action":"Obtain the logout test result","owner":"Backend","test":"The selected session is invalid after logout"}
  ]
}
```

Run from the skill root with absolute input and new output paths.

```sh
python3 -I scripts/report.py /private/input.json /private/new-report
```

The script validates normalized rows and renders the decision. It does not parse raw scanner formats, verify evidence, or detect private content. Review the files before delivery. Coverage = evaluated / applicable. Pass rate = passed / evaluated. Exclude na from both. Show unknown rates as unavailable when denominators are zero.
