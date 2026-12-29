"""Synthetic report integration tests. No network or third party software."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
sarif = {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"demo"}},"results":[{"level":"warning"}]}]}
fixtures = {
    "trivy":{"Results":[{"Target":"PRIVATE","Secrets":[{"Severity":"HIGH","Match":"PRIVATE"}]}]},
    "semgrep":{"results":[{"check_id":"PRIVATE","extra":{"severity":"ERROR","lines":"PRIVATE"}}]},
    "gitleaks":[{"RuleID":"PRIVATE","Secret":"PRIVATE","File":"PRIVATE"}],
    "sarif":sarif, "codeql":sarif,
    "checkov":{"results":{"failed_checks":[{"severity":"HIGH"}]}},
    "grype":{"matches":[{"vulnerability":{"id":"PRIVATE","severity":"Medium"}}]},
    "syft":{"artifacts":[{"name":"PRIVATE"}]},
    "spdx":{"spdxVersion":"SPDX-2.3","packages":[{"name":"PRIVATE"}]},
    "cyclonedx":{"bomFormat":"CycloneDX","components":[{"name":"PRIVATE"}]},
    "bandit":{"results":[{"test_id":"PRIVATE","issue_severity":"LOW"}]},
    "pip-audit":{"dependencies":[{"vulns":[{"id":"PRIVATE"}]}]},
    "osv-scanner":{"results":[{"packages":[{"vulnerabilities":[{"id":"PRIVATE"}]}]}]},
    "hadolint":[{"code":"PRIVATE","level":"info"}]
}


def run(script, *args):
    return subprocess.run([sys.executable,"-I",root/script,*args],capture_output=True,text=True)


with tempfile.TemporaryDirectory() as work:
    folder = Path(work)
    inputs = []
    for label, obj in fixtures.items():
        path = folder / label
        path.write_text(json.dumps(obj))
        inputs.append(f"{label}={path}")
    draft = folder/"draft"
    assert run("ingest.py",draft,*inputs).returncode == 0
    rows = json.loads(draft.read_text())["controls"]
    assert len(rows) == len(inputs) and "PRIVATE" not in draft.read_text()
    for r in rows:
        assert sum(json.loads(r["evidence"])["counts"].values()) == 1
        assert r["status"] == "unknown"
    assert json.loads(rows[0]["evidence"])["source levels"] == {"high":1}
    assert run("report.py",draft,folder/"out").stdout.strip() == "REVIEW"
    assert run("ingest.py",draft,*inputs).returncode != 0
    for bad in ['{"Results":[],"Results":[]}', '{}','not json','{"Results":[null]}']:
        path.write_text(bad)
        assert run("ingest.py",folder/"bad",f"trivy={path}").returncode != 0
        assert not (folder/"bad").exists()
    path.write_text("[]")
    assert run("ingest.py",folder/"empty",f"gitleaks={path}").returncode == 0
    assert run("report.py",folder/"empty",folder/"empty-out").stdout.strip() == "REVIEW"
    print("14 source labels, redaction, invalid inputs, overwrite and empty review passed")
