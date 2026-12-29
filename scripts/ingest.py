"""Offline summaries of existing reports. Never copy free text from input."""
import argparse
import json
from collections import Counter
from pathlib import Path

TOOLS = "trivy semgrep gitleaks codeql sarif checkov grype syft bandit pip-audit osv-scanner hadolint cyclonedx spdx".split()
LEVELS = "critical high medium low warning error info note negligible unknown".split()


def require(value):
    if not value:
        raise ValueError("Invalid input")


def objects(value):
    require(isinstance(value, list) and all(isinstance(x, dict) for x in value))
    return value


def unique(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def summarize(tool, data):
    totals, levels = Counter(), Counter()

    def add(rows, kind="records", field="severity", required=None):
        for row in objects(rows):
            if required:
                require(isinstance(row.get(required), str) and row[required].strip())
            totals[kind] += 1
            if field:
                val = row.get(field)
                label = val.lower() if isinstance(val, str) else "unknown"
                levels[label if label in LEVELS else "unknown"] += 1

    if tool == "trivy":
        for unit in objects(data["Results"]):
            require("Target" in unit)
            for key in ("Vulnerabilities", "Secrets", "Misconfigurations", "Licenses"):
                add(unit.get(key, []), key, "Severity")
            add(unit.get("Packages", []), "inventory", None)
    elif tool == "semgrep":
        for row in objects(data["results"]):
            require(row.get("check_id"))
            add([row["extra"]])
        add(data.get("errors", []), "errors", None)
    elif tool == "gitleaks":
        add(data, "secret alerts", None, "RuleID")
    elif tool in ("codeql", "sarif"):
        require(data["version"] == "2.1.0" and objects(data["runs"]))
        for run in data["runs"]:
            require(run["tool"]["driver"]["name"])
            add(run["results"], field="level")
            for invocation in objects(run.get("invocations", [])):
                if invocation.get("executionSuccessful") is not True:
                    totals["unverified runs"] += 1
    elif tool == "checkov":
        for report in objects(data if isinstance(data, list) else [data]):
            result = report["results"]
            add(result["failed_checks"], "failed checks")
            for key in ("passed_checks", "skipped_checks", "parsing_errors"):
                require(isinstance(result.get(key, []), list))
                totals[key] += len(result.get(key, []))
    elif tool == "grype":
        for match in objects(data["matches"]):
            add([match["vulnerability"]], required="id")
        add(data.get("ignoredMatches", []), "ignored", None)
    elif tool in ("syft", "cyclonedx", "spdx"):
        if tool == "cyclonedx":
            require(data["bomFormat"] == "CycloneDX")
        if tool == "spdx":
            require(data["spdxVersion"].startswith("SPDX-"))
        add(data[{"syft":"artifacts","cyclonedx":"components","spdx":"packages"}[tool]],
            "inventory", None, "name")
    elif tool == "bandit":
        add(data["results"], field="issue_severity", required="test_id")
        add(data.get("errors", []), "errors", None)
    elif tool == "pip-audit":
        for dep in objects(data if isinstance(data, list) else data["dependencies"]):
            if "skip_reason" in dep:
                totals["skipped"] += 1
            else:
                add(dep["vulns"], required="id")
    elif tool == "osv-scanner":
        for unit in objects(data["results"]):
            for package in objects(unit["packages"]):
                add(package["vulnerabilities"], required="id")
    elif tool == "hadolint":
        add(data, field="level", required="code")
    else:
        raise ValueError
    return dict(totals), dict(levels)


def row(index, spec, fa):
    tool, _, path = spec.partition("=")
    require(tool in TOOLS and path)
    src = Path(path)
    require(not src.is_symlink() and src.is_file())
    with src.open("rb") as stream:
        raw = stream.read(32_000_001)
    require(len(raw) <= 32_000_000)
    counts, levels = summarize(tool, json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique))
    evidence = json.dumps({"counts":counts, "source levels":levels}, sort_keys=True)
    return dict(id=f"SRC-{index:03}", title=tool, status="unknown", mandatory=False,
                severity="Unknown", evidence=evidence, owner="Security",
                impact="دامنه و اعتبار گزارش نیاز به تأیید دارد" if fa else "Report scope and validity are unverified.",
                action="نسخه، پوشش و وضعیت اجرای ابزار را بررسی کنید" if fa else "Check the version, coverage and job status.",
                test="تطبیق با شناسه ساخت و سوابق اجرای همان نسخه" if fa else "Match the build ID to the job record.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("reports", nargs="+", help="TOOL=FILE ("+", ".join(TOOLS)+")")
    parser.add_argument("--lang", choices=("en", "fa"), default="en")
    args = parser.parse_args()
    fa = args.lang == "fa"
    if len(args.reports) > 64:
        parser.error("Maximum 64 reports")
    rows = []
    for i, spec in enumerate(args.reports, 1):
        try:
            rows.append(row(i, spec, fa))
        except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError):
            parser.error(f"Cannot import source {i}. Check format, size or permissions.")
    result = dict(scope="پردازش محلی گزارش‌ها" if fa else "Offline report intake", complete=False, controls=rows,
                  summary="خلاصه گزارش‌های ورودی برای بازبینی" if fa else "Imported report counts for review.",
                  limitations="شمارش رکوردها قبل از حذف تکرار است. پوشش و صحت نتایج تأیید نشده است."
                  if fa else "Counts include duplicates. Coverage and accuracy remain unverified.")
    try:
        with args.output.open("x", encoding="utf-8") as file:
            json.dump(result, file, ensure_ascii=False, indent=2)
    except OSError:
        parser.error("Use a new writable output path")


if __name__ == "__main__":
    main()
