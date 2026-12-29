"""Offline renderer for reviewed, sanitized control evidence."""
import argparse
import html
import json
import re
import sys
from pathlib import Path

FIELDS = "id title status mandatory severity evidence impact action owner test".split()
RANK = ["Critical", "High", "Medium", "Low", "Unknown"]


def check(condition, message):
    if not condition:
        raise ValueError(message)


def validate(obj, fields, flag):
    check(type(obj) is dict and set(obj) == set(fields), "Unexpected or missing fields")
    check(type(obj[flag]) is bool, "Expected boolean")
    for key in set(fields) - {flag, "controls"}:
        value = obj[key]
        check(isinstance(value, str) and len(value) <= 4096, "Invalid type or length")
        plain = value.replace("\u200c", "")
        check(plain.strip() and plain.isprintable(), "Invalid text in " + key)

def rate(n, d):
    return f"{n}/{d} ({100*n/d:.1f}%)" if d else "N/A"


def assess(data):
    validate(data, "scope summary limitations complete controls".split(), "complete")
    rows = data["controls"]
    check(type(rows) is list and 0 < len(rows) <= 5000, "Expected 1 to 5000 controls")
    ids = set()
    for r in rows:
        validate(r, FIELDS, "mandatory")
        check(re.fullmatch(r"[A-Z0-9_.-]{1,64}", r["id"]) and r["id"] not in ids, "Invalid or duplicate ID")
        ids.add(r["id"])
        check(r["severity"] in RANK and r["status"] in ("pass","fail","unknown","na"), "Invalid classification")
        check(not (r["mandatory"] and r["status"] == "na"), "Mandatory control excluded")
    active = [r for r in rows if r["status"] != "na"]
    passed = sum(r["status"] == "pass" for r in active)
    failed = [r for r in active if r["status"] == "fail"]
    evaluated = passed + len(failed)
    decision = "REVIEW"
    if any(r["mandatory"] or r["severity"] in RANK[:2] for r in failed):
        decision = "HOLD"
    elif data["complete"] and active and passed == len(active):
        decision = "READY"
    rows.sort(key=lambda r: (["fail","unknown","pass","na"].index(r["status"]),
                             not r["mandatory"], RANK.index(r["severity"]), r["id"]))
    return dict(decision=decision, coverage=rate(evaluated,len(active)),
                pass_rate=rate(passed,evaluated), unknown=len(active)-evaluated,
                failed=len(failed), excluded=len(rows)-len(active))


FA_LABELS = dict(scope="دامنه", summary="خلاصه", limitations="محدودیت‌ها",
                 complete="بررسی کامل", coverage="پوشش", pass_rate="نرخ قبولی",
                 unknown="نامشخص", failed="ناموفق", excluded="خارج از دامنه",
                 status="وضعیت", mandatory="الزامی", severity="شدت", evidence="شواهد",
                 impact="پیامد", action="اقدام", owner="مسئول", test="آزمون")


def render(data, outcome, lang="en"):
    fa = lang == "fa"
    sections = [("STP Security Audit · "+outcome["decision"],
                 [(k,data[k]) for k in ("scope","summary","limitations","complete")]
                 + list(outcome.items())[1:])]
    for r in data["controls"]:
        sections.append((r["id"]+" · "+r["title"], [(k,r[k]) for k in FIELDS[2:]]))
    md, body = [], []
    for i,(title, entries) in enumerate(sections):
        level = 1 if i == 0 else 2
        md.append("#"*level + " " + safe_md(title)+"\n")
        body.append(f'<section><h{level} dir="auto">{html.escape(title)}</h{level}>')
        for key,value in entries:
            label = FA_LABELS[key] if fa else key.replace("_"," ").title()
            if fa and type(value) is bool:
                value = "بله" if value else "خیر"
            md.append(f"- **{label}** — "+safe_md(str(value)))
            body.append(f'<div><b>{label}</b><span dir="auto">{html.escape(str(value))}</span></div>')
        body.append("</section>")
        md.append("")
    page = """<!doctype html><html lang="en" dir="ltr"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>STP Security Audit</title><style>
body{margin:auto;padding:3%;max-width:880px;background:#f2f6fa;color:#142c43;font:16px/1.8 Tahoma,sans-serif}
section{background:white;padding:2% 4%;border-top:4px solid #057a73;margin:1em 0;break-inside:avoid;overflow-wrap:anywhere}
h1,h2{line-height:1.4}div{display:grid;grid-template-columns:28% 1fr;gap:1em;border-top:1px solid #dde6eb;padding:.4em 0}
b{color:#146666;font-size:.9em}@media(max-width:520px){div{display:block}b{display:block}}
</style><body>"""
    if fa:
        page = page.replace('lang="en" dir="ltr"', 'lang="fa" dir="rtl"')
    return "\n".join(md), page+"".join(body)+"</body></html>"


def safe_md(s):
    return re.sub(r'([\\`*_{}\[\]()#+.!|~-])', r'\\\1', html.escape(s,quote=False))


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "Duplicate JSON key")
    return result


def main(src, dst, lang):
    check(src.is_file() and src.stat().st_size <= 8_000_000, "Expected small local file")
    data = json.loads(src.read_text(encoding="utf8"), object_pairs_hook=unique)
    result = assess(data)
    md, page = render(data, result, lang)
    dst.mkdir(mode=0o700)
    for ext, content in [("json",json.dumps(dict(**data,result=result),ensure_ascii=False,indent=2)),
                         ("md",md),("html",page)]:
        (dst / ("audit."+ext)).write_text(content,encoding="utf8")
    print(result["decision"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lang", choices=("en", "fa"), default="en")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        main(args.input, args.output, args.lang)
    except (OSError,ValueError,RecursionError) as exc:
        sys.exit("Report failed: "+str(exc))
