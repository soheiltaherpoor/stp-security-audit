import json, re, subprocess, sys, tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
example = re.search(r'```json\n(.*?)\n```',(root/'references/triage.md').read_text(),re.S)[1]
with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    src = folder/'input.json'
    def run(expected, complete=True, duplicate=False, **changes):
        data = json.loads(example)
        data['complete'] = complete
        data['controls'][0].update(changes)
        if duplicate:
            data['controls'] *= 2
        src.write_text(json.dumps(data))
        out = folder/str(len(list(folder.iterdir())))
        proc = subprocess.run([sys.executable,'-I',root/'scripts/report.py',src,out],capture_output=True,text=True)
        if expected is None:
            assert proc.returncode and not out.exists()
            return
        assert proc.returncode == 0, proc.stderr
        assert json.loads((out/'audit.json').read_text())['result']['decision'] == expected
        for ext in ['html','md']:
            content = (out/('audit.'+ext)).read_text()
            assert expected in content and '<script>' not in content and 'logout' in content
    run('REVIEW',False)
    run('READY',status='pass',title='<script>alert(1)</script>')
    run('REVIEW',False,status='pass')
    run('HOLD',status='fail')
    run('HOLD',status='fail',mandatory=False,severity='High')
    run('REVIEW',status='fail',mandatory=False,severity='Medium')
    run('REVIEW',status='na',mandatory=False)
    run(None,status='na')
    run(None,duplicate=True)
    run(None,mandatory='false')
    run(None,status='invalid')
    for lang, direction, word in (("en","ltr","Scope"), ("fa","rtl","دامنه")):
        raw = folder / "sample.json"
        raw.write_text("[]")
        draft = folder / (lang + ".json")
        output = folder / lang
        for script, args in [("ingest.py",[draft,f"gitleaks={raw}"]), ("report.py",[draft,output])]:
            subprocess.run([sys.executable,"-I",root/"scripts"/script,"--lang",lang,*args],check=True)
        page = (output/"audit.html").read_text(encoding="utf-8")
        assert f'lang="{lang}" dir="{direction}"' in page
        assert word in page and word in (output/"audit.md").read_text(encoding="utf-8")
        assert ("پردازش" if lang == "fa" else "Offline") in page
    print("11 decision cases and both languages passed")
