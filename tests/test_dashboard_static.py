"""Static checks on the dashboard page (console restyle, 2026-12-10)."""
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "src" / "dashboard" / "static"


def test_script_ids_exist_in_page():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    used = set(re.findall(r'\$\("([\w-]+)"\)', (STATIC / "app.js").read_text(encoding="utf-8")))
    missing = sorted(i for i in used if f'id="{i}"' not in html)
    assert not missing, f"app.js looks up ids the page lacks: {missing}"


def test_fonts_are_local():
    for fam in ("sans", "mono"):
        for w in (400, 500, 600):
            assert (STATIC / "fonts" / f"ibm-plex-{fam}-latin-{w}-normal.woff2").is_file()
    assert (STATIC / "fonts" / "OFL.txt").is_file()
    css = (STATIC.parent / "input.css").read_text(encoding="utf-8")
    assert "http://" not in css and "https://" not in css
