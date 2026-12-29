"""Builds the files of the trial page: python tools/page/build.py <out folder>"""

import importlib.util
import json
import shutil
import sys
from datetime import date
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(BACKEND))

SOURCES = [
    "app/services/protection/*.py",
    "app/services/source_identification/patterns.py",
    "app/services/source_identification/registrable_domain.py",
    "app/services/rating/thresholds.py",
    "tools/replay/report_xml.py",
    "tools/replay/examples.py",
    "tools/page/driver.py",
]
# Packages that must exist but whose own __init__ is not shipped.
PACKAGES = ["app", "app/services", "app/services/protection", "app/services/source_identification",
            "app/services/rating", "tools", "tools/replay", "tools/page"]


def main(out: Path, today: date) -> None:
    out.mkdir(parents=True, exist_ok=True)
    files = {p + "/__init__.py": "" for p in PACKAGES}
    for pattern in SOURCES:
        for path in sorted(BACKEND.glob(pattern)):
            files[str(path.relative_to(BACKEND))] = path.read_text()
    (out / "engine.json").write_text(json.dumps(files))

    maps = Path(importlib.util.find_spec("parsedmarc").origin).parent / "resources" / "maps"
    shutil.copy(maps / "base_reverse_dns_map.csv", out / "base_reverse_dns_map.csv")
    shutil.copy(maps / "psl_overrides.txt", out / "psl_overrides.txt")
    extra = BACKEND / "app/services/protection/data/extra_senders.csv"
    (out / "extra_senders.csv").write_text(extra.read_text() if extra.exists() else "base_domain,name,kind\n")

    from tools.page import driver

    first = {}
    for name in json.loads(driver.load_examples(today.isoformat())):
        first[name] = json.loads(driver.run(name))
    from tools.replay import examples

    about = {n: e["about"] for n, e in examples.build(today).items()}
    (out / "examples.json").write_text(json.dumps({"today": today.isoformat(), "about": about, "results": first}))
    shutil.copy(Path(__file__).parent / "index.html", out / "index.html")


if __name__ == "__main__":
    main(Path(sys.argv[1]), date.fromisoformat(sys.argv[2]) if len(sys.argv) > 2 else date.today())
