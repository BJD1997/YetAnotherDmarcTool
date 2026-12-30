"""Runs the engine inside the trial page (Pyodide)."""

import json
import os
from collections import Counter, defaultdict
from datetime import date

from app.services.protection import sender_map
from app.services.protection.engine import analyse, to_dict
from tools.replay import examples
from tools.replay.report_xml import BadReport, parse_file

_sets: dict[str, dict] = {}


def use_map(folder: str) -> None:
    sender_map.set_map_dir(folder)


def load_examples(today_iso: str) -> str:
    today = date.fromisoformat(today_iso)
    names = []
    for name, ex in examples.build(today).items():
        _sets[name] = {"records": ex["records"], "policy": ex["policy"], "today": today}
        names.append(name)
    return json.dumps(names)


def load_files(folder: str) -> str:
    """Reads every file in the folder. Returns the domains found and the files that could not be read."""
    by_domain = defaultdict(list)
    bad = []
    files = 0
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        try:
            with open(path, "rb") as f:
                records = parse_file(f.read())
        except BadReport as exc:
            bad.append({"file": name, "why": str(exc)})
            continue
        finally:
            os.remove(path)
        files += 1
        for r in records:
            by_domain[sender_map.base_domain(r.header_from)].append(r)
    found = []
    for domain, records in by_domain.items():
        latest = max(r.day for r in records)
        policies = Counter(r.policy_p for r in records if r.day == latest and r.policy_p)
        policy = policies.most_common(1)[0][0] if policies else "none"
        key = "file:" + domain
        _sets[key] = {"records": records, "policy": policy, "today": latest, "domain": domain}
        found.append({"key": key, "domain": domain, "messages": sum(r.count for r in records),
                      "first_day": min(r.day for r in records).isoformat(), "last_day": latest.isoformat()})
    found.sort(key=lambda d: -d["messages"])
    return json.dumps({"files": files, "domains": found, "bad": bad})


def run(key: str, reviews_json: str = "{}") -> str:
    """Like the app: what the engine remembered on the last run of this
    dataset goes back in, and stays out of what is returned."""
    s = _sets[key]
    result = to_dict(
        analyse(
            domain=s.get("domain", key),
            records=s["records"],
            reviews=json.loads(reviews_json) or None,
            today=s["today"],
            current_policy=s["policy"],
            policy_since=None,
            memory=s.get("memory"),
        )
    )
    s["memory"] = result.pop("memory")
    return json.dumps(result)
