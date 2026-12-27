"""Report values are the sender's choice: these keep what's stored to the
shapes the app reads."""

import re

POLICIES = ("none", "quarantine", "reject")
MAX_COUNT = 2**31 - 1
MAX_TEXT = 253
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$", re.IGNORECASE)


def policy(value) -> str | None:
    value = value.strip().lower() if isinstance(value, str) else None
    return value if value in POLICIES else None


def count(value) -> int:
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return 0
    return min(max(number, 0), MAX_COUNT)


def valid_selector(value) -> bool:
    """A DKIM selector is a DNS name: 253 characters, labels of 63."""
    if not isinstance(value, str) or not value or len(value) > MAX_TEXT:
        return False
    return all(_LABEL.match(label) for label in value.split("."))


def _text(value) -> str | None:
    return value[:MAX_TEXT] if isinstance(value, str) else None


def auth_results(value) -> dict:
    """auth_results of a record: lists of dkim and spf entries with text
    values only. A selector that isn't a DNS name is dropped."""
    out: dict = {}
    if not isinstance(value, dict):
        return out
    for kind, keys in (("dkim", ("domain", "selector", "result")), ("spf", ("domain", "scope", "result"))):
        entries = value.get(kind)
        if not isinstance(entries, list):
            continue
        cleaned = []
        for entry in entries[:50]:
            if not isinstance(entry, dict):
                continue
            item = {key: _text(entry.get(key)) for key in keys}
            if kind == "dkim" and not valid_selector(item["selector"]):
                item["selector"] = None
            cleaned.append(item)
        out[kind] = cleaned
    return out
