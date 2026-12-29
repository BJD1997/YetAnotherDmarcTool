"""Base domain -> (service name, kind). parsedmarc's bundled map plus our own
data/extra_senders.csv, which wins on conflict. Read from disk only.

The map folder holds base_reverse_dns_map.csv and psl_overrides.txt. It is
set_map_dir(), else YADT_SENDER_MAP_DIR, else the folder inside an installed
parsedmarc. Without one, only our own rows are known."""

import csv
import importlib.util
import os
import sys
from functools import lru_cache
from pathlib import Path

from app.services.source_identification.registrable_domain import registrable_domain

EXTRA_PATH = Path(__file__).parent / "data" / "extra_senders.csv"
_HEADERS = {"base_reverse_dns", "base_domain"}

_map_dir: Path | None = None


def set_map_dir(path: str | os.PathLike | None) -> None:
    """Use this folder for the map files; None goes back to the default."""
    global _map_dir
    _map_dir = Path(path) if path is not None else None
    reload()


def reload() -> None:
    """Forget what was loaded; the next call reads the files again."""
    _load.cache_clear()
    kind_of.cache_clear()
    _overrides.cache_clear()
    base_domain.cache_clear()


def _dir() -> Path | None:
    if _map_dir is not None:
        return _map_dir
    env = os.environ.get("YADT_SENDER_MAP_DIR")
    if env:
        return Path(env)
    try:
        spec = importlib.util.find_spec("parsedmarc")
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.origin:
        return None
    return Path(spec.origin).parent / "resources" / "maps"


def _read(path: Path, into: dict[str, tuple[str, str]]) -> None:
    try:
        f = open(path, newline="", encoding="utf-8")
    except OSError:
        return
    with f:
        for row in csv.reader(f):
            if len(row) < 3:
                continue
            key = row[0].strip().lower().rstrip(".")
            name = row[1].strip()
            if not key or not name or key in _HEADERS or key.startswith("#"):
                continue
            into[key] = (name, sys.intern(row[2].strip()))


@lru_cache(maxsize=1)
def _load() -> dict[str, tuple[str, str]]:
    senders: dict[str, tuple[str, str]] = {}
    folder = _dir()
    if folder is not None:
        _read(folder / "base_reverse_dns_map.csv", senders)
    _read(EXTRA_PATH, senders)
    return senders


def lookup(base_domain: str) -> tuple[str, str] | None:
    """(name, kind) of a base domain, or None when the map doesn't know it."""
    return _load().get(base_domain.strip().lower().rstrip("."))


@lru_cache(maxsize=64)
def kind_of(name: str) -> str | None:
    """Kind of a service by its name, for names reached without a map key."""
    wanted = name.strip().lower()
    return next((kind for known, kind in _load().values() if known.lower() == wanted and kind), None)


@lru_cache(maxsize=1)
def _overrides() -> tuple[str, ...]:
    folder = _dir()
    if folder is None:
        return ()
    try:
        text = (folder / "psl_overrides.txt").read_text(encoding="utf-8")
    except OSError:
        return ()
    lines = (line.strip().lower() for line in text.splitlines())
    return tuple(line for line in lines if line and not line.startswith("#"))


@lru_cache(maxsize=1)
def _psl():
    try:
        import publicsuffixlist
    except ImportError:
        return None
    return publicsuffixlist.PublicSuffixList()


@lru_cache(maxsize=4096)
def base_domain(hostname: str) -> str:
    """Reduce a host name to its base domain. Uses the bundled public suffix
    list when publicsuffixlist is installed, the short built-in list otherwise."""
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return ""
    # Same rule as parsedmarc's get_base_domain, so the map keys fit.
    for override in _overrides():
        if host.endswith(override):
            return override.strip(".").strip("-")
    psl = _psl()
    return (psl.privatesuffix(host) if psl else None) or registrable_domain(host)
