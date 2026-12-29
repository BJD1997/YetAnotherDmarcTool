"""Reads aggregate report files (XML, .gz or .zip) into engine Records.
Standard library only, so it also runs in a browser."""

import gzip
import io
import zipfile
from datetime import datetime, timezone
from xml.etree import ElementTree

from app.services.protection.types import DkimAuth, Record, SpfAuth

MAX_BYTES = 25 * 1024 * 1024


class BadReport(ValueError):
    pass


def _xml_documents(data: bytes) -> list[bytes]:
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
            return [f.read(MAX_BYTES + 1)]
    if data[:4] == b"PK\x03\x04":
        docs = []
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.file_size > MAX_BYTES:
                    raise BadReport("file in the zip is too large")
                if not info.is_dir():
                    docs.append(z.read(info))
        return docs
    return [data]


def _text(node, path: str) -> str | None:
    found = node.find(path) if node is not None else None
    if found is None or found.text is None:
        return None
    return found.text.strip() or None


def _strip_namespaces(root) -> None:
    for el in root.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]


def parse_xml(doc: bytes) -> list[Record]:
    if len(doc) > MAX_BYTES:
        raise BadReport("report is too large")
    if b"<!DOCTYPE" in doc or b"<!ENTITY" in doc:
        raise BadReport("report declares entities")
    try:
        root = ElementTree.fromstring(doc)
    except ElementTree.ParseError as exc:
        raise BadReport(f"not XML: {exc}") from exc
    _strip_namespaces(root)
    if root.tag != "feedback":
        raise BadReport("not an aggregate report")
    reporter = _text(root, "report_metadata/org_name") or "unknown"
    begin = _text(root, "report_metadata/date_range/begin")
    if begin is None or not begin.isdigit():
        raise BadReport("report has no period")
    day = datetime.fromtimestamp(int(begin), tz=timezone.utc).date()
    policy_p = _text(root, "policy_published/p")
    published_domain = (_text(root, "policy_published/domain") or "").lower().rstrip(".")
    published = {tag: (_text(root, f"policy_published/{tag}") or "").lower() or None for tag in ("sp", "adkim", "aspf")}

    records = []
    for row in root.findall("record"):
        ip = _text(row, "row/source_ip")
        count = _text(row, "row/count")
        if ip is None or count is None or not count.isdigit():
            continue
        evaluated = row.find("row/policy_evaluated")
        reasons = tuple(t.lower() for r in (evaluated.findall("reason") if evaluated is not None else []) if (t := _text(r, "type")))
        dkim = tuple(
            DkimAuth((_text(d, "domain") or "").lower(), _text(d, "selector"), (_text(d, "result") or "none").lower())
            for d in row.findall("auth_results/dkim")
        )
        spf = tuple(
            SpfAuth((_text(s, "domain") or "").lower(), _text(s, "scope"), (_text(s, "result") or "none").lower())
            for s in row.findall("auth_results/spf")
        )
        envelope_from = _text(row, "identifiers/envelope_from")
        header_from = (_text(row, "identifiers/header_from") or published_domain).lower().rstrip(".")
        records.append(
            Record(
                day=day,
                reporter=reporter,
                source_ip=ip,
                count=int(count),
                header_from=header_from,
                envelope_from=envelope_from.lower() if envelope_from else None,
                disposition=(_text(evaluated, "disposition") or "none").lower(),
                dkim_aligned=(_text(evaluated, "dkim") or "").lower() == "pass",
                spf_aligned=(_text(evaluated, "spf") or "").lower() == "pass",
                dkim=dkim,
                spf=spf,
                reasons=reasons,
                policy_p=policy_p.lower() if policy_p else None,
                policy_sp=published["sp"],
                policy_adkim=published["adkim"],
                policy_aspf=published["aspf"],
                subdomain=bool(published_domain) and header_from.endswith("." + published_domain),
            )
        )
    return records


def parse_file(data: bytes) -> list[Record]:
    """Every record in one report file."""
    try:
        docs = _xml_documents(data)
    except (OSError, zipfile.BadZipFile) as exc:
        raise BadReport(f"can't unpack: {exc}") from exc
    return [record for doc in docs for record in parse_xml(doc)]
