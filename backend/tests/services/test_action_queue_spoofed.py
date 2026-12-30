"""Likely-spoofed senders in the action queue: one line once there are many."""

import uuid
from types import SimpleNamespace

from app.services.action_queue.rules import likely_spoofed_sender


def _domain():
    return SimpleNamespace(id=uuid.uuid4(), name="example.com")


def _spoofed(ip: str, volume: int) -> dict:
    return {"service_label": ip, "volume": volume, "likely_spoofed": True, "spf_aligned_pct": 0.0, "dkim_aligned_pct": 0.0}


def test_few_spoofed_senders_are_listed_one_by_one():
    items = likely_spoofed_sender(_domain(), [_spoofed("192.0.2.1", 5), _spoofed("192.0.2.2", 7)], set())
    assert [i.title for i in items] == [
        'example.com: likely spoofed sender "192.0.2.1" (5 msgs)',
        'example.com: likely spoofed sender "192.0.2.2" (7 msgs)',
    ]


def test_many_spoofed_senders_become_one_item():
    domain = _domain()
    services = [_spoofed(f"192.0.2.{n}", 10) for n in range(1, 6)]
    items = likely_spoofed_sender(domain, services, {"192.0.2.5"})
    assert len(items) == 1
    assert items[0].title == "example.com: 4 likely spoofed senders (40 msgs)"
    assert items[0].link_path == f"/domains/{domain.id}/protection"

