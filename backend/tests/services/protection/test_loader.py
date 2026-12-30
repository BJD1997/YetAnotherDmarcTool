from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio

from app.db.rls import set_org_context
from app.models.enums import Disposition, SenderReviewStatus
from app.models.organization import Organization
from app.models.sender_review import SenderReview
from app.repositories import protection as protection_repo
from app.services.protection import loader
from app.services.protection.types import DkimAuth, SpfAuth
from tests.services.protection.dbdata import add_domain, add_identity, add_report, add_row, new_ip

TODAY = datetime.now(timezone.utc).date()
SINCE = TODAY - timedelta(days=90)


@pytest_asyncio.fixture(autouse=True)
async def _no_ptr(monkeypatch):
    from app.services.source_identification import service_identifier

    async def _none(ip):
        return None

    monkeypatch.setattr(service_identifier, "resolve_ptr", _none)


@pytest_asyncio.fixture
async def seeded(rls_sessions):
    """(owner, app, domain) with the app session in the organization's context."""
    owner, app = rls_sessions
    org = Organization(name="A")
    owner.add(org)
    await owner.flush()
    domain = await add_domain(owner, org)
    await owner.commit()
    await set_org_context(app, org.id)
    return owner, app, domain


async def test_a_row_becomes_a_record(seeded):
    owner, app, domain = seeded
    ip = new_ip()
    report = await add_report(owner, domain, days_ago=3, reporter="Yahoo", policy="Quarantine")
    add_row(
        owner, report, ip, count=7, dkim=True, envelope_from="bounce.mailer.example", disposition=Disposition.quarantine,
        auth={
            "dkim": [{"domain": "Example.NL", "selector": "s1", "result": "PASS"}, {"domain": "mailer.example", "selector": None, "result": "fail"}],
            "spf": [{"domain": "bounce.mailer.example", "scope": "mfrom", "result": "pass"}],
        },
        reasons=[{"type": "Forwarded", "comment": "x"}, {"type": "mailing_list"}, {"comment": "no type"}],
    )
    await owner.commit()

    [record] = await loader.load_records(app, domain, since=SINCE)
    assert (record.day, record.reporter, record.source_ip, record.count) == (TODAY - timedelta(days=3), "Yahoo", ip, 7)
    assert (record.header_from, record.envelope_from, record.disposition) == ("example.nl", "bounce.mailer.example", "quarantine")
    assert (record.dkim_aligned, record.spf_aligned, record.dmarc_pass) == (True, False, True)
    assert record.dkim == (DkimAuth("example.nl", "s1", "pass"), DkimAuth("mailer.example", None, "fail"))
    assert record.spf == (SpfAuth("bounce.mailer.example", "mfrom", "pass"),)
    assert record.reasons == ("forwarded", "mailing_list")
    assert record.policy_p == "quarantine" and record.ptr is None


async def test_rows_that_say_the_same_on_one_day_are_added_up(seeded):
    owner, app, domain = seeded
    ip, other = new_ip(), new_ip()
    auth = {"spf": [{"domain": "example.nl", "scope": "mfrom", "result": "pass"}]}
    for _ in range(3):
        report = await add_report(owner, domain, days_ago=2)
        add_row(owner, report, ip, count=5, spf=True, auth=auth)
        add_row(owner, report, ip, count=1)  # fails: its own record
    add_row(owner, await add_report(owner, domain, days_ago=4), ip, count=2, spf=True, auth=auth)  # another day
    add_row(owner, await add_report(owner, domain, days_ago=2, reporter="Yahoo"), ip, count=4, spf=True, auth=auth)
    add_row(owner, await add_report(owner, domain, days_ago=2), other, count=8, spf=True, auth=auth)
    await owner.commit()

    records = await loader.load_records(app, domain, since=SINCE)
    found = sorted((r.source_ip == ip, r.reporter, (TODAY - r.day).days, r.spf_aligned, r.count) for r in records)
    assert found == sorted([
        (True, "google.com", 2, True, 15), (True, "google.com", 2, False, 3), (True, "google.com", 4, True, 2),
        (True, "Yahoo", 2, True, 4), (False, "google.com", 2, True, 8),
    ])


async def test_what_is_left_out(seeded):
    owner, app, domain = seeded
    other_org = Organization(name="B")
    owner.add(other_org)
    await owner.flush()
    others = await add_domain(owner, other_org, "example.nl")
    sibling = await add_domain(owner, await owner.get(Organization, domain.organization_id), "shop.example.nl")
    add_row(owner, await add_report(owner, domain, days_ago=5), new_ip(), count=1)
    add_row(owner, await add_report(owner, domain, days_ago=5, verified=True), new_ip(), count=2)
    add_row(owner, await add_report(owner, domain, days_ago=5, verified=False), new_ip(), count=100)  # forged report
    add_row(owner, await add_report(owner, domain, days_ago=120), new_ip(), count=200)  # too old
    add_row(owner, await add_report(owner, others), new_ip(), count=300)  # another organization
    add_row(owner, await add_report(owner, sibling), new_ip(), count=400)  # a domain of its own
    await owner.commit()

    assert sorted(r.count for r in await loader.load_records(app, domain, since=SINCE)) == [1, 2]
    assert [r.count for r in await loader.load_records(app, sibling, since=SINCE)] == [400]
    assert await loader.load_records(app, others, since=SINCE) == []


async def test_mail_of_subdomains_without_a_row_comes_along(seeded):
    owner, app, domain = seeded
    add_row(owner, await add_report(owner, domain), new_ip(), count=3)
    news = await add_report(owner, domain, about="news.example.nl", policy="reject")
    add_row(owner, news, new_ip(), count=4)
    add_row(owner, await add_report(owner, domain), new_ip(), count=5, header_from="Deep.News.Example.NL")
    await owner.commit()

    records = await loader.load_records(app, domain, since=SINCE)
    assert sorted((r.header_from, r.count, r.policy_p) for r in records) == [
        ("Deep.News.Example.NL", 5, "none"), ("example.nl", 3, "none"), ("news.example.nl", 4, "reject"),
    ]


async def test_the_record_tags_of_the_report_come_along(seeded):
    owner, app, domain = seeded
    ip = new_ip()
    add_row(owner, await add_report(owner, domain, days_ago=3), ip, count=2)
    strict = await add_report(owner, domain, days_ago=2, policy="Reject", sp="None", adkim="S", aspf="s")
    add_row(owner, strict, ip, count=3)
    add_row(owner, strict, ip, count=4, header_from="News.Example.NL.")
    await owner.commit()

    records = {r.count: r for r in await loader.load_records(app, domain, since=SINCE)}
    assert [(r.policy_p, r.policy_sp, r.policy_adkim, r.policy_aspf, r.subdomain) for _, r in sorted(records.items())] == [
        ("none", None, None, None, False),
        ("reject", "none", "s", "s", False),
        ("reject", "none", "s", "s", True),
    ]
    # sp= covers the subdomain's mail, p= the domain's own.
    assert [records[n].published for n in (2, 3, 4)] == ["none", "reject", "none"]


async def test_rows_under_another_sp_or_alignment_stay_apart(seeded):
    owner, app, domain = seeded
    ip = new_ip()
    for tags in ({}, {"sp": "none"}, {"sp": "reject"}, {"adkim": "s"}, {"aspf": "s"}, {"sp": "none"}):
        add_row(owner, await add_report(owner, domain, days_ago=2, policy="reject", **tags), ip, count=5)
    await owner.commit()

    records = await loader.load_records(app, domain, since=SINCE)
    assert sorted((r.policy_sp or "", r.policy_adkim or "", r.policy_aspf or "", r.count) for r in records) == [
        ("", "", "", 5), ("", "", "s", 5), ("", "s", "", 5), ("none", "", "", 10), ("reject", "", "", 5),
    ]


async def test_a_subdomain_with_its_own_record_is_no_subdomain_row(seeded):
    owner, app, domain = seeded
    # The report is about news.example.nl itself: its p= applies, not the parent's sp=.
    news = await add_report(owner, domain, about="news.example.nl", policy="reject", sp="none")
    add_row(owner, news, new_ip(), count=4)
    add_row(owner, news, new_ip(), count=6, header_from="deep.news.example.nl")
    # Not a subdomain: only the name ends the same.
    add_row(owner, await add_report(owner, domain, sp="none", policy="reject"), new_ip(), count=8, header_from="notexample.nl")
    await owner.commit()

    records = await loader.load_records(app, domain, since=SINCE)
    assert sorted((r.count, r.subdomain, r.published) for r in records) == [
        (4, False, "reject"), (6, True, "none"), (8, False, "reject"),
    ]


async def test_a_reverse_name_counts_only_when_it_points_back(seeded):
    owner, app, domain = seeded
    confirmed, unconfirmed, unknown = new_ip(), new_ip(), new_ip()
    add_identity(owner, confirmed, "mail-1.sender.example", confirmed=True)
    add_identity(owner, unconfirmed, "liar.sender.example", confirmed=False)
    report = await add_report(owner, domain)
    for ip in (confirmed, unconfirmed, unknown):
        add_row(owner, report, ip)
    await owner.commit()

    ptr = {r.source_ip: r.ptr for r in await loader.load_records(app, domain, since=SINCE)}
    assert ptr == {confirmed: "mail-1.sender.example", unconfirmed: None, unknown: None}
    # Still in the organization's context: nothing was committed on this session.
    assert len(await loader.load_records(app, domain, since=SINCE)) == 3


@pytest.mark.parametrize(
    "label, key",
    [
        ("Microsoft 365", "svc:microsoft 365"),
        ("  Google   Workspace ", "svc:google workspace"),
        ("203.0.113.77", "ip:203.0.113.0/24"),
        ("2001:db8:1:2::5", "ip:2001:db8:1::/48"),
        ("Unheard-Of-Sender.Example.", "unheard-of-sender.example"),
        ("mail7.protection.outlook.com", "svc:microsoft 365"),
    ],
)
def test_sender_key(label, key):
    assert loader.sender_key(label) == key


async def test_reviews_by_engine_key(seeded):
    owner, app, domain = seeded
    S = SenderReviewStatus
    for label, status in (
        ("Microsoft 365", S.approved), ("spammer.example", S.blocked), ("Mailchimp", S.pending),
        ("old.example", S.archived), ("skip.example", S.ignored),
        # Two addresses in one network: approved wins, whatever the order.
        ("203.0.113.5", S.blocked), ("203.0.113.9", S.approved), ("198.51.100.5", S.approved), ("198.51.100.9", S.blocked),
    ):
        owner.add(SenderReview(organization_id=domain.organization_id, domain_id=domain.id, service_label=label, status=status))
    await owner.commit()

    assert await loader.load_reviews(app, domain) == {
        "svc:microsoft 365": "approved", "spammer.example": "blocked",
        "ip:203.0.113.0/24": "approved", "ip:198.51.100.0/24": "approved",
        # Approved before the engine split off the part that isn't set up.
        "svc:microsoft 365/other": "approved",
    }

    # A review of that part by its own key wins.
    await set_org_context(app, domain.organization_id)
    await protection_repo.set_review(
        app, organization_id=domain.organization_id, domain_id=domain.id, sender_key="svc:microsoft 365/other",
        status="blocked", reviewed_by=None,
    )
    reviews = await loader.load_reviews(app, domain)
    assert (reviews["svc:microsoft 365"], reviews["svc:microsoft 365/other"]) == ("approved", "blocked")
    await app.rollback()


async def test_current_policy_and_since_when(seeded):
    owner, app, domain = seeded
    assert await loader.current_policy(app, domain) == (None, None)

    for days_ago, policy in ((1, "quarantine"), (2, "quarantine"), (3, "quarantine"), (4, "none"), (5, "quarantine")):
        await add_report(owner, domain, days_ago=days_ago, policy=policy)
    # A subdomain's own record says nothing about this one.
    await add_report(owner, domain, days_ago=1, policy="reject", about="news.example.nl")
    await owner.commit()
    assert await loader.current_policy(app, domain) == ("quarantine", TODAY - timedelta(days=3))

    # Two policies on one day: the run starts after it.
    await add_report(owner, domain, days_ago=2, policy="none")
    await add_report(owner, domain, days_ago=1, policy="quarantine")
    await owner.commit()
    assert await loader.current_policy(app, domain) == ("quarantine", TODAY - timedelta(days=1))
