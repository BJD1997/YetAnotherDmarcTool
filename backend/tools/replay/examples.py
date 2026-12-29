"""Made-up domains for the demo page and for finding bugs. Never a score."""

import random
from datetime import date, timedelta

from app.services.protection.types import DkimAuth, Record, SpfAuth

RECEIVERS = ("google.com", "Outlook.com", "Yahoo", "Enterprise Outlook")


def _days(end: date, n: int):
    return [end - timedelta(days=i) for i in range(n - 1, -1, -1)]


def _m365(rng, domain, day, policy):
    for reporter in rng.sample(RECEIVERS, 3):
        ip = f"40.107.{rng.randint(1, 6)}.{rng.randint(40, 90)}"
        yield Record(day, reporter, ip, rng.randint(8, 40), domain, domain, "none", True, True,
                     (DkimAuth(domain, "selector1", "pass"),), (SpfAuth(domain, "mfrom", "pass"),), (), policy,
                     "mail-am6eur05on2040.outbound.protection.outlook.com")


def _esp_aligned(rng, domain, day, policy):
    ip = f"198.2.{rng.randint(128, 131)}.{rng.randint(2, 250)}"
    yield Record(day, rng.choice(RECEIVERS), ip, rng.randint(20, 90), domain, "mail23.atl91.mcsv.net", "none", True, False,
                 (DkimAuth(domain, "k1", "pass"),), (SpfAuth("mail23.atl91.mcsv.net", "mfrom", "pass"),), (), policy,
                 "mail23.atl91.mcsv.net")


def _esp_unaligned(rng, domain, day, policy, hit):
    ip = f"149.72.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
    disposition = policy if hit and policy != "none" else "none"
    yield Record(day, rng.choice(RECEIVERS), ip, rng.randint(15, 60), domain, "em4821.webwinkel-platform.example", disposition,
                 False, False, (DkimAuth("sendgrid.net", "smtpapi", "pass"),), (SpfAuth("sendgrid.net", "mfrom", "pass"),),
                 (), policy, "o1.ptr4821.sendgrid.net")


def _mailing_list(rng, domain, day, policy):
    ip = f"130.89.{rng.randint(1, 20)}.{rng.randint(2, 250)}"
    yield Record(day, "google.com", ip, rng.randint(1, 4), domain, "lists.utwente.nl", "none", False, False,
                 (DkimAuth(domain, "selector1", "fail"),), (SpfAuth("lists.utwente.nl", "mfrom", "pass"),),
                 ("mailing_list",), policy, "lists.utwente.nl")


def _forwarding(rng, domain, day, policy):
    for _ in range(3):
        ip = f"209.85.{rng.randint(200, 222)}.{rng.randint(2, 250)}"
        yield Record(day, "Outlook.com", ip, rng.randint(1, 3), domain, domain, "none", True, False,
                     (DkimAuth(domain, "selector1", "pass"),), (SpfAuth(domain, "mfrom", "softfail"),), (), policy,
                     "mail-lj1-f182.google.com")


def _forged(rng, domain, day, policy, n):
    for _ in range(n):
        ip = f"{rng.choice((45, 103, 185, 193))}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
        blocked = policy if policy != "none" else rng.choice(("none", "none", "quarantine", "reject"))
        yield Record(day, rng.choice(RECEIVERS), ip, rng.randint(3, 30), domain, rng.choice((domain, "info-secure.example")),
                     blocked, False, False, (), (SpfAuth("info-secure.example", "mfrom", rng.choice(("fail", "none"))),), (), policy)


def _own_server(rng, domain, day, policy):
    yield Record(day, rng.choice(RECEIVERS[:2]), "185.104.29.12", rng.randint(2, 9), domain, domain, "none", False, False,
                 (), (SpfAuth(domain, "mfrom", "softfail"),), (), policy, f"web01.{domain}")


def _unknown(rng, domain, day, policy):
    yield Record(day, rng.choice(RECEIVERS[:2]), "91.184.0.77", rng.randint(1, 6), domain, "bounce.onbekend-platform.example", "none",
                 False, False, (), (SpfAuth("bounce.onbekend-platform.example", "mfrom", "pass"),), (), policy)


def build(today: date) -> dict[str, dict]:
    """name -> {"records": [...], "policy": current policy, "about": one line}."""
    out = {}

    rng = random.Random(1)
    d, recs = "bakkerij-voorbeeld.nl", []
    for i, day in enumerate(_days(today, 60)):
        recs += _m365(rng, d, day, "none")
        if day.weekday() == 3:
            recs += _esp_aligned(rng, d, day, "none")
        if i % 4 == 0:
            recs += _forwarding(rng, d, day, "none")
        if i in (11, 12, 40):
            recs += _forged(rng, d, day, "none", 9)
    out[d] = {"records": recs, "policy": "none", "about": "Everything is set up right. Forgers try now and then."}

    rng = random.Random(2)
    d, recs = "fietsenwinkel-voorbeeld.nl", []
    for i, day in enumerate(_days(today, 60)):
        recs += _m365(rng, d, day, "none")
        recs += _esp_unaligned(rng, d, day, "none", False)
        if i % 9 == 0:
            recs += _own_server(rng, d, day, "none")
        if i in (30, 31):
            recs += _forged(rng, d, day, "none", 6)
    out[d] = {"records": recs, "policy": "none", "about": "The webshop sends through a mail service that was never set up for this domain."}

    rng = random.Random(3)
    d, recs = "notaris-voorbeeld.nl", []
    for i, day in enumerate(_days(today, 60)):
        recs += _m365(rng, d, day, "quarantine")
        if i % 3 == 0:
            recs += _mailing_list(rng, d, day, "quarantine")
        if i % 6 == 0:
            recs += _unknown(rng, d, day, "quarantine")
        if i in (20, 44, 45):
            recs += _forged(rng, d, day, "quarantine", 8)
    out[d] = {"records": recs, "policy": "quarantine", "about": "Already at quarantine. Staff post to a mailing list, and one sender is unknown."}
    return out
