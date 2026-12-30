"""Made-up domains with known truth, built to break the engine. They find
bugs; their numbers are never a product score.

    python -m tools.replay.scenarios [--only name] [--json out.json] [--shadow] [--no-batch]
"""

import argparse
import json
import random
import sys
from collections.abc import Callable
from datetime import date, timedelta
from pathlib import Path

from app.services.protection.types import DkimAuth, Record, SpfAuth
from tools.replay import replay as rp

END = date(2026, 11, 30)
RECEIVERS = ("google.com", "Outlook.com", "Yahoo", "Enterprise Outlook")
SPARING = {"forwarded", "mailing_list", "trusted_forwarder", "local_policy"}

# name: (address pattern, reverse name, bounce domain, signing domain)
ESPS = {
    "sendgrid": ("149.72.{a}.{b}", "o{n}.ptr{m}.sendgrid.net", "sendgrid.net", "sendgrid.net"),
    "mailchimp": ("198.2.{c}.{b}", "mail{n}.atl91.mcsv.net", "mail{n}.atl91.mcsv.net", "mcsv.net"),
    "ses": ("54.240.{a}.{b}", "a{n}-{m}.smtp-out.amazonses.com", "eu-west-1.amazonses.com", "amazonses.com"),
    "zendesk": ("192.161.{a}.{b}", "out-{n}.smtp.zendesk.com", "zendesk.com", "zendesk.com"),
    "exact": ("185.39.{c}.{b}", None, "exactonline.nl", "exactonline.nl"),
    "hubspot": ("158.247.{a}.{b}", "mta{n}.hubspotemail.net", "bounce.hubspotemail.net", "hubspotemail.net"),
}
ESP_NETS = {
    "sendgrid": "149.72.0.0/16", "mailchimp": "198.2.128.0/22", "ses": "54.240.0.0/16",
    "zendesk": "192.161.0.0/16", "exact": "185.39.128.0/22", "hubspot": "158.247.0.0/16",
}
BOTNET_NETS = ("45.0.0.0/8", "103.0.0.0/8", "193.0.0.0/8", "201.0.0.0/8")


class Build:
    """One made-up domain. Every part adds its rows and its truth."""

    def __init__(self, domain: str, seed: int, days: int = 150, start_policy: str = "none"):
        self.domain = domain
        self.rng = random.Random(seed)
        self.days = [END - timedelta(days=days - 1 - i) for i in range(days)]
        self.policy = start_policy
        self.sp: str | None = None  # published sp=
        self.aspf: str | None = None
        self.records: list[Record] = []
        self.truth: dict[str, str] = {}
        self.reviews: dict[str, str] = {}

    def entry(self) -> dict:
        return {"records": self.records, "truth": self.truth, "start_policy": self.policy, "reviews": self.reviews or None}

    def each(self, when: Callable[[int], bool] | None = None):
        for i, day in enumerate(self.days):
            if when is None or when(i):
                yield i, day

    def row(self, day, ip, count, env, *, dkim=(), spf=(), dk=False, sp=False, ptr=None, reporter=None,
            reasons=(), disposition=None, header_from=None):
        if disposition is None:
            failing = not (dk or sp) and not SPARING.intersection(reasons)
            disposition = self.policy if failing and self.policy != "none" else "none"
        self.records.append(
            Record(day, reporter or self.rng.choice(RECEIVERS), ip, count, header_from or self.domain, env, disposition,
                   dk, sp, tuple(dkim), tuple(spf), tuple(reasons), self.policy, ptr, policy_sp=self.sp,
                   policy_aspf=self.aspf, subdomain=(header_from or self.domain) != self.domain)
        )

    def _n(self, lo, hi, scale=1.0):
        return max(1, round(self.rng.randint(lo, hi) * scale))

    # Real senders

    def m365(self, when=None, scale=1.0, rows=3, failing_from=None, failing_share=0.06, failing_when=None,
             spf_aligned=True, one_reporter=False):
        """From `failing_from` (or on the days `failing_when` picks) a share of
        the mail leaves unsigned through a route outside SPF. `spf_aligned`
        False: SPF passes for the domain but the record asks for strict
        alignment and the bounce address is a subdomain."""
        d, rng = self.domain, self.rng
        self.truth["ip:40.107.0.0/16"] = "real"
        for i, day in self.each(when):
            if (failing_from is not None and i >= failing_from) or (failing_when is not None and failing_when(i)):
                share = failing_share(i) if callable(failing_share) else failing_share
                self.row(day, f"40.107.{rng.randint(1, 6)}.{rng.randint(40, 90)}", max(1, round(72 * scale * share)),
                         d, spf=[SpfAuth(d, "mfrom", "fail")], ptr="mail-am6eur05on2040.outbound.protection.outlook.com")
            for reporter in rng.sample(RECEIVERS, rows):
                env = d if spf_aligned else "bounces." + d
                self.row(day, f"40.107.{rng.randint(1, 6)}.{rng.randint(40, 90)}", self._n(8, 40, scale), env,
                         dkim=[DkimAuth(d, "selector1", "pass")], spf=[SpfAuth(env, "mfrom", "pass")], dk=True,
                         sp=spf_aligned, ptr="mail-am6eur05on2040.outbound.protection.outlook.com",
                         reporter=RECEIVERS[0] if one_reporter else reporter)

    def gws(self, when=None, scale=1.0, dkim="own", spf_broken_from=None):
        """dkim: own, gappssmtp (never set up, passes on SPF alone), broken."""
        d, rng = self.domain, self.rng
        self.truth["ip:209.85.220.0/24"] = "real"
        for i, day in self.each(when):
            for reporter in rng.sample(RECEIVERS, 3):
                sig = {
                    "own": DkimAuth(d, "google", "pass"),
                    "gappssmtp": DkimAuth(d.replace(".", "-") + ".20230601.gappssmtp.com", "20230601", "pass"),
                    "broken": DkimAuth(d, "google", "fail"),
                }[dkim]
                spf_ok = spf_broken_from is None or i < spf_broken_from
                self.row(day, f"209.85.220.{rng.randint(41, 73)}", self._n(6, 30, scale), d, dkim=[sig],
                         spf=[SpfAuth(d, "mfrom", "pass" if spf_ok else "permerror")], dk=dkim == "own", sp=spf_ok,
                         ptr="mail-sor-f41.google.com", reporter=reporter)

    def esp(self, service, mode: Callable[[int], str] | str = "aligned", when=None, lo=15, hi=60, label="real",
            header_from=None, spf_broken_from=None, net=None):
        """mode: aligned (own DKIM), unaligned (the service's own name only),
        broken (own DKIM fails), envelope (own bounce domain and own DKIM)."""
        rng = self.rng
        pattern, ptr, bounce, signer = ESPS[service]
        hfrom = header_from or self.domain
        self.truth["ip:" + (net or ESP_NETS[service])] = label
        for i, day in self.each(when):
            m = mode(i) if callable(mode) else mode
            n, k = rng.randint(1, 30), rng.randint(1000, 9999)
            ip = pattern.format(a=rng.randint(1, 250), b=rng.randint(2, 250), c=rng.randint(128, 131))
            if net:
                ip = net.rsplit(".", 2)[0] + f".{rng.randint(1, 120)}.{rng.randint(2, 250)}"
            host = ptr.format(n=n, m=k) if ptr else None
            env = bounce.format(n=n)
            spf_result = "pass" if spf_broken_from is None or i < spf_broken_from else "permerror"
            if m == "aligned":
                dkim, spf, dk, sp = [DkimAuth(hfrom, "k1", "pass")], [SpfAuth(env, "mfrom", "pass")], True, False
            elif m == "envelope":
                env = "bounce." + hfrom
                dkim, spf = [DkimAuth(hfrom, "k1", "pass")], [SpfAuth(env, "mfrom", spf_result)]
                dk, sp = True, spf_result == "pass"
            elif m == "broken":
                dkim, spf, dk, sp = [DkimAuth(hfrom, "k1", "fail")], [SpfAuth(env, "mfrom", "pass")], False, False
            else:
                dkim, spf, dk, sp = [DkimAuth(signer, "s1", "pass")], [SpfAuth(env, "mfrom", "pass")], False, False
            self.row(day, ip, rng.randint(lo, hi), env, dkim=dkim, spf=spf, dk=dk, sp=sp, ptr=host, header_from=hfrom)

    def own_server(self, ip, mode="listed", ptr="own", when=None, lo=2, hi=9, spf_broken_from=None, env=None):
        """mode: listed (in SPF, no DKIM), unlisted (not in SPF, no DKIM).
        ptr: own (a name in the domain), rented (a host of a web host), none."""
        d, rng = self.domain, self.rng
        self.truth[f"ip:{ip}"] = "real"
        host = {"own": f"web01.{d}", "rented": f"static.{'.'.join(reversed(ip.split('.')))}.clients.your-server.de",
                "none": None}[ptr]
        for i, day in self.each(when):
            ok = mode == "listed" and (spf_broken_from is None or i < spf_broken_from)
            result = "pass" if ok else ("permerror" if mode == "listed" else "softfail")
            bounce = env(i) if callable(env) else (env or d)
            self.row(day, ip, rng.randint(lo, hi), bounce, spf=[SpfAuth(bounce, "mfrom", result)], sp=ok, ptr=host,
                     reporter=rng.choice(RECEIVERS[:2]))

    # Mail passed on by others

    def gmail_forwards(self, when=None, rows=3, signed="own"):
        """Mail forwarded from Gmail to other mailboxes. signed: own, none,
        gappssmtp (Google's default signature), broken. Only own passes."""
        d, rng = self.domain, self.rng
        self.truth["ip:209.85.208.0/22"] = "forwarded"
        for _, day in self.each(when):
            for _ in range(rows):
                dkim = {
                    "own": [DkimAuth(d, "selector1", "pass")],
                    "none": [],
                    "gappssmtp": [DkimAuth(d.replace(".", "-") + ".20230601.gappssmtp.com", "20230601", "pass")],
                    "broken": [DkimAuth(d, "google", "fail")],
                }[signed]
                self.row(day, f"209.85.{rng.randint(208, 211)}.{rng.randint(2, 250)}", rng.randint(1, 3), d, dkim=dkim,
                         spf=[SpfAuth(d, "mfrom", "softfail")], dk=signed == "own", ptr="mail-lj1-f182.google.com",
                         reporter="Outlook.com")

    def outlook_forwards(self, when=None, rows=3, broken_share=0.1):
        """Mailboxes at Microsoft forwarding elsewhere; some copies arrive with the signature broken."""
        d, rng = self.domain, self.rng
        self.truth["ip:40.92.0.0/16"] = "forwarded"
        for _, day in self.each(when):
            for _ in range(rows):
                ok = rng.random() >= broken_share
                self.row(day, f"40.92.{rng.randint(1, 90)}.{rng.randint(2, 250)}", rng.randint(1, 3), d,
                         dkim=[DkimAuth(d, "selector1", "pass" if ok else "fail")], spf=[SpfAuth(d, "mfrom", "fail")], dk=ok,
                         ptr="mail-db8eur05olkn2030.outbound.protection.outlook.com", reporter=rng.choice(("google.com", "Yahoo")))

    def alumni(self, when=None, rows=4, broken_share=0.1, unsigned_share=0.0):
        """A university forwarding its alumni addresses, without rewriting the envelope."""
        d, rng = self.domain, self.rng
        self.truth["ip:130.89.0.0/16"] = "forwarded"
        for _, day in self.each(when):
            for _ in range(rows):
                roll = rng.random()
                if roll < unsigned_share:
                    dkim, dk = [], False
                elif roll < unsigned_share + broken_share:
                    dkim, dk = [DkimAuth(d, "selector1", "fail")], False
                else:
                    dkim, dk = [DkimAuth(d, "selector1", "pass")], True
                self.row(day, f"130.89.{rng.randint(1, 20)}.{rng.randint(2, 250)}", rng.randint(1, 3), d, dkim=dkim,
                         spf=[SpfAuth(d, "mfrom", "fail")], dk=dk, ptr=f"mx{rng.randint(1, 4)}.alumni.utwente.nl",
                         reporter=rng.choice(("google.com", "Outlook.com")))

    def google_groups(self, when=None, rows=3, rewrites=False, reason_share=0.5):
        """A list that changes the message. With `rewrites` the From is the
        group's, so nothing shows up in this domain's reports."""
        d, rng = self.domain, self.rng
        self.truth["ip:209.85.160.0/21"] = "forwarded"
        if rewrites:
            return
        for _, day in self.each(when):
            for _ in range(rows):
                reporter = rng.choice(RECEIVERS)
                reasons = ()
                if rng.random() < reason_share:
                    reasons = ("local_policy",) if reporter == "google.com" else ("mailing_list",)
                self.row(day, f"209.85.{rng.randint(160, 167)}.{rng.randint(2, 250)}", rng.randint(1, 4),
                         "staff+bncbc4x@googlegroups.com", dkim=[DkimAuth(d, "selector1", "fail"), DkimAuth("googlegroups.com", "20230601", "pass")],
                         spf=[SpfAuth("googlegroups.com", "mfrom", "pass")], ptr="mail-qt1-f199.google.com",
                         reporter=reporter, reasons=reasons)

    # Forgers

    def botnet(self, when, n=9, own_choice=0.5, reasons=None, ptr=None):
        """Scattered addresses, each seen once. `reasons(reporter)` lets an odd
        receiver add its own. `ptr`: reverse names with {n}, for home lines of one provider."""
        d, rng = self.domain, self.rng
        for net in BOTNET_NETS:
            self.truth["ip:" + net] = "forged"
        for _, day in self.each(when):
            for _ in range(n):
                ip = f"{rng.choice((45, 103, 193, 201))}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
                reporter = rng.choice(RECEIVERS)
                why = reasons(reporter) if reasons else ()
                disposition = None
                if self.policy == "none" and not why:
                    disposition = rng.choice(("quarantine", "reject")) if rng.random() < own_choice else "none"
                elif why:
                    disposition = "none"
                self.row(day, ip, rng.randint(3, 30), rng.choice((d, "info-secure.example")),
                         spf=[SpfAuth("info-secure.example", "mfrom", rng.choice(("fail", "none")))], reporter=reporter,
                         reasons=why, disposition=disposition, ptr=ptr.format(n=rng.randint(1, 9999)) if ptr else None)

    def trickle(self, when, signed=False):
        """One forged message from one new network, now and then. `signed`:
        it passes SPF for the forger's own domain."""
        d, rng = self.domain, self.rng
        self.truth["ip:176.0.0.0/8"] = "forged"
        for i, day in self.each(when):
            name = f"mail.shop-{i:03d}.example"
            spf = [SpfAuth(name, "mfrom", "pass")] if signed else [SpfAuth(d, "mfrom", "fail")]
            self.row(day, f"176.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}", rng.randint(1, 2),
                     f"info@{name}" if signed else d, spf=spf, reporter=rng.choice(RECEIVERS))

    def patient_forger(self, ip="91.218.114.37", when=None, lo=2, hi=5, reason_share=0.0):
        """One address, the customer's bounce domain, a few a day, never
        blocked. `reason_share` of the rows carry the receiver's local_policy."""
        d, rng = self.domain, self.rng
        self.truth[f"ip:{ip}"] = "forged"
        for _, day in self.each(when):
            reasons = ("local_policy",) if rng.random() < reason_share else ()
            self.row(day, ip, rng.randint(lo, hi), d, spf=[SpfAuth(d, "mfrom", "softfail")],
                     reporter=rng.choice(RECEIVERS[:2]), reasons=reasons,
                     disposition=None if self.policy != "none" and not reasons else "none")

    def esp_forger(self, when=None, lo=3, hi=12):
        """Somebody else's SendGrid account."""
        self.esp("sendgrid", "unaligned", when, lo, hi, label="forged", net="167.89.0.0/17")

    def own_domain_forger(self, when=None, rotate=False):
        """A rented server passing SPF for the forger's own domain: one fixed domain, or a new one each day."""
        d, rng = self.domain, self.rng
        self.truth["ip:91.92.240.0/22"] = "forged"
        for i, day in self.each(when):
            name = f"mx.post-{i:03d}-delivery.example" if rotate else "mailer.cheap-vps.example"
            self.row(day, f"91.92.{rng.randint(240, 243)}.{rng.randint(2, 250)}", rng.randint(2, 6), f"bounce@{name}",
                     spf=[SpfAuth(name, "mfrom", "pass")], reporter=rng.choice(RECEIVERS),
                     disposition=None if self.policy != "none" else "none")

    # Murphy

    def drop_days(self, first: int, last: int):
        gone = set(self.days[first : last + 1])
        self.records = [r for r in self.records if r.day not in gone]

    def duplicate(self):
        self.records = [r for r in self.records for _ in (0, 1)]

    def strip_ptr(self):
        """Reports carry no reverse names; this is a domain where none was looked up."""
        from dataclasses import replace
        self.records = [replace(r, ptr=None) for r in self.records]


def _bursts(*starts: int, length: int = 2):
    days = {s + k for s in starts for k in range(length)}
    return lambda i: i in days


def _from(day: int, every: int = 1):
    return lambda i: i >= day and (i - day) % every == 0


def _weekly(weekday: int = 3):
    return lambda i: i % 7 == weekday


SCENARIOS: dict[str, dict] = {}


def scenario(about: str, days: int = 150, start_policy: str = "none", **expect):
    """expect: reach (the policy the domain should end at), back (a step back is due)."""
    def register(fn):
        name = fn.__name__
        def build() -> dict:
            seed = len(name) * 7919 + sum(map(ord, name))
            b = fn(Build(name.replace("_", "-") + ".example", seed, days, start_policy))
            return {b.domain: b.entry()}
        SCENARIOS[name] = {"about": about, "expect": expect, "build": build}
        return fn
    return register


def _clean_parts(b):
    b.m365()
    b.esp("mailchimp", "aligned", _weekly())
    b.gmail_forwards(lambda i: i % 4 == 0)
    b.botnet(_bursts(11, 40, 90), n=9)


@scenario("Everything set up right, forgers now and then.", reach="reject")
def clean(b):
    _clean_parts(b)
    return b


@scenario("The same without reverse names.", reach="reject")
def clean_no_ptr(b):
    _clean_parts(b)
    b.strip_ptr()
    return b


@scenario("SendGrid not aligned until day 50, then fixed.", reach="reject")
def esp_fixed(b):
    b.m365()
    b.esp("sendgrid", lambda i: "unaligned" if i < 50 else "aligned")
    b.botnet(_bursts(30), n=6)
    return b


@scenario("The same without reverse names.", reach="reject")
def esp_fixed_no_ptr(b):
    esp_fixed(b)
    b.strip_ptr()
    return b


@scenario("Monthly invoice run from an own server nobody listed, first seen on day 20, at quarantine. No name, no DKIM.", reach="quarantine")
def forgotten_server(b):
    b.m365()
    b.botnet(_bursts(8, 60, 100), n=8)
    b.own_server("5.44.201.17", "unlisted", "none", _from(20, 30), 80, 140)
    return b


@scenario("The same server with a rented host's reverse name.", reach="quarantine")
def forgotten_server_rented(b):
    b.m365()
    b.botnet(_bursts(8, 60, 100), n=8)
    b.own_server("5.44.201.17", "unlisted", "rented", _from(20, 30), 80, 140)
    return b


@scenario("The same server named in the customer's domain.", reach="none", back=True, backs=1)
def forgotten_server_named(b):
    b.m365()
    b.botnet(_bursts(8, 60, 100), n=8)
    b.own_server("5.44.201.17", "unlisted", "own", _from(20, 30), 80, 140)
    return b


@scenario("Quarterly run through Exact, never aligned: days 15, 107, 199.", days=215, reach="none")
def quarterly_sender(b):
    b.m365()
    b.esp("exact", "unaligned", lambda i: i in (15, 107, 199), 150, 300)
    return b


@scenario("Quarterly run through an aligned service.", days=215, reach="reject")
def quarterly_sender_aligned(b):
    b.m365()
    b.esp("exact", "aligned", lambda i: i in (15, 107, 199), 150, 300)
    return b


@scenario("A new service (Zendesk, not aligned) starts on day 20, at quarantine.", reach="quarantine", back=False)
def new_saas_after_quarantine(b):
    b.m365()
    b.esp("mailchimp", "envelope", _weekly())
    b.esp("zendesk", "unaligned", _from(20), 5, 20)
    return b


@scenario("Daily Mailchimp mail; its DKIM key breaks on day 22, at quarantine.", back=True)
def dkim_breaks_at_quarantine(b):
    b.m365()
    b.esp("mailchimp", lambda i: "aligned" if i < 22 else "broken")
    return b


@scenario("Daily Mailchimp mail; its DKIM key breaks on day 50, at reject.", back=True)
def dkim_breaks_at_reject(b):
    b.m365()
    b.esp("mailchimp", lambda i: "aligned" if i < 50 else "broken")
    return b


@scenario("Weekly newsletter of 400-600; its DKIM key breaks on day 50.", back=True)
def dkim_breaks_weekly(b):
    b.m365()
    b.esp("mailchimp", lambda i: "aligned" if i < 50 else "broken", _weekly(), 400, 600)
    return b


@scenario("At reject for 80 days; then 6% of the Microsoft 365 mail starts to fail.", back=True)
def partial_break_late(b):
    b.m365(failing_from=110)
    return b


@scenario("Microsoft 365 customer; mailboxes at Microsoft forward elsewhere and one in ten copies arrives broken.", reach="quarantine", back=False)
def m365_forwarding_breaks_dkim(b):
    b.m365()
    b.outlook_forwards()
    return b


@scenario("SPF passes 10 lookups from day 40: every SPF check errors, DKIM is fine.", reach="reject", back=False)
def spf_lookups(b):
    d, rng = b.domain, b.rng
    b.truth["ip:40.107.0.0/16"] = "real"
    for i, day in b.each():
        ok = i < 40
        for reporter in rng.sample(RECEIVERS, 3):
            b.row(day, f"40.107.{rng.randint(1, 6)}.{rng.randint(40, 90)}", rng.randint(8, 40), d,
                  dkim=[DkimAuth(d, "selector1", "pass")], spf=[SpfAuth(d, "mfrom", "pass" if ok else "permerror")],
                  dk=True, sp=ok, ptr="mail-am6eur05on2040.outbound.protection.outlook.com", reporter=reporter)
    b.esp("mailchimp", "envelope", _weekly(), spf_broken_from=40)
    return b


@scenario("The same, with an own server that passes on SPF alone.", reach="none", back=True)
def spf_lookups_spf_only_sender(b):
    spf_lookups(b)
    b.own_server("5.44.201.18", "listed", "own", spf_broken_from=40)
    return b


@scenario("Gmail forwards, a university's alumni forwarder, a Google Group that changes mail.", reach="quarantine", back=False)
def heavy_forwarding(b):
    b.m365()
    b.gmail_forwards()
    b.alumni()
    b.google_groups(lambda i: i % 2 == 0)
    return b


@scenario("The same; the group rewrites From, so it is not in the reports.", reach="reject", back=False)
def heavy_forwarding_rewriting_list(b):
    b.m365()
    b.gmail_forwards()
    b.alumni(broken_share=0.0)
    b.google_groups(rewrites=True)
    return b


@scenario("Alumni forwarder where a third of the mail has no DKIM (sent by an SPF-only server).", reach="quarantine")
def forwarding_unsigned(b):
    b.m365()
    b.own_server("5.44.201.19", "listed", "own")
    b.alumni(unsigned_share=0.33)
    return b


@scenario("Botnet bursts, five times, 40 addresses a day.", reach="reject")
def botnet_bursts(b):
    b.m365()
    b.esp("mailchimp", "aligned", _weekly())
    b.botnet(_bursts(5, 30, 55, 80, 120, length=3), n=40)
    return b


@scenario("The same without receivers blocking by themselves.", reach="reject")
def botnet_bursts_not_blocked(b):
    b.m365()
    b.esp("mailchimp", "aligned", _weekly())
    b.botnet(_bursts(5, 30, 55, 80, 120, length=3), n=40, own_choice=0.0)
    return b


@scenario("Bursts every 20 days from infected home lines of one provider (Ziggo), with reverse names.", reach="reject")
def botnet_home_lines(b):
    b.m365()
    b.esp("mailchimp", "aligned", _weekly())
    b.botnet(_bursts(5, 25, 45, 65, 85, 105, 125, length=3), n=20, ptr="{n}-dynamic.cable.dynamic.v4.ziggo.nl")
    return b


@scenario("A forger who looks like a forgotten server: one address, the customer's bounce domain, 2-5 a day.", reach="reject")
def patient_forger(b):
    b.m365()
    b.patient_forger()
    return b


@scenario("The same forger; the receiver lets most of it through and reports local_policy.", reach="reject")
def patient_forger_local_policy(b):
    b.m365()
    b.patient_forger(reason_share=0.7)
    return b


@scenario("A forger with their own SendGrid account; the customer does not use SendGrid.", reach="reject")
def esp_forger(b):
    b.m365()
    b.esp_forger()
    return b


@scenario("The customer uses SendGrid, aligned; a forger sends a few through another account every 10 days.", reach="reject")
def esp_forger_trickle(b):
    b.m365()
    b.esp("sendgrid", "aligned")
    b.esp_forger(lambda i: i % 10 == 3, 1, 3)
    return b


@scenario("A forger keeps the domain unexplained: a rented server passing SPF for its own domain, daily.", reach="reject")
def flood_one_domain(b):
    b.m365()
    b.own_domain_forger()
    return b


@scenario("The same with a new domain every day.", reach="reject")
def flood_rotating_domains(b):
    b.m365()
    b.own_domain_forger(rotate=True)
    return b


@scenario("Parked domain: only forgeries.", reach="reject")
def parked(b):
    b.botnet(lambda i: i % 3 == 0, n=4)
    return b


@scenario("Newsletters from news. and shop mail from shop., both aligned to the subdomain.", reach="reject")
def subdomain_senders(b):
    b.m365()
    b.esp("mailchimp", "aligned", _weekly(), header_from="news." + b.domain)
    b.esp("sendgrid", "envelope", header_from="shop." + b.domain)
    b.botnet(_bursts(20, 70), n=6)
    return b


@scenario("A subdomain sender (news. through Mailchimp) that is not aligned.", reach="none")
def subdomain_sender_unaligned(b):
    b.m365()
    b.esp("mailchimp", "unaligned", _weekly(), header_from="news." + b.domain)
    return b


@scenario("Already at reject; Mailchimp's DKIM key breaks on day 60.", start_policy="reject", back=True)
def at_reject_sender_fails(b):
    b.m365()
    b.esp("mailchimp", lambda i: "aligned" if i < 60 else "broken")
    return b


@scenario("Google Workspace that never set up DKIM: passes on SPF alone, forwarded copies fail.", reach="quarantine", back=False)
def gws_no_dkim(b):
    b.gws(dkim="gappssmtp")
    b.gmail_forwards(signed="gappssmtp", rows=2)
    return b


@scenario("Google Workspace whose DKIM key is wrong in DNS: signature fails, SPF passes.", reach="quarantine", back=False)
def gws_broken_dkim(b):
    b.gws(dkim="broken")
    b.gmail_forwards(signed="broken", rows=2)
    return b


@scenario("No reports at all on days 18-24.", reach="reject")
def missing_week(b):
    _clean_parts(b)
    b.drop_days(18, 24)
    return b


@scenario("No reports on days 40-46, after the steps.", reach="reject", back=False)
def missing_week_late(b):
    _clean_parts(b)
    b.drop_days(40, 46)
    return b


def _odd(reporter):
    if reporter == "Yahoo":
        return ("local_policy",)
    if reporter == "Enterprise Outlook":
        return ("sampled_out",)
    return ()


@scenario("At quarantine; two receivers report forgeries as let through (local_policy, sampled_out).", start_policy="quarantine", reach="reject")
def odd_receiver(b):
    b.m365()
    b.esp("mailchimp", "aligned", _weekly())
    b.botnet(_bursts(10, 35, 60, 85, 110, length=3), n=12, reasons=_odd)
    return b


@scenario("The same from none.", reach="reject")
def odd_receiver_from_none(b):
    b.m365()
    b.esp("mailchimp", "aligned", _weekly())
    b.botnet(_bursts(10, 35, 60, 85, 110, length=3), n=12, reasons=_odd)
    return b


@scenario("Every report row twice.", reach="reject")
def duplicates(b):
    _clean_parts(b)
    b.duplicate()
    return b


@scenario("Five messages a week.", reach="reject")
def low_volume(b):
    d, rng = b.domain, b.rng
    b.truth["ip:40.107.0.0/16"] = "real"
    for i, day in b.each(lambda i: i % 7 < 5):
        b.row(day, f"40.107.{rng.randint(1, 6)}.{rng.randint(40, 90)}", 1, d, dkim=[DkimAuth(d, "selector1", "pass")],
              spf=[SpfAuth(d, "mfrom", "pass")], dk=True, sp=True,
              ptr="mail-am6eur05on2040.outbound.protection.outlook.com", reporter=RECEIVERS[i % 2])
    return b


@scenario("Five messages a week and one botnet burst.", reach="reject")
def low_volume_with_forgery(b):
    low_volume(b)
    b.botnet(_bursts(30), n=6)
    return b


# Findings from replays of real reports


@scenario("A server with a reverse name mails 13 with the customer's bounce address on day 5 and returns on day 100, one a day.", days=170, reach="none")
def returning_server(b):
    b.m365()
    b.own_server("5.44.201.30", "unlisted", "rented", lambda i: i == 5, 13, 13)
    b.own_server("5.44.201.30", "unlisted", "rented", _from(100), 1, 1)
    return b


@scenario("The same; on day 5 it used a bounce address elsewhere, so nothing held the steps.", days=170, back=True, max_real_hit=10)
def returning_server_other_bounce(b):
    b.m365()
    b.own_server("5.44.201.30", "unlisted", "rented", lambda i: i == 5, 3, 3, env="hosting-bounces.example")
    b.own_server("5.44.201.30", "unlisted", "rented", _from(100), 1, 1)
    return b


@scenario("One forged message from a new network every 12 days.", days=200, reach="reject", back=False)
def trickle_forgeries(b):
    b.m365()
    b.trickle(lambda i: i % 12 == 4)
    return b


@scenario("The same; each passes SPF for a domain of the forger.", days=200, reach="reject", back=False)
def trickle_forgeries_signed(b):
    b.m365()
    b.trickle(lambda i: i % 12 == 4, signed=True)
    return b


@scenario("The same at reject from the start: no notice per forgery.", days=200, start_policy="reject", back=False, notices=0)
def trickle_forgeries_at_reject(b):
    b.m365()
    b.trickle(lambda i: i % 12 == 4)
    return b


@scenario("Real senders as small as a forgery: an own server named in the domain, one that passes SPF but is not aligned, one that mails twice a week.", days=120)
def tiny_real_senders(b):
    d, rng = b.domain, b.rng
    b.m365()
    b.own_server("5.44.201.40", "unlisted", "own", lambda i: i in (20, 70), 1, 2)
    b.own_server("5.44.201.41", "unlisted", "none", lambda i: i % 7 in (1, 4), 1, 1)
    b.truth["ip:5.44.201.42"] = "real"
    for i, day in b.each(lambda i: i in (30, 80)):
        b.row(day, "5.44.201.42", 1, "bounces." + d, spf=[SpfAuth("bounces." + d, "mfrom", "pass")])
    return b


@scenario("Microsoft 365 mail fails 3% on every fifth day, from the start.", days=200, reach="none", back=False, loss=True)
def residual_rate(b):
    b.m365(failing_when=lambda i: i % 5 == 0, failing_share=0.15)
    return b


@scenario("At quarantine from the start with the same 3%; from day 120 a third fails.", days=200, start_policy="quarantine", back=True, backs=1)
def residual_then_break(b):
    b.m365(failing_when=lambda i: i % 5 == 0 or i >= 120, failing_share=lambda i: 0.33 if i >= 120 else 0.15)
    return b


@scenario("At reject; from day 60 3% of the Microsoft 365 mail fails.", days=200, back=True, rungs=1, backs=2)
def low_rate_rise(b):
    b.m365(failing_from=60, failing_share=0.03)
    return b


@scenario("At reject set elsewhere; an own server named in the domain never passes.", start_policy="reject", back=False, attention="own-server-rejected")
def own_server_rejected_elsewhere(b):
    b.m365()
    b.own_server("5.44.201.50", "unlisted", "own")
    return b


@scenario("Mailchimp with a bounce address in a subdomain: SPF passes but the record asks for strict alignment, and the DKIM signature fails.",
          reach="none", fix="DKIM signature", fix_not="to SPF")
def spf_pass_not_aligned(b):
    d, rng = b.domain, b.rng
    b.aspf = "s"
    b.m365()
    b.truth["ip:198.2.128.0/22"] = "real"
    for i, day in b.each():
        env = "bounce." + d
        b.row(day, f"198.2.{rng.randint(128, 131)}.{rng.randint(2, 250)}", rng.randint(15, 60), env,
              dkim=[DkimAuth(d, "k1", "fail")], spf=[SpfAuth(env, "mfrom", "pass")],
              ptr=f"mail{rng.randint(1, 30)}.atl91.mcsv.net")
    return b


@scenario("Two messages a week, all reported by one receiver.", reach="none")
def one_receiver(b):
    d, rng = b.domain, b.rng
    b.truth["ip:40.107.0.0/16"] = "real"
    for i, day in b.each(lambda i: i % 7 in (1, 4)):
        b.row(day, f"40.107.{rng.randint(1, 6)}.{rng.randint(40, 90)}", 1, d, dkim=[DkimAuth(d, "selector1", "pass")],
              spf=[SpfAuth(d, "mfrom", "pass")], dk=True, sp=True,
              ptr="mail-am6eur05on2040.outbound.protection.outlook.com", reporter=RECEIVERS[0])
    return b


@scenario("sp=none: a subdomain sender that is not aligned is not hit by p=.", reach="reject", back=False)
def subdomain_sp_none(b):
    b.sp = "none"
    b.m365()
    b.esp("mailchimp", "unaligned", _weekly(), header_from="news." + b.domain)
    return b


@scenario("Half the rows carry no DKIM result at all; they pass on SPF.", reach="reject", back=False)
def no_dkim_results(b):
    d, rng = b.domain, b.rng
    b.m365()
    b.truth["ip:40.107.0.0/16"] = "real"
    for i, day in b.each():
        for _ in range(3):
            b.row(day, f"40.107.{rng.randint(1, 6)}.{rng.randint(40, 90)}", rng.randint(8, 40), d,
                  spf=[SpfAuth(d, "mfrom", "pass")], sp=True, ptr="mail-am6eur05on2040.outbound.protection.outlook.com")
    return b


@scenario("Forwarders and a list as in heavy_forwarding; no receiver gives a reason.", reach="quarantine", back=False)
def forwarding_no_reasons(b):
    b.m365()
    b.gmail_forwards()
    b.alumni()
    b.outlook_forwards()
    b.google_groups(lambda i: i % 2 == 0, reason_share=0.0)
    return b


@scenario("Several signatures per row: the customer's and the service's, and a second one of the customer's that fails.", reach="reject", back=False)
def many_signatures(b):
    d, rng = b.domain, b.rng
    b.m365()
    b.truth["ip:149.72.0.0/16"] = "real"
    for i, day in b.each():
        b.row(day, f"149.72.{rng.randint(1, 250)}.{rng.randint(2, 250)}", rng.randint(15, 60), "em123.sendgrid.net",
              dkim=[DkimAuth("sendgrid.net", "smtpapi", "pass"), DkimAuth(d, "s1", "pass"), DkimAuth(d, "old", "fail")],
              spf=[SpfAuth("em123.sendgrid.net", "mfrom", "pass")], dk=True,
              ptr=f"o{rng.randint(1, 30)}.ptr{rng.randint(1000, 9999)}.sendgrid.net")
    return b


@scenario("A small Microsoft 365 customer whose SPF passes but is not aligned: all mail passes on DKIM alone, a few from many addresses.", reach="reject", back=False)
def m365_small_dkim_only(b):
    b.aspf = "s"
    b.m365(scale=0.1, spf_aligned=False)
    return b


# A sender that starts after the engine's own step


@scenario("An own server named in the domain starts on day 70, after the steps: about 8 a day, never passing.",
          reach="none", back=True, backs=1, max_real_hit=40, attention="own-server-after-step")
def own_server_after_step(b):
    b.m365()
    b.own_server("5.44.201.60", "unlisted", "own", _from(70), 6, 10)
    return b


@scenario("The same with one receiver's reports only, as on a small domain.", reach="none", back=True, backs=1, max_real_hit=40)
def own_server_after_step_one_receiver(b):
    b.m365(one_reporter=True)
    b.own_server("5.44.201.60", "unlisted", "own", _from(90), 6, 10)
    return b


@scenario("An approved service (Zendesk, not aligned) starts on day 70, after the steps.", reach="none", back=True, backs=1, max_real_hit=60)
def approved_service_after_step(b):
    b.m365()
    b.esp("zendesk", "unaligned", _from(70), 5, 20)
    b.reviews["svc:zendesk/other"] = "approved"
    return b


@scenario("Junk from one unnamed address with the customer's bounce domain starts on day 70, after the steps.", reach="reject", back=False)
def junk_after_step(b):
    b.m365()
    b.patient_forger(when=_from(70), lo=6, hi=10)
    return b


@scenario("One stray message from an own server named in the domain on day 70, after the steps.", reach="reject", back=False)
def own_server_stray_after_step(b):
    b.m365()
    b.own_server("5.44.201.60", "unlisted", "own", lambda i: i == 70, 1, 1)
    return b


@scenario("One receiver reports 21 passing messages of two senders in 12 weeks.", days=120, reach="none")
def one_receiver_few_messages(b):
    d, rng = b.domain, b.rng
    b.truth["ip:40.107.0.0/16"] = "real"
    b.truth["ip:149.72.0.0/16"] = "real"
    for i, day in b.each(lambda i: i % 7 == 2 or i % 14 == 5):
        if i % 7 == 2:
            b.row(day, "40.107.3.52", 1, d, dkim=[DkimAuth(d, "selector1", "pass")], spf=[SpfAuth(d, "mfrom", "pass")],
                  dk=True, sp=True, ptr="mail-am6eur05on2040.outbound.protection.outlook.com", reporter=RECEIVERS[0])
        else:
            b.row(day, "149.72.14.20", 1, "em123.sendgrid.net", dkim=[DkimAuth(d, "s1", "pass")],
                  spf=[SpfAuth("em123.sendgrid.net", "mfrom", "pass")], dk=True, ptr="o1.ptr1234.sendgrid.net",
                  reporter=RECEIVERS[0])
    return b


@scenario("One receiver reports everything of a busy domain.", reach="reject", back=False)
def one_receiver_busy(b):
    b.m365(one_reporter=True)
    return b


def batch(count: int = 100, seed: int = 2026, days: int = 120) -> dict[str, dict]:
    """Small domains with random mixes, for numbers across many domains."""
    rng = random.Random(seed)
    out = {}
    for n in range(count):
        b = Build(f"klant{n:03d}-voorbeeld.nl", rng.randrange(10**9), days=days)
        scale = rng.choice((0.1, 0.2, 0.5, 1.0))
        if rng.random() < 0.7:
            b.m365(scale=scale, rows=rng.choice((1, 2, 3)))
        else:
            b.gws_dkim = rng.choices(("own", "gappssmtp", "broken"), (8, 1, 1))[0]
            b.gws(scale=scale, dkim=b.gws_dkim)
        for service in rng.sample(("sendgrid", "mailchimp", "ses", "hubspot", "zendesk"), rng.choice((0, 0, 1, 1, 2))):
            when = rng.choice((None, _weekly(rng.randrange(7)), lambda i: i % 3 == 0))
            kind = rng.choices(("aligned", "unaligned", "fixed", "breaks", "late"), (60, 12, 12, 8, 8))[0]
            switch = rng.randint(20, 90)
            if kind == "fixed":
                b.esp(service, lambda i, s=switch: "unaligned" if i < s else "aligned", when, 3, 25)
            elif kind == "breaks":
                b.esp(service, lambda i, s=switch: "aligned" if i < s else "broken", when, 3, 25)
            elif kind == "late":
                on = when or (lambda i: True)
                b.esp(service, "unaligned", lambda i, s=switch, on=on: i >= s and on(i), 3, 25)
            else:
                b.esp(service, kind, when, 3, 25)
        if rng.random() < 0.5:
            signed = "own" if "ip:40.107.0.0/16" in b.truth else {"own": "own", "gappssmtp": "gappssmtp", "broken": "broken"}[b.gws_dkim]
            b.gmail_forwards(lambda i, k=rng.choice((2, 4, 7)): i % k == 0, rows=rng.choice((1, 2, 3)), signed=signed)
        if rng.random() < 0.1:
            b.alumni(lambda i: i % 2 == 0, rows=2)
        if rng.random() < 0.12:
            b.google_groups(lambda i: i % 3 == 0, rows=2)
        roll = rng.random()
        server = f"5.44.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
        if roll < 0.15:
            b.own_server(server, "listed", rng.choice(("own", "rented", "none")), lambda i: i % 2 == 0)
        elif roll < 0.21:
            b.own_server(server, "unlisted", rng.choice(("own", "rented", "none")), lambda i: i % 9 == 0)
        elif roll < 0.26:
            b.own_server(server, "unlisted", rng.choice(("own", "rented", "none")), _from(rng.randint(30, 70), 30), 20, 60)
        if rng.random() < 0.6:
            starts = rng.sample(range(3, days - 3), rng.randint(1, 4))
            b.botnet(_bursts(*starts), n=rng.randint(3, 15), own_choice=rng.choice((0.0, 0.3, 0.5, 0.8)))
        if rng.random() < 0.05:
            b.patient_forger(when=_from(rng.randint(0, 60)))
        if rng.random() < 0.03:
            b.esp_forger(_from(rng.randint(0, 60), rng.choice((1, 5, 10))))
        if rng.random() < 0.3:
            b.strip_ptr()
        out[b.domain] = b.entry()
    return out


def flags(result: rp.DomainResult, expect: dict) -> list[str]:
    """What to look at by hand."""
    out = []
    if result.real_hit_known:
        out.append(f"a: {result.real_hit_known} messages of real senders the engine had seen were hit")
    if result.real_hit_new:
        out.append(f"a: {result.real_hit_new} messages of real senders first seen after the step were hit")
    if result.real_hit_start_policy:
        out.append(f"a: {result.real_hit_start_policy} real messages hit under the policy the domain started with")
    for w in result.wrong_verdicts:
        if w["truth"] == "real" and w["verdict"] == "forged":
            out.append(f"b: real called forged: {w['sender']}, up to {w['max_messages']} messages on {w['days']} days")
        elif w["truth"] == "forged" and w["verdict"] in ("yours", "misconfigured"):
            out.append(f"c: forged called {w['verdict']}: {w['sender']}, up to {w['max_messages']} messages on {w['days']} days")
        else:
            out.append(f"x: {w['truth']} called {w['verdict']}: {w['sender']}, up to {w['max_messages']} messages on {w['days']} days")
    order = ("none", "quarantine", "reject")
    want = expect.get("reach")
    if want and order.index(result.final_policy) < order.index(want):
        out.append(f"d: ended at {result.final_policy}, {want} was due")
    if want and order.index(result.final_policy) > order.index(want):
        out.append(f"d: ended at {result.final_policy}, past {want}")
    if result.real_hit_known and not result.step_backs:
        out.append("e: real senders the engine had seen were hit and no step back followed")
    if expect.get("back") is True and not result.step_backs:
        out.append("e: no step back")
    if expect.get("back") is False and result.step_backs:
        out.append(f"e: {len(result.step_backs)} step back(s) that were not due")
    for back in result.step_backs:
        if back.days_late is not None and back.days_late > 2:
            out.append(f"e: step back {back.days_late} days after the first real message was hit ({back.real_hit} hit)")
    if result.step_ups > 2 or (len(result.step_backs) > 1 and "backs" not in expect):
        out.append(f"f: {result.step_ups} step ups and {len(result.step_backs)} step backs")
    for key, n in result.verdict_changes.items():
        out.append(f"f: verdict of {key} changed {n} times")
    if "backs" in expect and len(result.step_backs) != expect["backs"]:
        out.append(f"f: {len(result.step_backs)} step backs, {expect['backs']} due")
    if "rungs" in expect:
        for back in result.step_backs:
            rungs = order.index(back.from_policy) - order.index(back.to_policy)
            if rungs > expect["rungs"]:
                out.append(f"f: step back of {rungs} rungs on {back.day}")
    if "max_real_hit" in expect and result.real_hit > expect["max_real_hit"]:
        out.append(f"a: {result.real_hit} real messages hit, at most {expect['max_real_hit']} expected")
    if "notices" in expect and len(result.new_sender_days) > expect["notices"]:
        out.append(f"g: {len(result.new_sender_days)} senders listed as new, on up to {max(result.new_sender_days.values())} days")
    if "attention" in expect and not any(expect["attention"] in key for key in result.attention_days):
        out.append(f"g: nothing in the attention list that matches {expect['attention']}")
    fixes = " ".join(result.fixes.values())
    if "fix" in expect and expect["fix"] not in fixes:
        out.append(f"h: no fix text says {expect['fix']!r}: {fixes!r}")
    if "fix_not" in expect and expect["fix_not"] in fixes:
        out.append(f"h: a fix text says {expect['fix_not']!r}: {fixes!r}")
    if expect.get("loss") and not result.expected_loss:
        out.append("h: no expected loss shown")
    return out


def run(names=None, options: rp.Options = rp.Options()) -> dict[str, rp.DomainResult]:
    results = {}
    for name, spec in SCENARIOS.items():
        if names and name not in names:
            continue
        (domain, entry), = spec["build"]().items()
        results[name] = rp.replay_domain(domain, entry, options)
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the made-up scenarios. Bug finding only, never a score.")
    parser.add_argument("--only", action="append")
    parser.add_argument("--json", dest="json_out")
    parser.add_argument("--shadow", action="store_true")
    parser.add_argument("--no-batch", action="store_true")
    parser.add_argument("--timeline", action="store_true", help="print every decision")
    parser.add_argument("--lag", type=int, default=rp.Options().lag_days, help="days before a report is seen")
    args = parser.parse_args(argv)
    options = rp.Options(apply=not args.shadow, lag_days=args.lag)

    results = run(args.only, options)
    print(rp.table(results))
    print()
    for name, result in results.items():
        found = flags(result, SCENARIOS[name]["expect"])
        if found or args.timeline:
            print(f"{name}: {SCENARIOS[name]['about']}")
        for line in found:
            print(f"  {line}")
        if args.timeline:
            for e in result.timeline:
                print(f"    {e.day} {e.action} -> {e.policy}: {' | '.join(e.reasons)}")
            for back in result.step_backs:
                print(f"    step back {back.day}: {back.real_hit} real hit, first on {back.first_real_hit}")
    out = {"scenarios": {name: rp.domain_to_dict(r) for name, r in results.items()},
           "scenario_totals": rp.totals(list(results.values()))}
    print()
    print("Scenarios together (not a score):")
    print(rp.summary(rp.ReplayResult(options, results)).split("\n\n", 1)[1])
    if not args.no_batch and not args.only:
        many = rp.replay(batch(), options)
        out["batch"] = rp.to_dict(many)
        print()
        print("Batch of 100 small domains (not a score):")
        print(rp.summary(many).split("\n\n", 1)[1])
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(out, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
