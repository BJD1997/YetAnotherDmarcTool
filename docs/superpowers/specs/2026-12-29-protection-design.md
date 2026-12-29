# Protection: from advice to action

Branch `feat/protection`, from `v0.4.0-beta` after beta10. Not assigned to a release yet.

## What it does

For each domain YADT names every sender, gives each one a verdict, tries stricter policies on past reports, and proposes the next DMARC record. When DNS changes are switched on for the customer, it publishes the record itself and puts the old one back if a known real sender starts to fail. A strict policy somebody else set is never changed automatically.

The claim is "no known real sender blocked". Aggregate reports can't prove a sender is legitimate or show one that hasn't mailed yet, so never "no mail lost".

## Rules that hold everywhere

- DNS changes are off by default, per organization. Only the operator (platform admin, or MSP staff with the admin role) turns them on. Without it the engine runs in shadow: it records what it would do.
- Never step up a domain that has an unexplained sender.
- Strict means quarantine or reject. Reject is only proposed when no forwarded stream shows mailing-list use (see the RFC 9989 note in `protection/ladder.py`).
- No paid services, no outbound calls besides DNS. The name map ships inside the install.
- A DNS write is verified by reading the record back from the zone's authoritative servers. A failed write or read-back changes nothing and raises a notification.
- MSP mode (roles, visits, approval, audit log) is used as is.

## Parts

### 1. Engine: `backend/app/services/protection/` (pure, no DB, no network)

Types are in `types.py`. The modules:

| Module | What it does |
|---|---|
| `sender_map.py` | `lookup(base_domain) -> (name, kind) \| None`; parsedmarc's `base_reverse_dns_map.csv` plus `data/extra_senders.csv` (ours, wins on conflict) |
| `naming.py` | `name_sender(record, own_domain) -> SenderName`: key, name, kind |
| `streams.py` | `build_streams(domain, records, keep, first_seen)`: one stream per sender, scattered one-off senders pooled |
| `verdict.py` | `judge(stream, reviews, known) -> Judgement` |
| `simulate.py` | `simulate(judged, policy) -> Simulation` |
| `ladder.py` | `decide(current_policy, judged, today, policy_since, known, last_step_back, ...) -> Decision` |
| `watch.py` | `failing_known(...)`, `should_step_back_for_keys(known, records_after, stepped_on, baseline, origin_policy)` |
| `memory.py` | what is remembered of a domain beyond the window; a plain dict |
| `engine.py` | `analyse(domain, records, reviews, today, current_policy, policy_since, memory=...) -> Analysis`; `to_dict` |

`reviews` maps a sender key to the operator's word: approved is always `yours` or `misconfigured`, blocked is always `forged`.

**Naming.** In order: a forward-confirmed PTR, the domain SPF passed for, a passing DKIM signature of a domain other than the customer's own. Each is reduced to its base domain and looked up in the map. A known service is `svc:<name>`, an unknown domain its base domain, a rented server its full host name, and without any of them the key is the IP network (`ip:a.b.c.0/24`, `/48` for IPv6).

**Split of a service.** Mail of a sending service that shows nothing of the customer (no DMARC pass, no signature of the customer's domain, no bounce address in it) gets the key `svc:<name>/other` and the name "<name> (not set up for <domain>)". It may be somebody else's account at that service, so it is judged and reviewed apart. Blocking the service blocks this part too.

**Pool.** A network without a name, seen on one day or two in a row, with nothing passing for anybody, is a fragment. Fragments that come at least three networks at a time are one stream, `pool:unnamed`, judged together (normally forged). A reviewed sender, a network seen before, and a run of 50 or more messages under the customer's bounce address stay their own stream. The pool can be blocked, not approved.

**Verdicts.** Evidence, not a single rule:
- *yours*: nearly all of the stream passes DMARC.
- *forwarded*: the customer's own DKIM signature is present (passing while SPF fails, or failing only at receivers that report `mailing_list`), the receiver gave `forwarded`, `mailing_list` or `trusted_forwarder` as its reason, or the sender is a mailbox provider, ISP or school passing mail on in small numbers from many addresses.
- *misconfigured*: a real service authenticated the mail as itself but nothing aligns with the customer's domain; or the envelope sender is in the customer's domain and SPF fails; or the operator approved it. Comes with a one-sentence fix. For `svc:<name>/other` the fix starts with "If you send through <name>" until the operator approves it.
- *forged*: nothing passes for anybody, no confirmed reverse name or one of an access network, short bursts, receivers already block it where they decide themselves.
- *unexplained*: everything else. A sender seen on one day only stays unexplained unless the evidence above is strong.

**Simulation.** A message is hit by a policy when it fails DMARC and the receiver gave no override reason that would have spared it. Counted per day and per stream. `forwarded` hits are shown apart: they are real mail a strict policy costs, and they decide between quarantine and reject.

**Ladder.** `none → quarantine → reject`, one step at a time. A step up needs: no unexplained stream, zero messages of real senders hit in the simulation over the window, every misconfigured stream fixed, enough data (existing `READY_TO_ENFORCE_*` values), and the current policy held for 14 days.

**Ageing.**
- A real sender's old failures stop counting after a clean run: 14 days, mail on 3 of them, 10 messages; longer (1.5 times its longest pause between failures) for one that fails now and then.
- An unexplained sender not seen for 30 days no longer holds the step; one that came back before after a long pause holds longer.
- A sender that left the window unfixed still holds, up to 400 days after its last mail.
- After a step back: no new step until each sender that caused it has a clean run, or 90 days.

**Memory.** `analyse` returns a `memory` dict and takes it back on the next run: per sender first and last day, longest pause, last verdict, last day it was yours, since when it fails unfixed; per pooled network its first day; for the domain the policy, the policy before the first step up (`origin`) and the last step back with its causes. Senders are forgotten 400 days after their last mail. Without a memory the engine builds one from the records it is given.

**Step back.** Under a strict policy, a sender that was yours at some time and first seen more than 30 days ago fails when, over its latest days, at least 5 more of its messages fail than its share before would give, and that is at least 2% of its mail. Then `analyse` decides `step_back`, whoever set the policy. Mail the sender only passed on is left out.

**New senders.** A sender first seen under the current strict policy, failing and not forged, is listed in `new_senders`. It never gives a step back by itself, and stops further steps while unexplained.

**Watch.** The same test for the senders known at one step: failures since the step against the 30 days before it.

`tolerate_share` (name a small never-passing sender instead of waiting for it) exists in the ladder and is off; the app doesn't pass it.

### 2. In the app

- `organizations.dns_changes_enabled` (bool, default false), changed only by the operator.
- `domains.protection_mode`: off, shadow, live. Live needs the organization switch and the hosted record.
- `dns_connections` (per organization): provider, zone, encrypted credentials. Not needed for the hosted record.
- `policy_changes` (per domain): time, old record, new record, kind (step_up, step_back), mode (shadow, live), status (proposed, applied, verified, failed, rolled_back), reasons, who or what did it, and for a step up the senders that were known then.
- `protection_analyses` (per domain): the last analysis as the page shows it, plus the engine's `memory`. A page load uses it when it is younger than a day; the memory is used however old it is and is never sent to the browser. The first analysis of a domain reads 400 days of reports to build the memory, later ones the window.
- `protection_reviews` (per domain and sender key): approved or blocked, made on the protection page. They win over the older reviews by service label. An old approval of a service also counts for its `/other` part, until that part gets a review of its own.
- Routes under `/api/domains/{id}/protection`; listed in `msp_actions.py`.
- Page per domain: where the domain is, the next step and its record, the what-if per policy, the senders with verdicts, reasons and review buttons, new senders, the hosted record, the change history.

**The current policy** is the one in DNS. When DNS shows no record, the reports decide if one of the last 7 days has a report; when the lookup fails, the newest report decides. The answer says which (`policy_source`).

**The proposed record.** An existing record keeps every tag; only `p=` changes. A first record always has `rua=` to the domain's report destination; without one nothing is proposed ("Set a report address first"). A record with `pct=` is never copied to a hosted record: the page says to remove `pct=` first.

**Modes.**
- off: the analysis is shown; nothing is recorded.
- shadow: each decision is recorded as a proposal, with a notification. Nothing is written.
- live, with the switch on and the CNAME in place: a step up is published by the daily job, one step per 14 days.

**The daily job** (per domain in shadow or live): confirm a write that wasn't read back yet, check the CNAME (a live domain that lost it goes to shadow), watch, analyse, then propose or apply.

**Step back.** Two things can ask for one; whichever does first ends the run, and one open proposal per record is enough.
- The watch on YADT's own step: a sender known at the step fails.
- The analysis itself (see Step back above).

What happens then:
- The record in DNS is the one a step through YADT published, and the domain is live: the record from before YADT's first step that still holds is put back, automatically. Never further back than that.
- The same in shadow, or when the write is refused: a step back proposal.
- The strict policy was not set through YADT, or the record was changed elsewhere since: never written automatically. A step back proposal and a `protection_attention` notification; a person applies it.

**Who may do what.**
- Look: every user of the organization, and MSP staff on a visit.
- Mode shadow, reviews, recalculate, check the CNAME: organization admins and MSP engineers.
- Apply a proposal, step back by hand (one step), DNS connections: organization admins and MSP admins, with the switch on and the CNAME in place.
- The switch itself: the operator only.

**Notifications.** `protection_proposal` (shadow: a step is proposed), `policy_changed`, `policy_stepped_back`, `protection_attention`: a write that failed, a lost CNAME, a step back that needs a person, and one per new sender ("<name> started mailing for <domain> after the policy became strict and <n> messages failed. Say whether it is yours."). Each is resolved when it no longer says something: the proposal is applied or replaced, the CNAME is back, the sender is reviewed or no longer listed.

### How a record is changed

First way: a hosted record. The customer publishes `_dmarc.customer.tld CNAME <id>._dmarc.<operator's zone>` once. YADT writes the TXT at the target in the operator's own zone (Cloudflare first, the token YADT already uses for report authorization records). No customer DNS credentials are stored, one integration covers every DNS host, and a step back is one TXT write with a 300 s TTL.

- `live` needs the CNAME verified: it resolves to the target and is the only record at `_dmarc.<domain>`.
- The target always holds exactly one TXT. Before the customer switches, it holds a copy of their current record.
- Turning protection off leaves the last record in place.
- `rua=` to another organizational domain still needs the report authorization record.

Second way, later: the customer's own DNS through `dns_connections`, only for providers whose tokens can be limited to one zone or record (Cloudflare, Azure DNS, Route 53).

### 3. Replay and scoring: `backend/tools/replay/`

Replays a dataset day by day: on each day the engine sees only reports up to that day and its own memory of the day before, decides, a step is applied the next day, and the decision is scored on the days after. Truth for scoring (which sender is real) comes from message trace and is held by a separate scoring agent together with the later weeks and held-back domains; building agents never read `~/yadt-protect-holdout/`.

Made-up scenarios (`tools/replay/scenarios.py`) exist to find bugs. Their results are never reported as a score.

`tools/page/` runs the same engine in a browser for the trial page; it keeps a memory per dataset between runs, like the app.

## Measures

- Share of report volume with the right sender and verdict; wrong names per 1,000 messages.
- Messages of known real senders the chosen policy would have hit. Target: zero.
- Share of domains that reach strict, and days taken.
