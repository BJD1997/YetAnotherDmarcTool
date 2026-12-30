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
| `streams.py` | `build_streams(domain, records, keep, first_seen, today)`: one stream per sender, scattered one-off senders pooled |
| `verdict.py` | `judge(stream, reviews, known) -> Judgement` |
| `simulate.py` | `simulate(judged, policy) -> Simulation` |
| `ladder.py` | `decide(current_policy, judged, today, policy_since, known, last_step_back, ...) -> Decision` |
| `watch.py` | `failing_known(...)`, `step_back_to(...)`, `should_step_back_for_keys(known, records_after, stepped_on, baseline, peaks, origin_policy, current_policy)` |
| `memory.py` | what is remembered of a domain beyond the window; a plain dict |
| `engine.py` | `analyse(domain, records, reviews, today, current_policy, policy_since, memory=...) -> Analysis`; `to_dict` |

`reviews` maps a sender key to the operator's word: approved is always `yours` or `misconfigured`, blocked is always `forged`.

**Naming.** In order: a forward-confirmed PTR, the domain SPF passed for, a passing DKIM signature of a domain other than the customer's own. Each is reduced to its base domain and looked up in the map. A known service is `svc:<name>`, an unknown domain its base domain, a rented server its full host name, and without any of them the key is the IP network (`ip:a.b.c.0/24`, `/48` for IPv6).

**Split of a service.** Mail of a sending service that shows nothing of the customer (no DMARC pass, no signature of the customer's domain, no bounce address in it) gets the key `svc:<name>/other` and the name "<name> (not set up for <domain>)". It may be somebody else's account at that service, so it is judged and reviewed apart. Blocking the service blocks this part too.

**Pool.** A network without a name, seen on one day or two in a row, with nothing passing for anybody, is a fragment. Fragments that come at least three networks at a time are one stream, `pool:unnamed`, judged together (normally forged). Strays join the same pool wherever they fall in the window: a sender with one or two messages on a single day, nothing passing for the customer's domain, not a known service, not seen again for 7 days. A reviewed sender, a sender seen before, a run of 50 or more messages under the customer's bounce address, and a named server that used the customer's bounce address stay their own stream. The pool can be blocked, not approved.

**Verdicts.** Evidence, not a single rule:
- *yours*: nearly all of the stream passes DMARC.
- *forwarded*: the customer's own DKIM signature is present (passing while SPF fails, or failing only at receivers that report `mailing_list`), the receiver gave `forwarded`, `mailing_list` or `trusted_forwarder` as its reason, or the sender is a mailbox provider, ISP or school passing mail on in small numbers from many addresses.
- *misconfigured*: a real service authenticated the mail as itself but nothing aligns with the customer's domain; or the envelope sender is in the customer's domain and SPF fails; or the operator approved it. Comes with a one-sentence fix. For `svc:<name>/other` the fix starts with "If you send through <name>" until the operator approves it.
- *forged*: nothing passes for anybody, no confirmed reverse name or one of an access network, short bursts, receivers already block it where they decide themselves.
- *unexplained*: everything else. A sender seen on one day only stays unexplained unless the evidence above is strong.

**sp=.** A report row carries the record's `sp=`, `adkim=` and `aspf=`, and whether its From is a subdomain of the domain the record is published for. Such a row is judged under `sp=` when the record has one; a change of `p=` leaves `sp=` as it is. `aspf=s` is named in the fix when SPF passes for the customer's domain but does not align.

**Simulation.** A message is hit by a policy when it fails DMARC and the receiver gave no override reason that would have spared it. Counted per day and per stream. `forwarded` hits are shown apart: they are real mail a strict policy costs, and they decide between quarantine and reject.

**Ladder.** `none → quarantine → reject`, one step at a time. A step up needs: no unexplained stream, zero messages of real senders hit in the simulation over the window, every misconfigured stream fixed, enough data (existing `READY_TO_ENFORCE_*` values), and the current policy held for 14 days. A quiet domain needs 10 messages on 7 days from 2 receivers; one receiver is enough when its reports cover 8 days over 4 weeks.

**Ageing.**
- A real sender's old failures stop counting after a clean run: 14 days, mail on 3 of them, 10 messages; longer (1.5 times its longest pause between failures) for one that fails now and then.
- An unexplained sender not seen for 30 days no longer holds the step; one that came back before after a long pause holds longer. A named server that used the customer's bounce address may well be the customer's: it holds for 400 days after its last mail, until it is approved or blocked.
- A sender that left the window unfixed still holds, up to 400 days after its last mail.
- After a step back: no new step until each sender that caused it has a clean run, or 90 days. A sender that failed a little holds until it fails no more often than before.

**Memory.** `analyse` returns a `memory` dict and takes it back on the next run: per sender first and last day, longest pause, last verdict, last day it was yours, since when it fails unfixed, the share of its mail that fails while it works (`rate`, and `peak` for its worst week) and that share when the policy became strict (`base`, `base_peak`); per pooled sender its first day; for the domain the policy, the policy before the first step up (`origin`), the known senders failing now and the last step back with its causes. Senders are forgotten 400 days after their last mail. Without a memory the engine builds one from the records it is given. This is version 2; a stored version 1 is read as it is and written back as 2.

**Step back.** Under a strict policy, a sender that was yours at some time and first seen more than 30 days ago, or one that is real now and was there before the policy started, fails when, over its latest days, at least 5 more of its messages fail than its share before would give, and that is at least 2% of its mail. Then `analyse` decides `step_back`, whoever set the policy. Mail the sender only passed on is left out.

- *Baseline.* The share before is the one remembered from when the policy became strict (`base`), else that of the 30 days before. A sender that failed now and then before has to do worse than its worst week (capped at 10%), over at least 3 report days unless most of its mail fails, and by more than chance (3 standard deviations).
- *One step.* A sender that fails under 5% of its mail takes the policy down one step (reject to quarantine), never below `origin`. Such a run counts only from the first day of the current policy and for 30 days at most, so a step back is followed by a new look. A broken sender takes the policy to `origin` at once: quarantine hits it too.

**Attention.** Under a strict policy `attention` lists the real senders it hits, with the messages hit in the last 30 days: those that fail now and did not before (`failing`), and misconfigured ones that are surely the customer's, a server named in the domain (`own_name`) or an approved sender (`approved`). Empty at `p=none`.

**Expected loss.** `decision.expected_loss`: messages a month of real, unfixed senders the next policy would hit, from the what-if over the window; `loss_senders` names them. Each sender has `baseline_rate`, the share of its own mail that usually fails.

**New senders.** A sender first seen under the current strict policy, failing and not forged, is listed in `new_senders`. It never gives a step back by itself, and stops further steps while unexplained.

**Watch.** The same test for the senders known at one step: failures since the step against the share before it.

`tolerate_share` (name a small never-passing sender instead of waiting for it) exists in the ladder and is off; the app doesn't pass it.

### 2. In the app

- `organizations.dns_changes_enabled` (bool, default false), changed only by the operator.
- `domains.protection_mode`: off, shadow, live. Live needs the organization switch and the hosted record.
- `dns_connections` (per organization): provider, zone, encrypted credentials. Not needed for the hosted record.
- `domains.last_dmarc_record` (+ `_at`): the DMARC record last seen for the domain, at `_dmarc.<domain>` or at the hosted target, by a DNS check or by Protection. Never emptied. `domains.hosted_dmarc_record`: the record last read back at the hosted target.
- `policy_changes` (per domain): time, old record, new record, kind (step_up, step_back; restore for a record put back at an empty hosted record, which is no step), mode (shadow, live), status (proposed, applied, verified, failed, rolled_back), reasons, who or what did it, and for a step up the senders that were known then.
- `protection_analyses` (per domain): the last analysis as the page shows it, plus the engine's `memory`. A page load uses it when it is younger than a day; the memory is used however old it is and is never sent to the browser. The first analysis of a domain reads 400 days of reports to build the memory, later ones the window.
- `protection_reviews` (per domain and sender key): approved or blocked, made on the protection page. They win over the older reviews by service label. An old approval of a service also counts for its `/other` part, until that part gets a review of its own.
- Routes under `/api/domains/{id}/protection`; listed in `msp_actions.py`.
- Page per domain: where the domain is, the next step, what it would cost ("About N messages a month from <senders> would be hit") and its record, the what-if per policy, the senders with verdicts, reasons and review buttons, senders hit by the current policy, new senders, the hosted record, the change history.

**The current policy** is the one in DNS. When DNS shows no record, the reports decide if one of the last 7 days has a report; when the lookup fails, the newest report decides. The answer says which (`policy_source`). When `_dmarc` is a CNAME to the hosted record and that is empty, the domain has no policy (`published_record.hosted_empty`): the reports are not used, nothing is proposed, and the page and the DNS check say in red that the domain has no DMARC record now.

**The current policy's first day** comes from the reports. For a record YADT published itself it is the day of that change; after a step back the engine starts counting the day after, because that day's mail was still judged under the stricter policy.

**The proposed record.** An existing record keeps every tag, `sp=` included; only `p=` changes. A first record always has `rua=` to the domain's report destination; without one nothing is proposed ("Set a report address first"). A record with `pct=` is never copied to a hosted record: the page says to remove `pct=` first.

**Modes.**
- off: the analysis is shown; nothing is recorded.
- shadow: each decision is recorded as a proposal, with a notification. Nothing is written.
- live, with the switch on and the CNAME in place: a step up is published by the daily job, one step per 14 days.

**The daily job** (per domain in shadow or live): confirm a write that wasn't read back yet, check the CNAME (a live domain that lost it goes to shadow; an empty hosted record gets its record back, see below), watch, analyse, then propose or apply.

**Step back.** Two things can ask for one; whichever does first ends the run, and one open proposal per record is enough.
- The watch on YADT's own step: a sender known at the step fails. It uses the engine's remembered `base` when there is one, and starts again the day after a step back.
- The analysis itself (see Step back above). It also covers a sender that was not known at the step, such as one that came back.

Both name the policy to go back to: one step down for a sender that fails a little, to before YADT's first step for a broken one.

What happens then:
- The record in DNS is the one a step through YADT published, and the domain is live: the record YADT replaced when it left that policy is put back, automatically. Never further back than the record from before YADT's first step that still holds.
- The same in shadow, or when the write is refused: a step back proposal.
- The strict policy was not set through YADT, or the record was changed elsewhere since: never written automatically. A step back proposal (the published record with the lower `p=`) and a `protection_attention` notification; a person applies it.

**Who may do what.**
- Look: every user of the organization, and MSP staff on a visit.
- Mode shadow, reviews, recalculate, check the CNAME (which copies the record, or puts it back): organization admins and MSP engineers.
- Apply a proposal, step back by hand (one step), publish a record at an empty hosted record, DNS connections: organization admins and MSP admins, with the switch on and the CNAME in place.
- The switch itself: the operator only.

**Notifications.** `protection_proposal` (shadow: a step is proposed), `policy_changed`, `policy_stepped_back`, `protection_attention`: a write that failed, a lost CNAME, an empty hosted record ("<domain> has no DMARC record: the hosted record is empty", once while it lasts), a step back that needs a person, one per new sender ("<name> started mailing for <domain> after the policy became strict and <n> messages failed. Say whether it is yours."), and one per sender in `attention`, made when it starts and not again while it lasts ("p=<policy> hit <n> messages of <name> in the last 30 days." plus "It passed before.", "It is a server named in <domain>." or "You approved it."). Each is resolved when it no longer says something: the proposal is applied or replaced, the CNAME is back, the sender is reviewed or no longer listed.

### How a record is changed

First way: a hosted record. The customer publishes `_dmarc.customer.tld CNAME <id>._dmarc.<operator's zone>` once. YADT writes the TXT at the target in the operator's own zone (Cloudflare first, the token YADT already uses for report authorization records). No customer DNS credentials are stored, one integration covers every DNS host, and a step back is one TXT write with a 300 s TTL.

- `live` needs the CNAME verified: it resolves to the target, is the only record at `_dmarc.<domain>`, and the target holds a DMARC record.
- The target always holds exactly one TXT. Before the customer switches, it holds a copy of their current record.
- The order, as two steps on the page. Step 1: copy the current record to the target (a domain without a record gets `p=none` with `rua=` there). Step 2: create the CNAME; it stays greyed out until the copy was read back and still equals the published record.
- Delegation statuses: ok, empty, not_delegated, wrong_target, missing, conflict, inconsistent, lookup_failed. `empty`: the CNAME is right and the target holds no DMARC record, so the domain has none. It is never ok: live is refused, a proposal can't be applied.
- An empty target gets the last record YADT saw (`domains.last_dmarc_record`) back, on a check of the CNAME and in the daily job, in shadow and live with the switch on. It is the same record, so no step: a `restore` row in the history, outside the proposals and the 14 days. In off mode the page shows the record with "Publish this record". A record YADT never saw is made from the newest report (`p`, `sp`, `adkim`, `aspf`) plus `rua=` to the report destination and is never written automatically: the page shows it with "YADT never saw this domain's record. Check this one before publishing." With nothing to make one from, the page says to remove the CNAME or add the TXT at the target by hand.
- Turning protection off leaves the last record in place.
- `rua=` to another organizational domain still needs the report authorization record.

Second way, later: the customer's own DNS through `dns_connections`, only for providers whose tokens can be limited to one zone or record (Cloudflare, Azure DNS, Route 53).

### 3. Replay and scoring: `backend/tools/replay/`

Replays a dataset day by day: on each day the engine sees only the reports that had arrived by then (a report of day X is seen on X + 2) and its own memory of the day before, decides, a step is applied the next day, and the decision is scored on the days after. Truth for scoring (which sender is real) comes from message trace and is held by a separate scoring agent together with the later weeks and held-back domains; building agents never read `~/yadt-protect-holdout/`.

Made-up scenarios (`tools/replay/scenarios.py`) exist to find bugs. Their results are never reported as a score.

`tools/page/` runs the same engine in a browser for the trial page; it keeps a memory per dataset between runs, like the app.

## Measures

- Share of report volume with the right sender and verdict; wrong names per 1,000 messages.
- Messages of known real senders the chosen policy would have hit. Target: zero.
- Share of domains that reach strict, and days taken.
