# Protection: from advice to action

Branch `feat/protection`, from `v0.4.0-beta` after beta10. Not assigned to a release yet.

## What it does

For each domain YADT names every sender, gives each one a verdict, tries stricter policies on past reports, and proposes the next DMARC record. When DNS changes are switched on for the customer, it publishes the record itself and puts the old one back if a known real sender starts to fail.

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

Types are in `types.py` and are fixed. The modules:

| Module | Public API |
|---|---|
| `sender_map.py` | `lookup(base_domain) -> (name, kind) \| None`; parsedmarc's `base_reverse_dns_map.csv` plus `data/extra_senders.csv` (ours, wins on conflict) |
| `naming.py` | `name_sender(record: Record, own_domain: str) -> SenderName` |
| `streams.py` | `build_streams(domain: str, records: Iterable[Record]) -> list[Stream]` |
| `verdict.py` | `judge(stream: Stream, reviews: Mapping[str, str] \| None = None) -> Judgement` |
| `simulate.py` | `simulate(streams: list[tuple[Stream, Judgement]], policy: str) -> Simulation` |
| `ladder.py` | `decide(current_policy, streams_with_judgements, today, policy_since, ...) -> Decision` |
| `watch.py` | `should_step_back(before, after, ...) -> Decision \| None` |
| `engine.py` | `analyse(domain, records, reviews, today, policy_since) -> Analysis` ties them together |

`reviews` maps a sender key to the operator's review status (`approved`, `blocked`, `ignored`, `archived`): approved is always `yours` or `misconfigured`, blocked is always `forged`.

**Naming.** In order: a forward-confirmed PTR, the domain SPF passed for, a passing DKIM signature of a domain other than the customer's own. Each is reduced to its base domain and looked up in the map. Without a map entry the base domain itself is the name. Without any of them the key is the IP network (`ip:a.b.c.0/24`, `/48` for IPv6). The existing 13 patterns stay as the first check.

**Verdicts.** Evidence, not a single rule:
- *yours*: nearly all of the stream passes DMARC.
- *forwarded*: the customer's own DKIM signature is present (passing while SPF fails, or failing only at receivers that report `mailing_list`), the receiver gave `forwarded`, `mailing_list` or `trusted_forwarder` as its reason, or the sender is a mailbox provider, ISP or school passing mail on in small numbers from many addresses.
- *misconfigured*: a real service authenticated the mail as itself (SPF pass for its own bounce domain, or its own DKIM signature passes) but nothing aligns with the customer's domain; or the envelope sender is in the customer's domain and SPF fails; or the operator approved it. Comes with a one-sentence fix.
- *forged*: nothing passes for anybody, no confirmed reverse name or one of an access network, short bursts, receivers already block it where they decide themselves.
- *unexplained*: everything else. A sender seen on one day only stays unexplained unless the evidence above is strong.

**Simulation.** A message is hit by a policy when it fails DMARC and the receiver gave no override reason that would have spared it. Counted per day and per stream. `forwarded` hits are shown apart: they are real mail a strict policy costs, and they decide between quarantine and reject.

**Ladder.** `none → quarantine → reject`, one step at a time. A step up needs: no unexplained stream, zero messages of real senders hit in the simulation over the window, every misconfigured stream fixed (it would be hit otherwise), enough data (existing `READY_TO_ENFORCE_*` values), and the current policy held for 14 days.

**Watch.** After a step: if a sender that was `yours` before the step has messages failing DMARC after it above a small floor, step back to the previous record. A sender that appears for the first time after the step never triggers a step back by itself, but stops further steps while unexplained.

### 2. In the app

- `organizations.dns_changes_enabled` (bool, default false), changed only by the operator.
- `dns_connections` (per organization): provider, zone, encrypted credentials. First provider: Cloudflare. `shadow` needs no connection.
- `policy_changes` (per domain): time, old record, new record, kind (step_up, step_back), mode (shadow, live), status (proposed, applied, verified, failed, rolled_back), reasons, who or what did it.
- `domains.protection_mode`: off, shadow, live. Live needs the organization switch.
- Worker job once a day per domain in shadow or live: analyse, decide, record or apply, watch.
- Routes under `/api/domains/{id}/protection`; listed in `msp_actions.py`.
- Page per domain: senders with verdicts and reasons, the what-if per policy, the plan, the change history, and the switch.

### How a record is changed

First way: a hosted record. The customer publishes `_dmarc.customer.tld CNAME <id>._dmarc.<operator's zone>` once. YADT writes the TXT at the target in the operator's own zone (Cloudflare first, the token YADT already uses for report authorization records). No customer DNS credentials are stored, one integration covers every DNS host, and a step back is one TXT write with a 300 s TTL.

- `live` needs the CNAME verified: it resolves to the target and is the only record at `_dmarc.<domain>`.
- The target always holds exactly one TXT. Before the customer switches, it holds a copy of their current record.
- Turning protection off leaves the last record in place.
- `rua=` to another organizational domain still needs the report authorization record.

Second way, later: the customer's own DNS through `dns_connections`, only for providers whose tokens can be limited to one zone or record (Cloudflare, Azure DNS, Route 53).

### 3. Replay and scoring: `backend/tools/replay/`

Replays a dataset day by day: on each day the engine sees only reports up to that day, decides, and the decision is scored on the days after. Truth for scoring (which sender is real) comes from message trace and is held by a separate scoring agent together with the later weeks and held-back domains; building agents never read `~/yadt-protect-holdout/`.

Made-up scenarios (`tools/replay/scenarios/`) exist to find bugs. Their results are never reported as a score.

## Measures

- Share of report volume with the right sender and verdict; wrong names per 1,000 messages.
- Messages of known real senders the chosen policy would have hit. Target: zero.
- Share of domains that reach strict, and days taken.
