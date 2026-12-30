# YetAnotherDmarcTool

[![CI](https://github.com/BJD1997/YetAnotherDmarcTool/workflows/CI/badge.svg)](https://github.com/BJD1997/YetAnotherDmarcTool/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Docs: Wiki](https://img.shields.io/badge/docs-wiki-blue.svg)](https://github.com/BJD1997/YetAnotherDmarcTool/wiki)
[![Live Demo](https://img.shields.io/badge/demo-live-brightgreen.svg)](https://demo.yetanotherdmarctool.com)

**Yet Another DMARC Tool** (YADT) is a **self-hosted, multi-tenant DMARC & TLS-RPT
reporting dashboard.** DNS
best-practice checks, a domain rating, and a guided path to
`p=reject` — read-only and advisory toward every domain it watches, unless you
switch [Protection](#-protection-preview) on for an organization.

## Live demo

**[demo.yetanotherdmarctool.com](https://demo.yetanotherdmarctool.com)** — live checks against this project's own domain.
```
email:    demo@yetanotherdmarctool.com
password: lantern-maple-falcon-willow-989
```

## ✨ Why YADT

- 🔍 DMARC aggregate + TLS-RPT reports, day-grouped, per-record drill-down (forensic reports optional)
- ✅ SPF · DKIM · DMARC · DMARCbis · MX · MTA-STS · DANE · STARTTLS · TLS-RPT, checked continuously
- 📊 A rating per domain: Setup (DNS records), Delivery (how mail fares at receivers) and an overall grade
- 🧭 Guided policy builder — only recommends tightening `p=` once it's safe
- 🛡️ Protection (preview, off by default): names every sender, tries a stricter policy on past reports, and can publish the DMARC record and take it back
- 🕵️ Surfaces unregistered subdomains & DKIM selectors seen in real traffic, with a notifications bell
- 📈 A trend per domain that flags a falling pass rate before the grade drops
- 🤖 Ask AI (opt-in): a ready-made question about an issue for Claude, ChatGPT or any assistant, shown before anything is sent
- 🏢 Multi-tenant enforced at the database layer (Postgres RLS)
- 🔑 Sign in with Microsoft, Google Workspace or any OpenID Connect provider, or local email + password + TOTP; a break-glass account always works
- 📬 Reports from your own mailbox (Microsoft 365, Google Workspace or IMAP) or a hosted reporting address
- ⬆️ Updates itself from the admin console, on Docker Compose, Portainer and Azure

→ **[Core Concepts](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Core-Concepts)** for how each of these works.

## 🚀 Quick start

```bash
git clone https://github.com/BJD1997/YetAnotherDmarcTool.git && cd YetAnotherDmarcTool
cp .env.example .env   # fill in PUBLIC_BASE_URL, 2 passwords, FERNET_KEY
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"   # a FERNET_KEY
docker compose up -d
```

The app listens on port **8000**. Put an HTTPS reverse proxy in front, for example Caddy:

```
dmarc.example.com {
    reverse_proxy 10.0.0.5:8000
}
```

Set `FORWARDED_ALLOW_IPS` in `.env` to the proxy's address as this host sees it, so the sign-in log and rate limits see each visitor's address. Then open `https://<your-domain>/admin`, log in with your bootstrap credentials and create your first org.

### How reports reach YADT

Receivers send DMARC reports to the address in your domain's `rua=` tag. Point it at one of:

- **Your own mailbox** in Microsoft 365, Google Workspace or any IMAP server, which YADT reads, or
- **A hosted reporting address** on the server's shared mailbox, if the operator set one up.

The setup wizard shows the `rua=` value to publish.

→ **[Getting Started](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Getting-Started)** (Portainer, Azure, full config reference) · **[Onboarding](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Onboarding-Your-First-Organization)**

## 🛡️ Protection (preview)

Protection is in preview: it works, and may still change.

By default YADT changes nothing in DNS. The Protection tab of a domain goes further:

- **Senders.** Every sender gets a name and a verdict: yours, set up wrong, forwarded, forged or unexplained.
- **What-if.** Each stricter policy is tried on the reports of the past weeks, so you see what it would have stopped.
- **Next step.** `none` → `quarantine` → `reject`, one step at a time, with the record to publish. No step up while a sender is unexplained or a real sender would be hit.

Each domain has a mode:

| Mode | What happens |
|---|---|
| Off | The analysis is shown. Nothing is recorded or changed. |
| Shadow | Each step is recorded as a proposal, with a notification. Nothing is changed. |
| Live | YADT publishes each step up, and puts the old record back if a known sender starts to fail. |

**Live is off by default.** Only the platform admin can switch DNS changes on, per organization, in the admin console. Without that switch YADT writes nothing.

**Hosted record.** YADT does not need access to the domain's DNS. The domain owner creates one CNAME, once:

```
_dmarc.customer.example  CNAME  customer.example._dmarc.<HOSTED_DMARC_DOMAIN>
```

YADT then keeps the DMARC record at that target, in a Cloudflare zone of the server's operator. It needs `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ZONE_ID`, and `HOSTED_DMARC_DOMAIN` when the targets should not live under the hosted mailbox's domain (see `.env.example`). Each write is read back from the zone's name servers before it counts. A record with `pct=` is not copied: remove `pct=` first.

**What it promises.** No known real sender blocked. A sender that has not mailed yet cannot be seen in any report, so YADT cannot promise that no mail is ever lost. A strict policy that was not set through YADT is never changed automatically: a step back is proposed and a person applies it.

**Reject.** [RFC 9989 §7.4](https://www.rfc-editor.org/rfc/rfc9989#section-7.4) says a domain whose users might post to mailing lists should not publish `p=reject`. YADT holds `reject` back for a domain whose forwarded mail shows mailing-list use, and stays at `quarantine`.

## ☁️ Deploy on Azure

A managed, autoscaling deployment on Azure Container Apps: private Postgres and Key Vault, KEDA-scaled api and worker, a Test/Small/Medium/Large sizing picker, and **Update now** in the admin console through an updater job.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FBJD1997%2FYetAnotherDmarcTool%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FBJD1997%2FYetAnotherDmarcTool%2Fmain%2Fdeploy%2Fazure%2FcreateUiDefinition.json)

Stable since v0.1.5, deployed and updated in place on a live subscription. One trade-off: Azure blocks outbound port 25, so the STARTTLS check is off there (from v0.2.0 it uses TLS-RPT reports instead). Parameters, prerequisites, the CLI deployment and the trade-offs → **[`deploy/azure/README.md`](deploy/azure/README.md)** · overview → **[Deploying on Azure Container Apps](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Deploying-on-Azure-Container-Apps)**.

## 🏗️ Architecture

```
                         ┌─────────────┐
                         │   Browser   │
                         └──────┬──────┘
                                │ HTTPS (reverse-proxied)
                         ┌──────▼──────┐
                         │     api     │  FastAPI, serves the built SPA too
                         └──┬───────┬──┘
                            │       │
                 ┌──────────▼─┐   ┌─▼──────────┐
                 │  postgres  │   │  resolver  │  dedicated Unbound instance
                 │  (RLS)     │   │ (DNSSEC-   │  — every DNS check query goes
                 └──────────▲─┘   │ validating)│    through this, not the
                            │     └────────────┘    host's own resolver
                 ┌──────────┴─┐
                 │   worker   │  N replicas, off a Postgres work queue: mailbox
                 │            │  polling, DNS check sweep, domain verification
                 └────────────┘  sweep, retention purge — no message broker
```

`api`/`worker` are the same image, different commands; `migrate` runs
Alembic + bootstraps the first admin before either starts. The optional
`updater` sidecar applies a new release when an admin clicks **Update
now** (on Azure, an updater job does the same).

→ **[Architecture & Internals](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Architecture-and-Internals)** for the full tech stack + licenses.

## 📚 Documentation

| | |
|---|---|
| 🚀 [Getting Started](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Getting-Started) | Deploy (Compose/Portainer/Azure), config reference, onboarding |
| 🧠 [Core Concepts](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Core-Concepts) | RLS, DMARC inheritance, report attribution, SPF modes, rating |
| 🏗️ [Architecture & Internals](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Architecture-and-Internals) | System diagram, tech stack, licenses |
| 📈 [Production & Scaling](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Production-and-Scaling) | Horizontal scale-out, PgBouncer, read replicas, releases |
| 🩹 [Troubleshooting & FAQ](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Troubleshooting-and-FAQ) | Common issues and how to fix them |
| 🤝 [Contributing](CONTRIBUTING.md) | Dev setup, tests, code style |
| 🗺️ [Roadmap](https://github.com/BJD1997/YetAnotherDmarcTool/wiki/Roadmap) | What's next |

Security issue? [`SECURITY.md`](SECURITY.md) — please don't open a public issue.

## About

Built as a hobby project — wanted a self-hosted tool that covered all of
this in one place, couldn't find one, so built it (with Claude's help).
Multi-tenant because that's an MSP habit: anything worth building gets
built to support more than one tenant, even at a scale of one.

## License

MIT — see [`LICENSE`](LICENSE).
