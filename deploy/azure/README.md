# Deploy on Azure Container Apps

One-click, autoscaling deployment of YetAnotherDmarcTool on **Azure Container Apps**,
with a **private (VNet-integrated) PostgreSQL Flexible Server**, a **private
(VNet-integrated) Azure Key Vault**, and a **sizing-tier system** (test/small/medium/large)
that pre-fills network, Postgres, and replica-count sizing. Bicep is the source of
truth (`main.bicep` + `modules/`); `azuredeploy.json` is the compiled ARM the Portal
button uses.

> **Keeping `azuredeploy.json` in sync:** the button loads the compiled ARM
> template, which is not regenerated automatically. After any change to
> `main.bicep` or a module, regenerate and commit it, from `deploy/azure/`:
> ```bash
> az bicep build --file main.bicep --outfile azuredeploy.json
> # or with the standalone Bicep CLI:
> # bicep build main.bicep --outfile azuredeploy.json
> ```

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FBJD1997%2FYetAnotherDmarcTool%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FBJD1997%2FYetAnotherDmarcTool%2Fmain%2Fdeploy%2Fazure%2FcreateUiDefinition.json)

## What it creates
- **VNet** with three subnets — one delegated to the Container Apps environment, one
  delegated to the Postgres Flexible Server, and one (non-delegated) for the Key
  Vault private endpoint — plus `privatelink.postgres.database.azure.com` and
  `privatelink.vaultcore.azure.net` private DNS zones, both linked to the VNet. CIDR
  ranges scale with the deployment size (below).
- **Azure Database for PostgreSQL Flexible Server** — private access only (no public
  endpoint), SKU/storage/HA set as described below.
- **Key Vault, private-endpoint-only** (`publicNetworkAccess: Disabled`, RBAC
  authorization, no public network path) — plus a **user-assigned managed identity**
  the apps use to read secrets via Key Vault references, resolved over the VNet
  through the private DNS zone above.
- **A sizing-tier system** (`deploymentSize`: `test` / `small` / `medium` / `large`) —
  one parameter pre-fills VNet/subnet CIDRs, the Postgres SKU + storage, and the
  api/worker replica ceilings from a lookup table in `main.bicep`. Every tier-derived
  value stays individually overridable (`postgresSkuNameOverride`,
  `apiMaxReplicasOverride`, etc. — see Parameters below) without having to fork the
  template.
- **Postgres high availability** (`postgresHighAvailability`: `Disabled` /
  `ZoneRedundant`) — a separate, independent toggle from the sizing tier: a
  zone-redundant standby with automatic failover, at roughly double the Postgres
  compute cost. Off by default at every tier.
- **Container Apps environment** (VNet-injected) + **Log Analytics** (retention
  scales with the deployment size, 30-90 days).
- **api** app — external HTTPS ingress, autoscales on HTTP concurrency; **worker**
  app — internal, autoscales on the background-job queue depth (KEDA Postgres
  scaler, min 1 so a leader always exists). Both replica ceilings come from the
  sizing tier. Each runs a **DNSSEC Unbound resolver sidecar** (ACA has no UDP
  ingress, so DNS is over `127.0.0.1`, on port 5335).
- **migrate job** — creates or updates the non-owner `dmarc_app` role (its
  password included), runs Alembic, bootstraps the platform admin. A
  `deploymentScript` runs it during deployment, before the apps start; the
  updater job runs it again on every update.
- **updater job** — started by **Update now** in the admin console; runs the
  migrations, then moves the worker, api and itself to the new release. It has
  its own managed identity with a custom role limited to this resource group's
  container apps and jobs; the api has a second identity that may only start
  this job. See [Updating](#updating).

## Prerequisites
- An Azure subscription, and **Owner** (or **Contributor + User Access Administrator**) on the target resource group. The template creates **custom roles** (the updater job's role) and **role assignments** (Key Vault access for the app identity, Contributor for the migrate deployment script, the custom role).
- These resource providers registered (Portal usually auto-registers; via CLI: `az provider register -n <NS>`): `Microsoft.App`, `Microsoft.DBforPostgreSQL`, `Microsoft.KeyVault`, `Microsoft.OperationalInsights`, `Microsoft.ManagedIdentity`, `Microsoft.ContainerInstance` (used by the deployment script), `Microsoft.Network`.
- A **Fernet key** for `fernetKey`: `openssl rand -base64 32 | tr '+/' '-_'`.

## Parameters (the ones you'll set)
| Parameter | Required | Notes |
|---|---|---|
| `namePrefix` | optional (default `yadt`) | 2–12 chars, lowercase-letter first. Prefix for resource names. |
| `imageTag` | optional (default `latest`) | Release tag (e.g. `v0.1.6`) or `latest`. Drives the app, updater and resolver sidecar images. After the first deployment, **Update now** moves to newer releases; this only matters again when you redeploy. |
| `deploymentSize` | optional (default `small`) | `test` / `small` / `medium` / `large`. Pre-fills network, Postgres, and replica-count sizing — see "What it creates" above. |
| `postgresHighAvailability` | optional (default `Disabled`) | `Disabled` / `ZoneRedundant`. Independent of `deploymentSize` — roughly doubles Postgres compute cost when enabled. Not offered (hidden) in the wizard for `test`/`small`: Azure's Burstable Postgres SKU (both tiers) doesn't support zone-redundant HA at all — only General Purpose/Memory Optimized (`medium`/`large`) do. Also requires a region with Availability Zone support; an incompatible region surfaces as an Azure deployment-time validation error, not a wizard warning. |
| `administratorLogin` / `administratorPassword` | password required (login defaults to `dmarcadmin`) | Postgres admin, used only by the migrate job. Azure's Postgres admin is not a superuser; the migrate job is written for that. |
| `dmarcAppDbPassword` | yes | Password for the non-owner `dmarc_app` role the app connects as. To change it, redeploy with a new value: the migrate job updates the role and the apps get the new connection string. |
| `fernetKey` | yes, except with `wrapSecretsWithKeyVault` | Encrypts TOTP secrets/credentials at rest. |
| `wrapSecretsWithKeyVault` | optional (default `false`) | Stored secrets get a key that only this Key Vault can unwrap. See [Without secrets in the settings](#without-secrets-in-the-settings). |
| `entraFederatedCredential` | optional (default `false`) | The Microsoft apps trust the deployment's managed identity instead of a client secret. Not in the portal wizard. See the same section. |
| `platformAdminBootstrapEmail` / `…Password` | recommended | First platform-admin login, created if none exists. |
| `entra*` | optional | Entra SSO (api) and/or Graph mailbox ingestion (worker). Leave blank for local auth + DNS-checks-only. |
| `hostedReportsTenantId` / `hostedReportsMailboxAddress` | optional | One mailbox in your own Microsoft 365 tenant that gives each domain its own `mailbox+tag@<mailbox's domain>` reporting address. Needs the Entra Mail client. Both or neither. |
| `cloudflareZoneId` / `cloudflareApiToken` | optional | Needs the hosted mailbox or `hostedDmarcDomain`. Creates and removes the DMARC authorization record for each hosted address in that domain's Cloudflare zone. Without it, you add those records by hand. Use a token limited to DNS edit on that zone. Also writes the hosted DMARC records of Protection. |
| `hostedDmarcDomain` | optional | For Protection: a customer's `_dmarc` name is a CNAME to `<customer-domain>._dmarc.<this domain>`, which must be in the Cloudflare zone above. Empty: the hosted mailbox's domain. Not in the portal wizard. |
| `updateCheckMinutes` | optional (default `15`) | How often the updater job looks for an update request: 5, 15, 30 or 60 minutes. |
| `fixedOutboundIp` | optional (default `true`) | A NAT gateway with one public IP address: everything the apps send out comes from that address, and it stays the same. For services that only accept known addresses, like a Cloudflare API token limited to IP addresses. Billed per hour (NAT gateway and public IP address) plus per GB. The address is the `outboundIp` output and under admin console → Server settings → Cloudflare. Not in the portal wizard; `false` in a parameters file leaves it out. On an existing deployment, turning it on changes the outgoing address. |
| `enableTestUpdate` | optional (default `false`) | Shows **Run test update** in the admin console (see [Updating](#updating)). Not in the portal wizard; set it in a parameters file, or set `UPDATE_REHEARSAL_ENABLED` on the api app. |
| `starttlsCheckMode` | optional (default `tls_rpt`) | Where the STARTTLS result comes from. `tls_rpt`: the TLS-RPT reports senders like Google and Microsoft send. `probe`: connect to each MX host on port 25, which Azure blocks for every subscription type except Enterprise Agreement. `off`: no STARTTLS check. Not in the portal wizard. See [Notes & trade-offs](#notes--trade-offs). |
| `enableStarttlsCheck` | deprecated | From v0.1.7. `true` still means `starttlsCheckMode=probe`; otherwise ignored. |
| `publicBaseUrlOverride` | optional | A custom domain URL; leave blank to use the default ACA URL. |
| `postgresSkuNameOverride` / `postgresSkuTierOverride` / `postgresStorageGBOverride` | optional | Override the tier-derived Postgres SKU/storage. Empty/`0` = use the `deploymentSize` default. |
| `apiMaxReplicasOverride` / `workerMaxReplicasOverride` | optional | Override the tier-derived autoscale ceilings. `0` = use the `deploymentSize` default. |

## After deployment
1. **Confirm the migrate job succeeded** — the deployment fails if it didn't. Manually: `az containerapp job execution list -n <namePrefix>-migrate -g <rg> -o table`.
2. **Open the app** — the deployment output `apiUrl` is the HTTPS URL; `/api/health` should return 200. Log in with the bootstrap admin.
3. **Check the worker** — `az containerapp logs show -n <namePrefix>-worker -g <rg>` should show a leader elected and jobs draining; `SELECT status, count(*) FROM background_jobs GROUP BY 1;` on the DB confirms processing.

### Custom domain + managed TLS (post-deploy, optional)
The button deploys on the default `*.azurecontainerapps.io` domain with automatic TLS. To use your own domain (cert binding needs DNS records that only exist once the app does):
1. Add the CNAME + `asuid.` TXT validation records at your DNS provider pointing at the api FQDN.
2. `az containerapp hostname add` then `az containerapp hostname bind --environment <env> --validation-method CNAME` (issues a free **ACA managed certificate**).
3. Redeploy with `publicBaseUrlOverride=https://your.domain` (or `az containerapp update --set-env-vars PUBLIC_BASE_URL=…`) so cookies/HSTS use the real URL.

### Without secrets in the settings
Two options from v0.4.0, both off by default. Test them on a deployment you
can throw away first.

**Key Vault protects the key for stored secrets**
(`wrapSecretsWithKeyVault=true`). The migrate job makes a new key, has a Key
Vault key wrap it, and stores only the wrapped form in the database. The apps
unwrap it at startup with their managed identity. A copy of the database and
the settings then isn't enough to read 2FA secrets, mailbox passwords or
saved server settings.

1. Redeploy with `wrapSecretsWithKeyVault=true` and your current `fernetKey`.
2. Wait until **Server settings** in the platform admin says every stored
   secret uses the new key (within a day).
3. Redeploy without `fernetKey`, and delete the old `fernet-key` secret from
   the Key Vault.

A new deployment can leave `fernetKey` empty from the start. There is no way
back: without this Key Vault key the secrets can't be read, also in a restored
backup. The vault therefore gets purge protection, which Azure can't turn off.

**No client secret for the Microsoft apps** (`entraFederatedCredential=true`).
The app registrations must be in the same tenant as this deployment;
customers' tenants keep working.

1. Take the `identityPrincipalId` output of the deployment.
2. On both app registrations: **Certificates & secrets → Federated
   credentials → Add credential → Managed identity**, and pick
   `<namePrefix>-id`. By hand: issuer
   `https://login.microsoftonline.com/<tenant id>/v2.0`, subject the
   principal ID, audience `api://AzureADTokenExchange`.
3. Redeploy with `entraFederatedCredential=true`.
4. Check it with the **Test** button under Server settings, then remove the
   client secrets from the app registrations.

### Updating
**From the admin console:** Updates → **Update now**, the same as on Docker
Compose. The `<namePrefix>-updater` job checks for the request every 15
minutes (wizard: *Check for an update request every*, parameter
`updateCheckMinutes`: 5, 15, 30 or 60), runs the database migrations and then moves the worker, the api
(with its resolver sidecar) and itself to the new release. The page shows the
new version when it's done.

How it's locked down:
- The api has no Azure permissions: it only saves the request. Each request
  is handled once, also when it fails.
- The job reads the requested release from the api and refuses anything
  that isn't a real release tag newer than what's running. From v0.4.0 it
  shows the api a secret for that, which each deployment makes anew.
- From v0.4.0 it only installs images that this project's release workflow
  built and signed for that release.
- The job's identity (`<namePrefix>-updater-id`) has a custom role limited to
  this resource group's container apps and jobs: read, update, start, and read
  job runs. No delete, no exec, no assigning identities.

**Run test update** (same page, Azure only) runs every one of those steps on
the version you already run, so you can check the permissions before a real
update. Nothing changes; the app restarts briefly. It's hidden unless turned
on: redeploy with `enableTestUpdate=true`, or set `UPDATE_REHEARSAL_ENABLED`
to `true` on the `<namePrefix>-api` container app (Containers → Environment
variables). Turn it off again afterwards.

Creating that custom role needs **Owner** or **User Access Administrator**
on the resource group at deployment time. Role assignments can take a few
minutes to apply after a fresh deployment. If the first update fails, try
again shortly.

Deployed before v0.3.0-beta29? Then the api still has a second identity,
`<namePrefix>-update-trigger-id`, allowed to start the updater job. Redeploy
the template once: that switches the job to the schedule and takes
the identity off the api. Then delete that identity and the custom role
"YetAnotherDmarcTool update trigger (<resource group>)": Azure keeps them
after a redeploy.

Resolver sidecar stops as soon as it starts (exit code 1), on v0.3.1 up to
v0.4.0-beta12? It could not listen on port 53 without being root. From
v0.4.0-beta13 the resolver listens on port 5335 and the apps ask there, so
**Update now** or a redeploy with that `imageTag` fixes it.

A failed update is reported in the updater job's run history (Azure Portal →
`<namePrefix>-updater` → Execution history → logs). Migrations run first, so
the app itself is only changed after they succeed.

From v0.4.0-beta10, the updater installs each image by its digest, the exact
build whose signature it checked. The portal then shows `@sha256:…` instead of
the version; the admin console shows which version runs.

**By redeploying:** re-run the deployment (button or CLI) with a new
`imageTag` and the same parameters as before. This also applies template
changes, not just the new images.

## Manual deploy (instead of the button)
```bash
az group create -n <rg> -l <region>
cp deploy/azure/main.parameters.example.json my.parameters.json   # fill in secrets
az deployment group what-if -g <rg> -f deploy/azure/main.bicep -p @my.parameters.json   # preview
az deployment group create   -g <rg> -f deploy/azure/main.bicep -p @my.parameters.json
```
If the in-deployment migrate step ever doesn't run, trigger it yourself:
`az containerapp job start -n <namePrefix>-migrate -g <rg>`.

This path deploys directly from `main.bicep`, no compiled ARM template needed, and
`what-if` gives you a preview before anything is created.

## Notes & trade-offs
- **Sizing tiers are a starting point, not a ceiling.** `deploymentSize` picks
  sensible defaults for network/Postgres/replica sizing per tier; every one of
  those values is individually overridable (see Parameters) without editing the
  template. Pick the closest tier and override only what you need to change.
- **Postgres high availability costs roughly double.** `postgresHighAvailability=ZoneRedundant`
  adds a synchronously-replicated standby in a second zone with automatic
  failover — worthwhile for production, but it's an explicit opt-in for a reason:
  it roughly doubles the Postgres compute cost over the same SKU without it.
  Two hard constraints to know before overriding it via CLI/parameters file
  (the wizard already enforces the first by hiding the checkbox): it requires
  a `GeneralPurpose`/`MemoryOptimized` Postgres SKU — Azure does not support it
  on `Burstable` (`test`/`small`'s default SKU) at all — and it requires a
  region with Availability Zone support; an incompatible region surfaces as an
  Azure deployment-time validation error, not a pre-flight warning.
- **STARTTLS comes from TLS-RPT reports, not a port-25 test.** The usual
  STARTTLS check connects to each MX host on port 25, and Azure blocks
  outbound port 25 for every subscription type except Enterprise Agreement
  (and MCA-E); Microsoft no longer grants exceptions, and a NAT gateway or
  firewall doesn't get around it. So on Azure (`starttlsCheckMode=tls_rpt`)
  the result comes from the TLS-RPT reports that senders like Google and
  Microsoft send about their TLS connections to your MX hosts, over the last
  14 days. The trade-offs:
  - It only works for domains whose TLS-RPT record (`_smtp._tls`) sends
    reports to the app (the domain's hosted reporting address or the
    connected mailbox). Other domains get no STARTTLS result, and it's left
    out of their grade; the TLS-RPT check shows what to add.
  - Until the first reports arrive (usually within a day or two) the result
    is **pending**: neither passed nor failed, and left out of the grade.
  - It reflects what real senders saw, which is a better signal than one
    test connection, but a domain that gets little mail from big senders may
    see few reports.
  - The other inbound checks (MX, MTA-STS, DANE, TLS-RPT) only use DNS and
    HTTPS and work as usual. Use `probe` only if your subscription allows
    port 25 out.
- **Redeploying into a resource group you deleted can collide on the Key Vault
  name.** The vault's name is derived from `uniqueString(resourceGroup().id)`,
  which is stable for the same resource-group name/subscription, and soft-delete
  keeps a deleted vault's name reserved for 7 days. If a redeploy within that
  window fails with "vault name already in use," either wait it out or run
  `az keyvault purge -n <vaultName>` first (irreversible — only do this if
  nothing needs recovering from the deleted vault).
- **Cost (baseline, `small` tier, no HA)**: Container Apps Consumption
  (scale-to-1 here for the always-on leader), a Burstable `Standard_B2s`
  Postgres, Key Vault, and Log Analytics — a small always-on baseline. Raise the
  deployment size / Postgres SKU / replica ceilings for real load; enable HA for
  production.
- **Tested on a live subscription:** deployed, then updated in place with **Update now** (v0.1.5 release candidates). `az deployment group what-if` is still the way to preview a change to an existing deployment.
