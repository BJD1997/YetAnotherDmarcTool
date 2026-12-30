// deploy/azure/main.bicep
// YetAnotherDmarcTool — Azure Container Apps deployment (one-click / Bicep).
//
// Stands up: a VNet (private Postgres + private Key Vault), Azure Database for
// PostgreSQL Flexible Server, Key Vault (+ user-assigned identity) behind a
// private endpoint, a Container Apps environment, the api + worker apps (each
// with a DNSSEC Unbound resolver sidecar), and a one-off migrate job that a
// deploymentScript runs before the apps start.
//
// deploymentSize (test/small/medium/large) drives every size-dependent value
// via the sizing lookup table below — the only place in this template tier
// logic is resolved; every module receives already-resolved plain values.
// postgresHighAvailability is deliberately independent of deploymentSize.
//
// Deploy: the "Deploy to Azure" button (see deploy/azure/README.md) or
//   az deployment group create -g <rg> -f deploy/azure/main.bicep -p @params.json
targetScope = 'resourceGroup'

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Short prefix for resource names (letters/numbers).')
@minLength(2)
@maxLength(12)
param namePrefix string = 'yadt'

@description('Container image tag to deploy (the released version, or "latest").')
param imageTag string = 'latest'

@description('Deployment size — pre-fills network, Postgres, and replica-count sizing. Always individually overridable below.')
@allowed(['test', 'small', 'medium', 'large'])
param deploymentSize string = 'small'

@description('Postgres high availability — independent of deploymentSize. Roughly doubles Postgres compute cost when enabled.')
@allowed(['Disabled', 'ZoneRedundant'])
param postgresHighAvailability string = 'Disabled'

// --- required secrets ---
@description('Postgres administrator login.')
param administratorLogin string = 'dmarcadmin'
@secure()
@description('Postgres administrator password.')
param administratorPassword string
@secure()
@description('Password for the non-owner dmarc_app runtime role (created by the migrate job).')
param dmarcAppDbPassword string
@secure()
@description('Fernet key for encrypting TOTP secrets/credentials at rest. Generate: openssl rand -base64 32 | tr "+/" "-_"')
param fernetKey string = ''
@description('Encrypt stored secrets with a key that only this deployment\'s Key Vault can unwrap. The database alone, or a copy of the settings, then isn\'t enough to read them. Can\'t be turned off again, and a database backup needs this Key Vault to be readable.')
param wrapSecretsWithKeyVault bool = false
@description('The Microsoft apps trust this deployment\'s managed identity (federated credential) instead of a client secret. Add the credential to the app registrations first, see the README.')
param entraFederatedCredential bool = false

// --- platform admin bootstrap (optional but recommended for first login) ---
param platformAdminBootstrapEmail string = ''
@secure()
param platformAdminBootstrapPassword string = ''

// --- optional Entra (Azure AD) ---
param entraSsoClientId string = ''
@secure()
param entraSsoClientSecret string = ''
// --- optional Google sign-in (one Google OAuth client for the server) ---
param googleSsoClientId string = ''
@secure()
param googleSsoClientSecret string = ''
@description('Allow organizations\' own OIDC sign-in providers on private addresses. Only when every organization is trusted.')
param oidcAllowPrivateIssuers bool = false
param entraMailClientId string = ''
@secure()
param entraMailClientSecret string = ''

// --- optional hosted reporting mailbox ---
// One shared mailbox in your own Microsoft 365 tenant that hands every domain
// its own <mailbox>+<tag>@<mailbox's domain> reporting address, for
// organizations with no mailbox of their own. Needs the Entra Mail client
// above (with Mail Access consent in this tenant). Both or neither.
param hostedReportsTenantId string = ''
param hostedReportsMailboxAddress string = ''
@description('How the hosted mailbox is read: microsoft (the tenant above), imap or google.')
@allowed([
  'microsoft'
  'imap'
  'google'
])
param hostedReportsSource string = 'microsoft'
param hostedReportsImapHost string = ''
param hostedReportsImapPort string = '993'
@allowed([
  'ssl'
  'starttls'
])
param hostedReportsImapSecurity string = 'ssl'
param hostedReportsImapUsername string = ''
@secure()
param hostedReportsImapPassword string = ''
param hostedReportsImapFolder string = 'INBOX'
param hostedReportsImapProcessedFolder string = 'DMARC processed'
@description('The hosted IMAP server\'s Authentication-Results ID; nothing is read until it is set.')
param hostedReportsImapAuthservId string = ''

// --- optional Google Workspace report mailboxes ---
// A service account with domain-wide delegation (scope gmail.modify): its
// JSON key. Used for organizations' Google mailboxes and, with
// hostedReportsSource=google, the hosted mailbox.
@secure()
param googleMailServiceAccountJson string = ''

// --- optional Cloudflare (needs the hosted reporting mailbox) ---
// Creates the DMARC authorization record each domain using a hosted address
// needs in the Cloudflare zone of the mailbox's domain, and removes it again.
@secure()
param cloudflareApiToken string = ''
param cloudflareZoneId string = ''
// Hosted DMARC records (protection): a customer's _dmarc name is a CNAME to
// <customer-domain>._dmarc.<this domain>, which must be in the zone above.
// Empty: the hosted mailbox's domain.
param hostedDmarcDomain string = ''

// --- "Run test update" in the admin console (rehearses an in-app update on the running version) ---
@description('Show "Run test update" under admin console → Updates. Off by default; turn on to check the updater after a redeploy or a permission change.')
param enableTestUpdate bool = false
@secure()
@description('Lets the updater job read the running version from the app. Leave as is: every deployment makes a new one.')
param updaterToken string = newGuid()
@description('One fixed public IP address for everything the apps send out, through a NAT gateway. For services that only accept known addresses, like a Cloudflare API token limited to IP addresses. A NAT gateway and a public IP address are billed per hour. On an existing deployment, turning this on changes the outgoing address.')
param fixedOutboundIp bool = false

@description('How often, in minutes, the updater job looks for an update request from the admin console.')
@allowed([5, 15, 30, 60])
param updateCheckMinutes int = 15

// --- STARTTLS check ---
@description('Where the STARTTLS result comes from. tls_rpt (default): the TLS-RPT reports senders send. probe: connect to each MX on port 25, which Azure blocks for all but Enterprise Agreement subscriptions. off: no STARTTLS check.')
@allowed(['tls_rpt', 'probe', 'off'])
param starttlsCheckMode string = 'tls_rpt'
@description('Deprecated (v0.1.7): true means starttlsCheckMode=probe. Kept so older parameter files still deploy.')
param enableStarttlsCheck bool = false

// --- optional custom domain (bind the managed cert post-deploy; see README) ---
param publicBaseUrlOverride string = ''

// --- sizing overrides (each defaults to "use the tier's value"; -1 / empty means "unset, use tier default") ---
@description('Override the tier-derived Postgres SKU name. Empty = use deploymentSize default.')
param postgresSkuNameOverride string = ''
@description('Override the tier-derived Postgres SKU tier. Empty = use deploymentSize default.')
param postgresSkuTierOverride string = ''
@description('Override the tier-derived Postgres storage (GB). 0 = use deploymentSize default.')
param postgresStorageGBOverride int = 0
@description('Override the tier-derived api max replicas. 0 = use deploymentSize default.')
param apiMaxReplicasOverride int = 0
@description('Override the tier-derived worker max replicas. 0 = use deploymentSize default.')
param workerMaxReplicasOverride int = 0

// --- the sizing-tier lookup table: the ONLY place tier logic is resolved ---
var sizingTiers = {
  test: {
    // aca is /27 (32 addresses) — Azure's documented minimum for a Container
    // Apps workload-profiles environment subnet, with no headroom to raise
    // this tier's replica ceiling above 1 without resizing it too.
    vnetAddressPrefix: '10.20.0.0/25'
    acaSubnetPrefix: '10.20.0.32/27'
    // /28 (10.20.0.64-79): Azure's documented minimum delegated-subnet size
    // for a Postgres Flexible Server is /28 (16 addresses) — a /29 here is
    // rejected at deployment time.
    pgSubnetPrefix: '10.20.0.64/28'
    keyVaultSubnetPrefix: '10.20.0.16/29'
    postgresSkuName: 'Standard_B1ms'
    postgresSkuTier: 'Burstable'
    postgresStorageGB: 32
    apiMinReplicas: 1
    apiMaxReplicas: 1
    workerMaxReplicas: 1
    logRetentionDays: 30
  }
  small: {
    vnetAddressPrefix: '10.20.0.0/24'
    acaSubnetPrefix: '10.20.0.0/26'
    pgSubnetPrefix: '10.20.0.128/28'
    keyVaultSubnetPrefix: '10.20.0.144/28'
    postgresSkuName: 'Standard_B2s'
    postgresSkuTier: 'Burstable'
    postgresStorageGB: 32
    apiMinReplicas: 1
    apiMaxReplicas: 2
    workerMaxReplicas: 2
    logRetentionDays: 30
  }
  medium: {
    vnetAddressPrefix: '10.20.0.0/23'
    acaSubnetPrefix: '10.20.0.0/25'
    pgSubnetPrefix: '10.20.1.128/28'
    keyVaultSubnetPrefix: '10.20.1.144/28'
    postgresSkuName: 'Standard_D2ds_v4'
    postgresSkuTier: 'GeneralPurpose'
    postgresStorageGB: 64
    apiMinReplicas: 1
    apiMaxReplicas: 3
    workerMaxReplicas: 3
    logRetentionDays: 60
  }
  large: {
    vnetAddressPrefix: '10.20.0.0/22'
    acaSubnetPrefix: '10.20.0.0/23'
    pgSubnetPrefix: '10.20.2.0/27'
    keyVaultSubnetPrefix: '10.20.2.32/28'
    postgresSkuName: 'Standard_D4ds_v4'
    postgresSkuTier: 'GeneralPurpose'
    postgresStorageGB: 128
    apiMinReplicas: 2
    apiMaxReplicas: 5
    workerMaxReplicas: 5
    logRetentionDays: 90
  }
}
var tier = sizingTiers[deploymentSize]

var resolvedPostgresSkuName = empty(postgresSkuNameOverride) ? tier.postgresSkuName : postgresSkuNameOverride
var resolvedPostgresSkuTier = empty(postgresSkuTierOverride) ? tier.postgresSkuTier : postgresSkuTierOverride
var resolvedPostgresStorageGB = postgresStorageGBOverride == 0 ? tier.postgresStorageGB : postgresStorageGBOverride
var resolvedApiMaxReplicas = apiMaxReplicasOverride == 0 ? tier.apiMaxReplicas : apiMaxReplicasOverride
var resolvedWorkerMaxReplicas = workerMaxReplicasOverride == 0 ? tier.workerMaxReplicas : workerMaxReplicasOverride

// The wizard's regex already enforces lowercase, but a CLI/parameters-file
// deploy can pass any case — normalize once here so every namePrefix-derived
// resource name (Key Vault, identities, the migrate script) is consistent
// regardless of caller casing.
var namePrefixLower = toLower(namePrefix)
var suffix = uniqueString(resourceGroup().id)
var keyVaultName = take('${namePrefixLower}kv${suffix}', 24)
var pgServerName = '${namePrefixLower}-pg-${suffix}'
var appImage = 'ghcr.io/bjd1997/yetanotherdmarctool:${imageTag}'
var resolverImage = 'ghcr.io/bjd1997/yetanotherdmarctool-resolver:${imageTag}'
var updaterImage = 'ghcr.io/bjd1997/yetanotherdmarctool-updater:${imageTag}'
var imageRepos = 'ghcr.io/bjd1997/yetanotherdmarctool,ghcr.io/bjd1997/yetanotherdmarctool-resolver,ghcr.io/bjd1997/yetanotherdmarctool-updater'

var deployBootstrapSecret = !empty(platformAdminBootstrapPassword)
var deployFernetSecret = !empty(fernetKey)
var deployEntraSso = !empty(entraSsoClientId) && (entraFederatedCredential || !empty(entraSsoClientSecret))
var deployEntraMail = !empty(entraMailClientId) && (entraFederatedCredential || !empty(entraMailClientSecret))
var deployEntraSsoSecret = deployEntraSso && !entraFederatedCredential
var deployGoogleSsoSecret = !empty(googleSsoClientId) && !empty(googleSsoClientSecret)
var deployEntraMailSecret = deployEntraMail && !entraFederatedCredential
var deployGoogleMailSecret = !empty(googleMailServiceAccountJson)
var deployHostedReports = !empty(hostedReportsMailboxAddress) && (hostedReportsSource == 'imap'
  ? (!empty(hostedReportsImapHost) && !empty(hostedReportsImapUsername) && !empty(hostedReportsImapPassword))
  : hostedReportsSource == 'google' ? deployGoogleMailSecret : !empty(hostedReportsTenantId))
var deployHostedImapSecret = deployHostedReports && hostedReportsSource == 'imap'
var deployCloudflareSecret = (deployHostedReports || !empty(hostedDmarcDomain)) && !empty(cloudflareApiToken) && !empty(cloudflareZoneId)

var contributorRoleId = 'b24988ac-6180-42a0-ab88-20f7382dd24c'

module network 'modules/network.bicep' = {
  name: 'network'
  params: {
    location: location
    namePrefix: namePrefixLower
    vnetAddressPrefix: tier.vnetAddressPrefix
    acaSubnetPrefix: tier.acaSubnetPrefix
    pgSubnetPrefix: tier.pgSubnetPrefix
    keyVaultSubnetPrefix: tier.keyVaultSubnetPrefix
    fixedOutboundIp: fixedOutboundIp
  }
}

module postgres 'modules/postgres.bicep' = {
  name: 'postgres'
  params: {
    location: location
    serverName: pgServerName
    administratorLogin: administratorLogin
    administratorPassword: administratorPassword
    delegatedSubnetId: network.outputs.pgSubnetId
    privateDnsZoneId: network.outputs.pgPrivateDnsZoneId
    skuName: resolvedPostgresSkuName
    skuTier: resolvedPostgresSkuTier
    storageSizeGB: resolvedPostgresStorageGB
    highAvailabilityMode: postgresHighAvailability
  }
}

module keyvault 'modules/keyvault.bicep' = {
  name: 'keyvault'
  params: {
    location: location
    keyVaultName: keyVaultName
    identityName: '${namePrefixLower}-id'
    keyVaultSubnetId: network.outputs.keyVaultSubnetId
    kvPrivateDnsZoneId: network.outputs.kvPrivateDnsZoneId
    pgFqdn: postgres.outputs.serverFqdn
    databaseName: postgres.outputs.databaseName
    administratorLogin: administratorLogin
    administratorPassword: administratorPassword
    dmarcAppDbPassword: dmarcAppDbPassword
    fernetKey: fernetKey
    wrapSecrets: wrapSecretsWithKeyVault
    platformAdminBootstrapPassword: platformAdminBootstrapPassword
    entraMailClientSecret: deployEntraMailSecret ? entraMailClientSecret : ''
    cloudflareApiToken: deployCloudflareSecret ? cloudflareApiToken : ''
    entraSsoClientSecret: deployEntraSsoSecret ? entraSsoClientSecret : ''
    googleSsoClientSecret: deployGoogleSsoSecret ? googleSsoClientSecret : ''
    googleMailServiceAccountJson: googleMailServiceAccountJson
    hostedReportsImapPassword: deployHostedImapSecret ? hostedReportsImapPassword : ''
  }
}

// What api, worker and migrate need to use the managed identity themselves.
var identityEnv = concat(
  wrapSecretsWithKeyVault || entraFederatedCredential ? [
    { name: 'AZURE_CLIENT_ID', value: keyvault.outputs.identityClientId }
  ] : [],
  wrapSecretsWithKeyVault ? [
    { name: 'AZURE_KEY_VAULT_KEY_URL', value: keyvault.outputs.wrappingKeyUrl }
  ] : [],
  entraFederatedCredential ? [
    { name: 'ENTRA_FEDERATED_CREDENTIAL', value: 'true' }
  ] : []
)

module environment 'modules/environment.bicep' = {
  name: 'environment'
  params: {
    location: location
    namePrefix: namePrefixLower
    acaSubnetId: network.outputs.acaSubnetId
    identityId: keyvault.outputs.identityId
    vaultUri: keyvault.outputs.vaultUri
    appImage: appImage
    platformAdminBootstrapEmail: platformAdminBootstrapEmail
    deployBootstrapSecret: deployBootstrapSecret
    deployFernetSecret: deployFernetSecret
    identityEnv: identityEnv
    logRetentionDays: tier.logRetentionDays
  }
}

// In-app updates (modules/updater.bicep): the updater job's own identity.
// Created here, at the start of the deployment and with no dependencies, so
// it has become visible to Container Apps by the time the job that uses it
// is created (a just-created identity fails with IdentityDoesNotExist).
resource updaterIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefixLower}-updater-id'
  location: location
}

// Dedicated identity for the deploymentScript to start the migrate job.
resource deployIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefixLower}-deploy-id'
  location: location
}

resource deployContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, deployIdentity.id, contributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', contributorRoleId)
    principalId: deployIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Runs the migrate job (role init + Alembic + admin bootstrap) and waits for it,
// so the schema + dmarc_app role exist before the apps start. Only calls the ARM
// control plane, so it needs no VNet access.
resource runMigrate 'Microsoft.Resources/deploymentScripts@2023-08-01' = {
  name: '${namePrefixLower}-run-migrate'
  location: location
  kind: 'AzureCLI'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${deployIdentity.id}': {}
    }
  }
  properties: {
    azCliVersion: '2.62.0'
    retentionInterval: 'PT1H'
    timeout: 'PT45M'
    cleanupPreference: 'OnSuccess'
    environmentVariables: [
      {
        name: 'RG'
        value: resourceGroup().name
      }
      {
        name: 'JOB'
        value: environment.outputs.migrateJobName
      }
    ]
    scriptContent: '''
      set -e
      # `az containerapp` ships as a CLI extension, not a core command group;
      # this image may not have it pre-installed. Adding it explicitly avoids
      # relying on az's dynamic-install prompt in this non-interactive script.
      az extension add --name containerapp --upgrade -y 2>/dev/null || true
      echo "waiting for RBAC propagation before starting the migrate job..."
      sleep 45
      echo "starting migrate job $JOB in $RG"
      az containerapp job start -n "$JOB" -g "$RG" -o none
      for i in $(seq 1 80); do
        statuses=$(az containerapp job execution list -n "$JOB" -g "$RG" --query "[].properties.status" -o tsv 2>/dev/null || echo "")
        echo "poll $i: [$statuses]"
        if echo "$statuses" | grep -q "Succeeded"; then echo "migrate succeeded"; exit 0; fi
        if echo "$statuses" | grep -q "Failed"; then echo "migrate job failed"; exit 1; fi
        sleep 15
      done
      echo "timed out waiting for migrate job"; exit 1
    '''
  }
  dependsOn: [
    deployContributor
  ]
}


module apps 'modules/apps.bicep' = {
  name: 'apps'
  params: {
    location: location
    namePrefix: namePrefixLower
    environmentId: environment.outputs.environmentId
    envDefaultDomain: environment.outputs.defaultDomain
    identityId: keyvault.outputs.identityId
    vaultUri: keyvault.outputs.vaultUri
    appImage: appImage
    resolverImage: resolverImage
    publicBaseUrlOverride: publicBaseUrlOverride
    acaSubnetPrefix: tier.acaSubnetPrefix
    apiMinReplicas: tier.apiMinReplicas
    apiMaxReplicas: resolvedApiMaxReplicas
    workerMinReplicas: 1
    workerMaxReplicas: resolvedWorkerMaxReplicas
    entraSsoClientId: entraSsoClientId
    deployFernetSecret: deployFernetSecret
    identityEnv: identityEnv
    deployEntraSso: deployEntraSso
    deployEntraSsoSecret: deployEntraSsoSecret
    googleSsoClientId: googleSsoClientId
    deployGoogleSsoSecret: deployGoogleSsoSecret
    oidcAllowPrivateIssuers: oidcAllowPrivateIssuers
    entraMailClientId: entraMailClientId
    deployEntraMail: deployEntraMail
    deployEntraMailSecret: deployEntraMailSecret
    hostedReportsTenantId: deployHostedReports ? hostedReportsTenantId : ''
    hostedReportsMailboxAddress: deployHostedReports ? hostedReportsMailboxAddress : ''
    hostedReportsSource: hostedReportsSource
    hostedReportsImapHost: hostedReportsImapHost
    hostedReportsImapPort: hostedReportsImapPort
    hostedReportsImapSecurity: hostedReportsImapSecurity
    hostedReportsImapUsername: hostedReportsImapUsername
    hostedReportsImapFolder: hostedReportsImapFolder
    hostedReportsImapProcessedFolder: hostedReportsImapProcessedFolder
    hostedReportsImapAuthservId: hostedReportsImapAuthservId
    deployHostedImapSecret: deployHostedImapSecret
    deployGoogleMailSecret: deployGoogleMailSecret
    cloudflareZoneId: deployCloudflareSecret ? cloudflareZoneId : ''
    deployCloudflareSecret: deployCloudflareSecret
    hostedDmarcDomain: hostedDmarcDomain
    enableTestUpdate: enableTestUpdate
    fixedOutboundIp: network.outputs.outboundIp
    updateCheckMinutes: updateCheckMinutes
    updaterToken: updaterToken
    starttlsCheckMode: enableStarttlsCheck ? 'probe' : starttlsCheckMode
  }
  // Apps must not start until the schema + dmarc_app role exist.
  dependsOn: [
    runMigrate
  ]
}

module updater 'modules/updater.bicep' = {
  name: 'updater'
  params: {
    updaterToken: updaterToken
    location: location
    namePrefix: namePrefixLower
    environmentId: environment.outputs.environmentId
    updaterImage: updaterImage
    imageRepos: imageRepos
    apiUrl: apps.outputs.apiUrl
    updaterIdentityName: updaterIdentity.name
    updateCheckMinutes: updateCheckMinutes
  }
}

output apiUrl string = apps.outputs.apiUrl
output apiFqdn string = apps.outputs.apiFqdn
@description('The fixed outgoing IP address, empty without fixedOutboundIp.')
output outboundIp string = network.outputs.outboundIp
@description('Subject for a federated credential on the Microsoft app registrations.')
output identityPrincipalId string = keyvault.outputs.identityPrincipalId
output keyVaultName string = keyVaultName
output postgresServerName string = postgres.outputs.serverName
