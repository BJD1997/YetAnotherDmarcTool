// deploy/azure/modules/apps.bicep
// The api and worker container apps. Each runs the DNSSEC-validating Unbound
// resolver as a sidecar (ACA has no UDP ingress, so DNS_RESOLVER_HOST=127.0.0.1
// over the shared localhost, on DNS_RESOLVER_PORT=5335). Secrets come from Key Vault via the user-assigned
// identity. main.bicep makes this module depend on the migrate deploymentScript,
// so the schema + dmarc_app role exist before these start.

@description('Azure region.')
param location string

@description('Address range of the Container Apps environment subnet — trusted, with ACA ingress, to set X-Forwarded-For.')
param acaSubnetPrefix string
param namePrefix string
param environmentId string
@description('Managed environment default domain (to compute the api FQDN without a self-reference).')
param envDefaultDomain string
param identityId string
param vaultUri string

param appImage string
param resolverImage string

@description('Override the api public URL (e.g. a custom domain). Empty = use the ACA FQDN.')
param publicBaseUrlOverride string = ''

@description('Tier-resolved by the caller (main.bicep) from deploymentSize.')
param apiMinReplicas int
param apiMaxReplicas int
param workerMinReplicas int
param workerMaxReplicas int
@description('Target pending-job count per worker replica for the KEDA Postgres scaler.')
param workerQueueTarget string = '5'
param apiConcurrentRequests string = '50'

// Optional Entra (Azure AD). Client IDs are plain; secrets come from Key Vault
// and are only wired when the corresponding secret was created (see main.bicep).
param entraSsoClientId string = ''
param deployEntraSso bool = false
param deployEntraSsoSecret bool = false
// Optional Google sign-in; the secret comes from Key Vault like Entra's.
param googleSsoClientId string = ''
param deployGoogleSsoSecret bool = false
param oidcAllowPrivateIssuers bool = false
param entraMailClientId string = ''
param deployEntraMail bool = false
param deployEntraMailSecret bool = false

// Optional hosted reporting mailbox (api issues the addresses, worker polls
// the mailbox) and Cloudflare (api creates/removes the DNS authorization
// records; api and worker write hosted DMARC records).
param hostedReportsTenantId string = ''
param hostedReportsMailboxAddress string = ''
param hostedReportsSource string = 'microsoft'
param hostedReportsImapHost string = ''
param hostedReportsImapPort string = '993'
param hostedReportsImapSecurity string = 'ssl'
param hostedReportsImapUsername string = ''
param hostedReportsImapFolder string = 'INBOX'
param hostedReportsImapProcessedFolder string = 'DMARC processed'
param hostedReportsImapAuthservId string = ''
param deployHostedImapSecret bool = false
// Google Workspace report mailboxes: the service account's key (Key Vault).
param deployGoogleMailSecret bool = false
param cloudflareZoneId string = ''
param deployCloudflareSecret bool = false
param hostedDmarcDomain string = ''

// In-app updates: the updater job picks up requests on a schedule (see
// updater.bicep); the job's resource id is fixed by naming.
@description('Show "Run test update" in the admin console.')
param enableTestUpdate bool = false
param updateCheckMinutes int = 15
@secure()
@description('Shared with the updater job: lets it read the version and the request.')
param updaterToken string
@description('Where the STARTTLS result comes from: tls_rpt, probe (needs outbound port 25) or off.')
param starttlsCheckMode string = 'tls_rpt'

@description('Whether a FERNET_KEY was given (optional once Key Vault wraps the key).')
param deployFernetSecret bool
@description('Settings for using the managed identity itself.')
param identityEnv array

var fernetSecrets = deployFernetSecret ? [
  {
    name: 'fernet-key'
    keyVaultUrl: '${vaultUri}secrets/fernet-key'
    identity: identityId
  }
] : []
var fernetEnv = deployFernetSecret ? [
  {
    name: 'FERNET_KEY'
    secretRef: 'fernet-key'
  }
] : []

// STARTTLS_CHECK_ENABLED is set to true explicitly so a v0.1.7 "false" left
// on the app can't override the mode.
var starttlsEnv = [
  {
    name: 'STARTTLS_CHECK_MODE'
    value: starttlsCheckMode
  }
  {
    name: 'STARTTLS_CHECK_ENABLED'
    value: 'true'
  }
]

var cloudflareSecrets = deployCloudflareSecret ? [
  {
    name: 'cloudflare-api-token'
    keyVaultUrl: '${vaultUri}secrets/cloudflare-api-token'
    identity: identityId
  }
] : []

var cloudflareEnv = concat(deployCloudflareSecret ? [
  {
    name: 'CLOUDFLARE_API_TOKEN'
    secretRef: 'cloudflare-api-token'
  }
  {
    name: 'CLOUDFLARE_ZONE_ID'
    value: cloudflareZoneId
  }
] : [], empty(hostedDmarcDomain) ? [] : [
  {
    name: 'HOSTED_DMARC_DOMAIN'
    value: hostedDmarcDomain
  }
])

var hostedReportsEnv = concat(empty(hostedReportsMailboxAddress) ? [] : [
  {
    name: 'HOSTED_REPORTS_TENANT_ID'
    value: hostedReportsTenantId
  }
  {
    name: 'HOSTED_REPORTS_MAILBOX_ADDRESS'
    value: hostedReportsMailboxAddress
  }
  {
    name: 'HOSTED_REPORTS_SOURCE'
    value: hostedReportsSource
  }
], deployHostedImapSecret ? [
  {
    name: 'HOSTED_REPORTS_IMAP_HOST'
    value: hostedReportsImapHost
  }
  {
    name: 'HOSTED_REPORTS_IMAP_PORT'
    value: hostedReportsImapPort
  }
  {
    name: 'HOSTED_REPORTS_IMAP_SECURITY'
    value: hostedReportsImapSecurity
  }
  {
    name: 'HOSTED_REPORTS_IMAP_USERNAME'
    value: hostedReportsImapUsername
  }
  {
    name: 'HOSTED_REPORTS_IMAP_PASSWORD'
    secretRef: 'hosted-imap-password'
  }
  {
    name: 'HOSTED_REPORTS_IMAP_FOLDER'
    value: hostedReportsImapFolder
  }
  {
    name: 'HOSTED_REPORTS_IMAP_PROCESSED_FOLDER'
    value: hostedReportsImapProcessedFolder
  }
  {
    name: 'HOSTED_REPORTS_IMAP_AUTHSERV_ID'
    value: hostedReportsImapAuthservId
  }
] : [], deployGoogleMailSecret ? [
  {
    name: 'GOOGLE_MAIL_SERVICE_ACCOUNT_JSON'
    secretRef: 'google-mail-service-account'
  }
] : [])

// Key Vault references both apps need for the env above.
var mailSourceSecrets = concat(deployHostedImapSecret ? [
  {
    name: 'hosted-imap-password'
    keyVaultUrl: '${vaultUri}secrets/hosted-imap-password'
    identity: identityId
  }
] : [], deployGoogleMailSecret ? [
  {
    name: 'google-mail-service-account'
    keyVaultUrl: '${vaultUri}secrets/google-mail-service-account'
    identity: identityId
  }
] : [])

var apiFqdn = '${namePrefix}-api.${envDefaultDomain}'
var publicBaseUrl = empty(publicBaseUrlOverride) ? 'https://${apiFqdn}' : publicBaseUrlOverride

// resolver sidecar shared by both apps. Port 5335: a container that isn't
// root can't count on port 53 here. The image has a config and a binary for it.
var resolverPort = 5335
var resolverContainer = {
  name: 'resolver'
  image: resolverImage
  command: [
    'unbound-plain'
  ]
  args: [
    '-d'
    '-c'
    '/etc/unbound/unbound-${resolverPort}.conf'
  ]
  resources: {
    cpu: json('0.25')
    memory: '0.5Gi'
  }
  probes: [
    {
      type: 'Liveness'
      tcpSocket: {
        port: resolverPort
      }
      initialDelaySeconds: 10
      periodSeconds: 30
    }
    {
      type: 'Startup'
      tcpSocket: {
        port: resolverPort
      }
      initialDelaySeconds: 1
      periodSeconds: 2
      failureThreshold: 30
    }
  ]
}

// --- api ---

var apiSecrets = concat(
  fernetSecrets,
  [
    {
      name: 'app-database-url'
      keyVaultUrl: '${vaultUri}secrets/app-database-url'
      identity: identityId
    }
    {
      name: 'updater-token'
      value: updaterToken
    }
  ],
  deployEntraSsoSecret ? [
    {
      name: 'entra-sso-client-secret'
      keyVaultUrl: '${vaultUri}secrets/entra-sso-client-secret'
      identity: identityId
    }
  ] : [],
  deployGoogleSsoSecret ? [
    {
      name: 'google-sso-client-secret'
      keyVaultUrl: '${vaultUri}secrets/google-sso-client-secret'
      identity: identityId
    }
  ] : [],
  mailSourceSecrets,
  cloudflareSecrets
)

var apiEnv = concat(
  fernetEnv,
  identityEnv,
  [
    {
      name: 'DATABASE_URL'
      secretRef: 'app-database-url'
    }
    {
      name: 'PUBLIC_BASE_URL'
      value: publicBaseUrl
    }
    {
      name: 'DNS_RESOLVER_HOST'
      value: '127.0.0.1'
    }
    {
      name: 'DNS_RESOLVER_PORT'
      value: string(resolverPort)
    }
    {
      name: 'RATE_LIMIT_BACKEND'
      value: 'postgres'
    }
    {
      // Every request reaches the api through ACA's ingress proxy (peer
      // addresses in 100.100.0.0/16, or the environment's own subnet), which
      // puts the real client in X-Forwarded-For. uvicorn only honours that
      // header from peers listed here — without it every visitor looks like
      // the proxy, in the sign-in log and to the per-IP rate limits.
      name: 'FORWARDED_ALLOW_IPS'
      value: '100.100.0.0/16,${acaSubnetPrefix}'
    }
    {
      // No updater sidecar on ACA: "Update now" starts the updater job
      // instead (updater.bicep); the redeploy command stays the fallback.
      name: 'DEPLOYMENT_PLATFORM'
      value: 'azure-container-apps'
    }
    {
      name: 'AZURE_RESOURCE_GROUP'
      value: resourceGroup().name
    }
    {
      name: 'AZURE_UPDATER_JOB_ID'
      value: resourceId('Microsoft.App/jobs', '${namePrefix}-updater')
    }
    {
      name: 'UPDATER_SHARED_SECRET'
      secretRef: 'updater-token'
    }
    {
      name: 'UPDATE_REHEARSAL_ENABLED'
      value: enableTestUpdate ? 'true' : 'false'
    }
    {
      name: 'UPDATE_CHECK_MINUTES'
      value: string(updateCheckMinutes)
    }
  ],
  deployEntraSso ? [
    {
      name: 'ENTRA_SSO_CLIENT_ID'
      value: entraSsoClientId
    }
  ] : [],
  deployEntraSsoSecret ? [
    {
      name: 'ENTRA_SSO_CLIENT_SECRET'
      secretRef: 'entra-sso-client-secret'
    }
  ] : [],
  deployGoogleSsoSecret ? [
    {
      name: 'GOOGLE_SSO_CLIENT_ID'
      value: googleSsoClientId
    }
    {
      name: 'GOOGLE_SSO_CLIENT_SECRET'
      secretRef: 'google-sso-client-secret'
    }
  ] : [],
  [
    {
      name: 'OIDC_ALLOW_PRIVATE_ISSUERS'
      value: oidcAllowPrivateIssuers ? 'true' : 'false'
    }
  ],
  // The api only needs the mail app's client ID (for the admin-consent
  // links in onboarding); the secret stays with the worker, which does the
  // mailbox syncs.
  deployEntraMail ? [
    {
      name: 'ENTRA_MAIL_CLIENT_ID'
      value: entraMailClientId
    }
  ] : [],
  hostedReportsEnv,
  starttlsEnv,
  cloudflareEnv
)

resource apiApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${namePrefix}-api'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identityId}': {}
    }
  }
  properties: {
    environmentId: environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        transport: 'auto'
        allowInsecure: false
        traffic: [
          {
            latestRevision: true
            weight: 100
          }
        ]
      }
      secrets: apiSecrets
    }
    template: {
      containers: [
        {
          name: 'api'
          image: appImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: apiEnv
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/api/health'
                port: 8000
              }
              initialDelaySeconds: 10
              periodSeconds: 30
            }
          ]
        }
        resolverContainer
      ]
      scale: {
        minReplicas: apiMinReplicas
        maxReplicas: apiMaxReplicas
        rules: [
          {
            name: 'http-concurrency'
            http: {
              metadata: {
                concurrentRequests: apiConcurrentRequests
              }
            }
          }
        ]
      }
    }
  }
}

// --- worker ---

var workerSecrets = concat(
  fernetSecrets,
  mailSourceSecrets,
  cloudflareSecrets,
  [
    {
      name: 'app-database-url'
      keyVaultUrl: '${vaultUri}secrets/app-database-url'
      identity: identityId
    }
    {
      name: 'keda-pg-connection'
      keyVaultUrl: '${vaultUri}secrets/keda-pg-connection'
      identity: identityId
    }
  ],
  deployEntraMailSecret ? [
    {
      name: 'entra-mail-client-secret'
      keyVaultUrl: '${vaultUri}secrets/entra-mail-client-secret'
      identity: identityId
    }
  ] : []
)

var workerEnv = concat(
  fernetEnv,
  identityEnv,
  [
    {
      name: 'DATABASE_URL'
      secretRef: 'app-database-url'
    }
    {
      name: 'DNS_RESOLVER_HOST'
      value: '127.0.0.1'
    }
    {
      name: 'DNS_RESOLVER_PORT'
      value: string(resolverPort)
    }
    {
      name: 'RATE_LIMIT_BACKEND'
      value: 'postgres'
    }
  ],
  deployEntraMail ? [
    {
      name: 'ENTRA_MAIL_CLIENT_ID'
      value: entraMailClientId
    }
  ] : [],
  deployEntraMailSecret ? [
    {
      name: 'ENTRA_MAIL_CLIENT_SECRET'
      secretRef: 'entra-mail-client-secret'
    }
  ] : [],
  hostedReportsEnv,
  starttlsEnv,
  cloudflareEnv
)

resource workerApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${namePrefix}-worker'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identityId}': {}
    }
  }
  properties: {
    environmentId: environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      // no ingress — background worker
      secrets: workerSecrets
    }
    template: {
      containers: [
        {
          name: 'worker'
          image: appImage
          command: [
            'python'
            '-m'
            'app.workers.scheduler'
          ]
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: workerEnv
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/health'
                port: 8080
              }
              initialDelaySeconds: 15
              periodSeconds: 30
            }
            {
              type: 'Startup'
              httpGet: {
                path: '/health'
                port: 8080
              }
              initialDelaySeconds: 5
              periodSeconds: 5
              failureThreshold: 30
            }
          ]
        }
        resolverContainer
      ]
      scale: {
        // min replicas is tier-resolved but always >= 1 so a leader always exists.
        minReplicas: workerMinReplicas
        maxReplicas: workerMaxReplicas
        rules: [
          {
            name: 'pg-queue-depth'
            custom: {
              type: 'postgresql'
              metadata: {
                query: 'SELECT count(*) FROM background_jobs WHERE status = \'pending\' AND run_after <= now()'
                targetQueryValue: workerQueueTarget
              }
              auth: [
                {
                  secretRef: 'keda-pg-connection'
                  triggerParameter: 'connection'
                }
              ]
            }
          }
        ]
      }
    }
  }
}

output apiFqdn string = apiApp.properties.configuration.ingress.fqdn
output apiUrl string = 'https://${apiApp.properties.configuration.ingress.fqdn}'
