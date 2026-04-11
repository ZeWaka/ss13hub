# Azure deployment

SS13Hub deploys as one Azure Static Web App (the React frontend), one Azure Function App for the API, and one Function App per background job (three of them). All Function Apps are Rust custom handlers running binaries from this repo.

## Topology

Jobs are *not* reachable from the frontend. They only run on their timer triggers.

The browser talks straight to the API Function App at its own hostname, and the Static Web App only serves static assets. This keeps API traffic off SWA's bandwidth quota (100 GB/month on the free tier) — the Function App pays for its own egress separately.

## One-time setup

1. **Create the Static Web App** pointing at `frontend/` with output `frontend/dist/`. Set the build env var `VITE_API_BASE_URL=https://ss13hub-api.azurewebsites.net` (substitute your actual Function App hostname). This makes every `fetch` and OAuth redirect from the frontend go directly to the API, bypassing SWA for API traffic entirely.

2. **Create 4 Function Apps** on the Linux consumption plan (or Flex Consumption) — one for the API, three for the timer-triggered jobs. Each needs a linked Azure Storage account (Functions uses it for sync-triggers state and timer leases), and should be provisioned in the same region as CosmosDB and the SWA to minimize egress.

   **Functions runtime app settings** (set automatically when you create the function app via `az functionapp create`, but verify):

   ```
   FUNCTIONS_WORKER_RUNTIME=custom
   FUNCTIONS_EXTENSION_VERSION=~4
   AzureWebJobsStorage=<storage account connection string>
   WEBSITE_RUN_FROM_PACKAGE=1
   APPLICATIONINSIGHTS_CONNECTION_STRING=<app insights connection string>
   ```

   `WEBSITE_RUN_FROM_PACKAGE=1` makes zip deploy mount the package read-only, shaving seconds off cold start. `APPLICATIONINSIGHTS_CONNECTION_STRING` makes stdout from the Rust `tracing` layer flow into Application Insights for querying.

   **SS13Hub app settings** (same for every function app — use `az functionapp config appsettings set --settings @settings.json` or Bicep):

   ```
   SS13HUB_DATABASE__URL=mongodb://...              # CosmosDB connection string
   SS13HUB_DATABASE__NAME=ss13hub
   SS13HUB_SERVER__PUBLIC_URL=https://ss13hub.example.com
   SS13HUB_EMAIL__PROVIDER=resend
   SS13HUB_EMAIL__API_KEY=...
   SS13HUB_EMAIL__FROM_ADDRESS=noreply@ss13hub.example.com
   SS13HUB_OAUTH__DISCORD__CLIENT_ID=...
   SS13HUB_OAUTH__DISCORD__CLIENT_SECRET=...
   SS13HUB_OAUTH__DISCORD__REDIRECT_URI=https://ss13hub-api.azurewebsites.net/api/auth/oauth/discord/callback
   SS13HUB_HCAPTCHA__SITE_KEY=...
   SS13HUB_HCAPTCHA__SECRET_KEY=...
   ```

   **API-only additions:**
   ```
   SS13HUB_CORS__ALLOWED_ORIGINS=["https://ss13hub.example.com"]
   ```
   Empty list rejects every cross-origin request — fail-closed by design. Include every hostname the frontend is served from (apex domain, www, preview deployments, etc.).

   **Key Vault references for secrets.** Instead of putting secret values directly in app settings, reference them from an Azure Key Vault using the `@Microsoft.KeyVault(SecretUri=...)` syntax. Enable system-assigned managed identity on each function app and grant it `get` + `list` on the vault. Example:

   ```
   SS13HUB_DATABASE__URL=@Microsoft.KeyVault(SecretUri=https://ss13hub-kv.vault.azure.net/secrets/cosmos-conn/)
   ```

## Deploying

Ready-to-deploy zips are built by [`.github/workflows/release.yml`](../../.github/workflows/release.yml) on every `v*` tag push (and on manual workflow dispatch). Each zip contains:

- the statically-linked Rust binary (musl target, no libc / libssl runtime deps)
- `host.json`
- the function subdirectories (e.g. `Proxy/` for the API, `IpPurgeTimer/` for the ip-purge job)

The zip structure is exactly what Azure Functions' zip-deploy flow expects. One zip per function app:

| Zip | Function App |
|---|---|
| `ss13hub-api.zip` | `ss13hub-api` |
| `ss13hub-job-ip-purge.zip` | `ss13hub-job-ip-purge` |
| `ss13hub-job-topic-poll.zip` | `ss13hub-job-topic-poll` |
| `ss13hub-job-scraper-sync.zip` | `ss13hub-job-scraper-sync` |

### Deploy steps

1. Grab the latest release from the [GitHub Releases page](../../../../releases) (or trigger the Release workflow manually and download the workflow artifacts).
2. For each function app, upload its zip:

   ```bash
   az functionapp deployment source config-zip \
     --resource-group <rg> \
     --name ss13hub-api \
     --src ss13hub-api.zip
   ```

3. Verify the deploy with `az functionapp log tail --resource-group <rg> --name ss13hub-api` and a couple of test requests.
