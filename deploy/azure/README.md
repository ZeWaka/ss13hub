# Azure deployment

SS13Hub deploys as one Azure Static Web App (the React frontend), one Azure Function App for the API, and one Function App per background job (three of them). All Function Apps are Rust custom handlers running binaries from this repo. Expired sessions are handled by the Mongo TTL index on `sessions.expires_at` plus inline deletion in `validate_session` — no dedicated cleanup job.

## Topology

```
  Azure Static Web Apps            Azure Functions (custom handlers, Linux)
  ┌──────────────────┐             ┌──────────────────────────┐
  │  frontend/dist/  │  browser ─> │  ss13hub-api             │  cargo build --no-default-features --features api --release
  │  (static only)   │  CORS-direct│  bin: ss13hub            │
  └──────────────────┘             └──────────────────────────┘

                                   ┌──────────────────────────┐
                                   │  ss13hub-job-ip-purge    │  cargo build --no-default-features --features job-ip-purge --release
                                   │  bin: job-ip-purge       │  timer: hourly
                                   └──────────────────────────┘
                                   ┌──────────────────────────┐
                                   │  ss13hub-job-topic-poll  │  cargo build --no-default-features --features job-topic-poll --release
                                   │  bin: job-topic-poll     │  timer: every 30s
                                   └──────────────────────────┘
                                   ┌──────────────────────────┐
                                   │  ss13hub-job-scraper-sync│  cargo build --no-default-features --features job-scraper-sync --release
                                   │  bin: job-scraper-sync   │  timer: every minute
                                   └──────────────────────────┘
```

Jobs are *not* reachable from the frontend. They only run on their timer triggers.

The recommended topology is **CORS-direct**: the browser talks straight to the API Function App at its own hostname, and the Static Web App only serves static assets. This keeps API traffic off SWA's bandwidth quota (100 GB/month on the free tier) — the Function App pays for its own egress separately. See the alternative *SWA linked backend* section below for when that tradeoff flips.

## One-time setup

1. **Create the Static Web App** pointing at `frontend/` with output `frontend/dist/`. Set the build env var `VITE_API_BASE_URL=https://ss13hub-api.azurewebsites.net` (substitute your actual Function App hostname). This makes every `fetch` and OAuth redirect from the frontend go directly to the API, bypassing SWA for API traffic entirely.

2. **Pick hostnames.** Two distinct public hostnames matter, and confusing them is the #1 deploy mistake:

   | Purpose | Example | Used by |
   |---|---|---|
   | Frontend (SWA) | `https://ss13hub.example.com` | Users in their browser. Goes into `SS13HUB_SERVER__PUBLIC_URL` because email confirmation links point back into the SPA. |
   | API (Function App) | `https://ss13hub-api.azurewebsites.net` | Frontend `fetch` calls, OAuth provider callbacks. Goes into `VITE_API_BASE_URL` and every `SS13HUB_OAUTH__*__REDIRECT_URI`. |

   The OAuth provider configs (Discord, BAB dev portals) must also whitelist the exact API redirect URIs. Mismatches between provider whitelist, env var, and the URL the browser is sent to cause generic "invalid redirect_uri" errors.

3. **Create 4 Function Apps** on the Linux consumption plan (or Flex Consumption) — one for the API, three for the timer-triggered jobs. Each needs a linked Azure Storage account (Functions uses it for sync-triggers state and timer leases), and should be provisioned in the same region as CosmosDB and the SWA to minimize egress.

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

4. **Do not link the Function App to the Static Web App.** Leave SWA's *APIs → Link* empty. The browser resolves `VITE_API_BASE_URL` directly and CORS gates the request.

## Operational notes

- **Sub-minute timer triggers race across instances.** `job-topic-poll`'s `*/30 * * * * *` schedule does not get a singleton blob lease by default (Functions only enables the monitor for schedules ≥ 1 minute). If its function app ever scales to >1 instance, two instances will fire the same tick simultaneously. Topic poll is idempotent at the DB level but doubles CosmosDB RU consumption. Mitigate by pinning the function app to a single instance (`functionAppScaleLimit: 1` via `az functionapp config set`) or by bumping the schedule to 60s. Same consideration applies to `job-scraper-sync` if you ever drop it below a minute.
- **Rate limiting / abuse protection** happens at the edge, not in the Rust code. Put Azure Front Door with a WAF rate-limit rule in front of the API Function App if you need throttling. The in-app API has `authLevel: anonymous` and no built-in rate limiter — that's intentional because a per-instance limiter would scale weirdly on Functions consumption.
- **OAuth provider whitelists.** Discord / BAB dev portals each need the `SS13HUB_OAUTH__*__REDIRECT_URI` URL added to their allowed redirect list. These are client-side in the provider's config, not in our env. Changing the API hostname means updating both sides.
- **Database index management.** `db::init_indexes` checks a schema-version marker in the `schema_versions` collection and runs the full create-index sweep only when the stored version differs from `db::INDEX_VERSION`. Warm cold starts only pay for one round-trip. Bump `INDEX_VERSION` when you change the index set, otherwise the new indexes won't roll out.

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

### Building locally (optional)

If you need to test a build without cutting a release:

```bash
cargo build --release --no-default-features --features api --bin ss13hub
```

Same pattern for each job (`--features job-ip-purge --bin job-ip-purge`, etc.). These builds use your host's glibc by default — fine for local testing, but produce the release zips via the workflow for anything going to Azure since CI builds against the static musl target.
