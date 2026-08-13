# Auth0 Post-Login Action: External API Sync with Cached Client Credentials

This Action calls a downstream external API during a user's login flow using the OAuth 2.0 Client Credentials Grant. M2M access tokens are cached using Auth0's native `api.cache` API to minimize latency and reduce token requests against rate limits.

## Architecture & How It Works

1. **User Login Triggered** — Auth0 executes the Post-Login Action when an end-user authenticates.
2. **Cache Check (`api.cache`)** — The Action attempts to retrieve an existing token via `api.cache.get()`.
   - **Cache Hit** — Valid non-expired token found; reused immediately.
   - **Cache Miss / Stale** — No cached token; proceed to fetch a new one.
3. **Token Acquisition (Client Credentials Grant)** — HTTP POST to `AUTH_SERVER_TOKEN_URL` with `client_id`, `client_secret`, and optional `audience`.
4. **Token Caching** — The acquired `access_token` is stored in `api.cache` with a TTL equal to `expires_in` minus a 60-second safety margin buffer.
5. **Downstream API Call** — HTTP GET to `EXTERNAL_API_BASE_URL` using the Bearer token.
6. **Token/Profile Enrichment** — API response is processed; custom claims or user metadata are attached to the login session.

## Key Features

- **Token Caching (`api.cache`)** — Reuses M2M tokens across login executions until near-expiration, reducing OAuth round-trips.
- **Safety Margin Buffer** — Subtracts 60 seconds from the token lifetime before caching to prevent mid-flight expiry. Logs a warning if the token's `expires_in` is too short for the margin to apply.
- **Request Timeouts** — Both the token request and the downstream API call enforce an 8-second abort timeout, preventing the login flow from stalling on an unresponsive upstream.
- **cURL Debug Logging** — Set `DEBUG = true` locally to log outgoing requests as executable cURL commands in Auth0 real-time logs. **Do not deploy with `DEBUG = true`** — it will write `client_secret` and Bearer tokens to logs.
- **Safe Secret Access** — Uses optional chaining (`event.secrets?.SECRET_NAME`) to prevent runtime crashes if secrets are misconfigured.

## Action Secrets Configuration

In the Auth0 Dashboard, go to **Actions > Library > Custom Actions > (Your Action) > Secrets** and add:

| Secret Name | Required | Example Value | Description |
|---|---|---|---|
| `AUTH_SERVER_TOKEN_URL` | Yes | `https://auth.example.com/oauth/token` | OAuth 2.0 token endpoint for the M2M token. |
| `CLIENT_ID` | Yes | `aBc123XyZ4567890` | Client ID of your M2M application. |
| `CLIENT_SECRET` | Yes | `sec_9876543210qwerty` | Client Secret of your M2M application. |
| `EXTERNAL_API_BASE_URL` | Yes | `https://api.example.com/v1/user-data` | Full URL of the downstream API endpoint to call. |
| `API_AUDIENCE` | No | `https://api.example.com` | Audience parameter, if required by your authorization server. |

## Debugging

To inspect outbound requests and diagnose HTTP errors, set the debug constant near the top of the file:

```js
const DEBUG = true;
```

**This must be `false` before deploying to production.** When enabled, Auth0 real-time logs will display pre-formatted cURL commands for both the token exchange and API request, including sensitive values.

```
[DEBUG cURL Request]
curl -X POST "https://auth.example.com/oauth/token" \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"client_credentials","client_id":"...","client_secret":"..."}'

[DEBUG cURL Request]
curl -X GET "https://api.example.com/v1/user-data" \
  -H "Authorization: Bearer eyJhbGci..." \
  -H "Accept: application/json"
```

## Failure Modes & Error Handling

By default, if the external API call fails, the Action logs the error and allows the login to complete (Option A). If the external API response is critical for access control, uncomment Option B in the handler:

```js
// Option B: Block login on failure
api.access.deny('Unable to synchronize user profile from external system.');
```
