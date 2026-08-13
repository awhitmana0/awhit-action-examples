# awhit-action-examples

A personal reference library of Auth0 Action implementations for common patterns I encounter across projects. Each example is self-contained, production-oriented, and includes its own detailed README.

---

## Actions

### [External API Sync with Token Caching](./Token%20Caching/)

Calls a downstream external API during the Post-Login flow using the OAuth 2.0 Client Credentials Grant, caching the M2M token via `api.cache` to minimize latency on repeated logins. Enriches the user's session with data returned from the API.
