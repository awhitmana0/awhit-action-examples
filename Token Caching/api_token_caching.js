/**
 * Auth0 Post-Login Action: External API Call with Cached Client Credentials
 * 
 * Features:
 * - Client Credentials Grant flow to acquire external API token.
 * - Token caching via Auth0 `api.cache` to reduce latency and avoid rate limits.
 * - Expiration safety buffer (proactive token renewal before hard expiration).
 * - Error handling & fallback logic.
 * 
 * ============================================================================
 * REQUIRED ACTION SECRETS (Configure in Auth0 Dashboard -> Actions -> Secrets):
 * ============================================================================
 * 
 * 1. AUTH_SERVER_TOKEN_URL (Required)
 *    - Description: The OAuth 2.0 token endpoint URL for requesting tokens.
 *    - Example: "https://your-tenant.us.auth0.com/oauth/token"
 * 
 * 2. CLIENT_ID (Required)
 *    - Description: Client ID of the Machine-to-Machine (M2M) app registered in the auth server.
 *    - Example: "aBc123XyZ4567890abcdef"
 * 
 * 3. CLIENT_SECRET (Required)
 *    - Description: Client Secret for the M2M app used for authentication.
 *    - Example: "secret_1234567890abcdefghijklmnopqrstuvwxyz"
 * 
 * 4. EXTERNAL_API_BASE_URL (Required)
 *    - Description: Direct URL of the downstream API endpoint you intend to call.
 *    - Example: "https://api.example.com/v1/user-data"
 * 
 * 5. API_AUDIENCE (Optional)
 *    - Description: Target API Audience identifier if your OAuth server requires an `audience` parameter.
 *    - Example: "https://api.example.com"
 * ============================================================================
 */

const CACHE_KEY = 'external_api_client_credentials_token';
// Refresh token if it expires in less than 60 seconds to prevent race conditions
const TOKEN_SAFETY_MARGIN_SECONDS = 60;

// WARNING: Never deploy with DEBUG = true — it will write client_secret and Bearer tokens to Auth0 logs.
// To enable in production without a code change, gate on an Action Secret: event.secrets?.DEBUG_MODE === 'true'
const DEBUG = false;

/**
 * Logs a cURL command representation of an outgoing HTTP request when DEBUG is true.
 * 
 * @param {string} method - HTTP method (GET, POST, etc.)
 * @param {string} url - Target endpoint URL
 * @param {Object} [headers={}] - Request headers map
 * @param {Object|string} [body=null] - Optional request payload
 */
function logCurlRequest(method, url, headers = {}, body = null) {
  if (!DEBUG) return;

  let curl = `curl -X ${method.toUpperCase()} "${url}"`;

  if (headers && Object.keys(headers).length > 0) {
    Object.entries(headers).forEach(([key, value]) => {
      curl += ` \\\n  -H "${key}: ${value}"`;
    });
  }

  if (body) {
    const bodyStr = typeof body === 'string' ? body : JSON.stringify(body);
    curl += ` \\\n  -d '${bodyStr}'`;
  }

  console.log(`\n[DEBUG cURL Request]\n${curl}\n`);
}

/**
 * Main Auth0 Post-Login Action Handler
 * @param {Event} event - Auth0 Event object
 * @param {PostLoginAPI} api - Auth0 Action API object
 */
exports.onExecutePostLogin = async (event, api) => {
  try {
    // 1. Obtain a valid access token (either from api.cache or fetched fresh)
    const accessToken = await getValidAccessToken(event, api);

    // 2. Call external API using the token
    const userProfileData = await fetchExternalUserProfile(accessToken, event);

    // 3. Perform desired action (e.g., add custom claims to ID/Access Token or set user metadata)
    if (userProfileData && userProfileData.role) {
      api.idToken.setCustomClaim('https://mycompany.com/external_role', userProfileData.role);
      api.user.setUserMetadata('external_status', userProfileData.status);
    }

  } catch (error) {
    // Log error securely without leaking secrets
    console.error('Failed executing post-login external API sync:', error.message);
    
    // Choose behavior on failure:
    // Option A: Allow login to proceed gracefully despite failure
    // Option B: Block login if external API call is critical:
    // api.access.deny('Unable to synchronize user profile from external system.');
  }
};

/**
 * Retrieves a valid access token. Tries `api.cache` first; if missing or stale,
 * requests a new token via Client Credentials flow and caches it.
 * 
 * @param {Event} event 
 * @param {PostLoginAPI} api 
 * @returns {Promise<string>} Valid Access Token
 */
async function getValidAccessToken(event, api) {
  // Check cache first
  const cachedToken = getCachedToken(api);
  if (cachedToken) {
    console.log('[Cache Hit] Valid token found in api.cache.');
    return cachedToken;
  }

  console.log('[Cache Miss/Stale] Requesting new client credentials token...');
  
  // Fetch fresh token from auth server
  const tokenResponse = await requestClientCredentialsToken(event);

  // Store in api.cache with calculated TTL
  cacheToken(api, tokenResponse.access_token, tokenResponse.expires_in);

  return tokenResponse.access_token;
}

/**
 * Reads token from Auth0 Actions cache.
 * 
 * @param {PostLoginAPI} api 
 * @returns {string|null} Token string or null if absent/invalid
 */
function getCachedToken(api) {
  try {
    const record = api.cache.get(CACHE_KEY);
    // api.cache.get returns { value: "..." } if item exists and hasn't expired
    if (record && record.value) {
      return record.value;
    }
  } catch (err) {
    console.warn('Warning: Failed reading from api.cache:', err.message);
  }
  return null;
}

/**
 * Stores token in Auth0 Actions cache with adjusted TTL safety margin.
 * 
 * @param {PostLoginAPI} api 
 * @param {string} token - The access token string
 * @param {number} expiresInSeconds - Token expiry lifetime from OAuth response
 */
function cacheToken(api, token, expiresInSeconds) {
  try {
    const adjustedSeconds = expiresInSeconds - TOKEN_SAFETY_MARGIN_SECONDS;
    if (adjustedSeconds < 10) {
      console.warn(`Token expires_in (${expiresInSeconds}s) is too short to apply safety margin; caching for minimum 10s.`);
    }
    const safeLifetimeSeconds = Math.max(adjustedSeconds, 10);
    const ttlMilliseconds = safeLifetimeSeconds * 1000;

    // api.cache.set(key, value, { ttl: milliseconds })
    const result = api.cache.set(CACHE_KEY, token, { ttl: ttlMilliseconds });

    if (result.type === 'error') {
      console.warn('Failed to store token in api.cache:', result.code);
    } else {
      console.log(`Token cached successfully for ${safeLifetimeSeconds}s.`);
    }
  } catch (err) {
    console.warn('Warning: Exception while setting api.cache:', err.message);
  }
}

/**
 * Requests an OAuth 2.0 Access Token using the Client Credentials Grant.
 * 
 * @param {Event} event 
 * @returns {Promise<{ access_token: string, expires_in: number }>}
 */
async function requestClientCredentialsToken(event) {
  // Safely access secrets using optional chaining on event.secrets
  const tokenUrl = event.secrets?.AUTH_SERVER_TOKEN_URL;
  const clientId = event.secrets?.CLIENT_ID;
  const clientSecret = event.secrets?.CLIENT_SECRET;
  const audience = event.secrets?.API_AUDIENCE;

  if (!tokenUrl || !clientId || !clientSecret) {
    throw new Error('Missing or incomplete Auth0 Action secrets (AUTH_SERVER_TOKEN_URL, CLIENT_ID, CLIENT_SECRET).');
  }

  const payload = {
    grant_type: 'client_credentials',
    client_id: clientId,
    client_secret: clientSecret,
    ...(audience && { audience })
  };

  const headers = {
    'Content-Type': 'application/json'
  };

  // Print cURL command for debugging token request
  logCurlRequest('POST', tokenUrl, headers, payload);

  // Node 18+ native global fetch available in Auth0 Actions environment
  const response = await fetch(tokenUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(8000)
  });

  if (!response.ok) {
    const errorBody = await response.text();
    if (DEBUG) {
      console.error(`[DEBUG Token Error] HTTP ${response.status} Body:`, errorBody);
    }
    throw new Error(`Client Credentials grant failed [HTTP ${response.status}]: ${errorBody}`);
  }

  const data = await response.json();

  if (!data.access_token) {
    throw new Error('OAuth token response missing access_token.');
  }

  return {
    access_token: data.access_token,
    expires_in: data.expires_in || 3600 // Default to 1 hr if not specified
  };
}

/**
 * Uses the Bearer token to call your external downstream API endpoint.
 *
 * @param {string} accessToken - Bearer access token
 * @param {Event} event
 * @returns {Promise<Object>} API JSON payload
 */
async function fetchExternalUserProfile(accessToken, event) {
  // Safely access secret with optional chaining
  const endpoint = event.secrets?.EXTERNAL_API_BASE_URL;
  if (!endpoint) {
    throw new Error('Secret EXTERNAL_API_BASE_URL is missing or not configured.');
  }

  const headers = {
    'Authorization': `Bearer ${accessToken}`,
    'Accept': 'application/json'
  };

  // Print cURL command for debugging external API request
  logCurlRequest('GET', endpoint, headers);

  const response = await fetch(endpoint, {
    method: 'GET',
    headers,
    signal: AbortSignal.timeout(8000)
  });

  if (!response.ok) {
    const responseText = await response.text();
    if (DEBUG) {
      console.error(`[DEBUG API Error] Failed GET ${endpoint} | HTTP ${response.status} | Body:`, responseText);
    }
    throw new Error(`External API fetch failed [HTTP ${response.status}]. Server response: ${responseText}`);
  }

  return await response.json();
}