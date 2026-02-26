import express from "express";
import crypto from "crypto";
import { createProxyMiddleware } from "http-proxy-middleware";
import { fetch } from "undici";
import { execFileSync } from "node:child_process";
import { z } from "zod";

/**
 * MCP Auth Proxy / Token Broker
 *
 * - Discovers OAuth endpoints via MCP Protected Resource Metadata (PRM) when possible
 * - Uses Authorization Code + PKCE for first login
 * - Stores refresh_token in macOS Keychain
 * - Auto refreshes access_token and injects Authorization header for upstream MCP calls
 *
 * References:
 * - MCP Authorization tutorial + spec describes 401 with WWW-Authenticate/resource_metadata and Bearer usage
 */

const Env = z.object({
  PORT: z.coerce.number().default(5177),
  BIND: z.string().default("127.0.0.1"),

  // The real upstream MCP server base URL, e.g. https://craft.example.com/mcp
  UPSTREAM_MCP_URL: z.string().url(),

  // Optional overrides (if discovery fails you can provide these)
  AUTHORIZATION_ENDPOINT: z.string().url().optional(),
  TOKEN_ENDPOINT: z.string().url().optional(),
  ISSUER: z.string().url().optional(),

  // OAuth client_id (many MCP servers use a public client)
  CLIENT_ID: z.string().min(1).default("mcp-auth-proxy"),
  CLIENT_SECRET: z.string().optional(),
  AUTO_REGISTER_CLIENT: z
    .string()
    .optional()
    .transform((v) => (v == null ? true : v.toLowerCase() !== "false")),

  // Scopes (if you know them). If omitted, we try to use scopes_supported from PRM, else fallback.
  SCOPES: z.string().optional(),

  // Optional public base URL used for redirect_uri (useful when BIND=0.0.0.0)
  PUBLIC_BASE_URL: z.string().url().optional(),

  // Keychain service name
  KEYCHAIN_SERVICE: z.string().default("mcp-auth-proxy-refresh-token"),

  // Where the OAuth redirect returns to (local)
  REDIRECT_PATH: z.string().startsWith("/").default("/oauth/callback"),

  // Which upstream path to probe for auth discovery (often /mcp)
  PROBE_PATH: z.string().default(""), // appended to UPSTREAM_MCP_URL
}).parse(process.env);
const UPSTREAM_MCP_URL = Env.UPSTREAM_MCP_URL;

const app = express();
app.use((req, res, next) => {
  // Some MCP clients probe with URLs like //mcp; normalize to keep routing predictable.
  req.url = req.url.replace(/^\/{2,}/, "/");
  next();
});

const LOGIN_STATE_TTL_MS = 10 * 60 * 1000;
const OAUTH_DISCOVERY_CACHE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TOKEN_LEEWAY_MS = 5 * 60 * 1000;
const PROACTIVE_REFRESH_INTERVAL_MS = 45 * 60 * 1000;
let authOverrideWarningLogged = false;
let lastDiscoveryDebug = null;
let lastProxyDebug = null;

/** --------- macOS Keychain helpers --------- */
function keychainSet(service, account, secret) {
  // -U updates existing
  execFileSync("security", ["add-generic-password", "-a", account, "-s", service, "-w", secret, "-U"], {
    stdio: ["ignore", "ignore", "ignore"],
  });
}

function keychainGet(service, account) {
  try {
    const out = execFileSync("security", ["find-generic-password", "-a", account, "-s", service, "-w"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return out.trim();
  } catch {
    return null;
  }
}

function keychainDelete(service, account) {
  try {
    execFileSync("security", ["delete-generic-password", "-a", account, "-s", service], {
      stdio: ["ignore", "ignore", "ignore"],
    });
  } catch {
    // ignore
  }
}

/** --------- PKCE helpers --------- */
function base64url(buf) {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function makePKCE() {
  const verifier = base64url(crypto.randomBytes(32));
  const challenge = base64url(sha256(verifier));
  return { verifier, challenge };
}

function getPublicBaseUrl() {
  return (Env.PUBLIC_BASE_URL || `http://127.0.0.1:${Env.PORT}`).replace(/\/$/, "");
}

function buildRedirectUri() {
  return `${getPublicBaseUrl()}${Env.REDIRECT_PATH}`;
}

function getResource(oauth) {
  return oauth.resource || UPSTREAM_MCP_URL;
}

function looksLikePlaceholderUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    return u.hostname === "..." || urlStr.includes("...");
  } catch {
    return true;
  }
}

function buildScopes(oauth) {
  if (Env.SCOPES) return Env.SCOPES;

  if (Array.isArray(oauth.scopes_supported) && oauth.scopes_supported.length > 0) {
    const supported = new Set(oauth.scopes_supported);
    const preferred = ["mcp:tools", "mcp:resources", "offline_access"].filter((s) =>
      supported.has(s)
    );
    if (preferred.length > 0) return preferred.join(" ");
  }

  // Request offline_access by default to maximize chance of getting refresh_token.
  return "mcp:tools mcp:resources offline_access";
}

function logAuthOverrideWarningOnce(msg) {
  if (authOverrideWarningLogged) return;
  authOverrideWarningLogged = true;
  console.warn(msg);
}

function isHttpUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

function uniqueUrls(urls) {
  return [...new Set(urls.filter(isHttpUrl))];
}

function derivePrmUrlsFromResource(resourceUrl) {
  const u = new URL(resourceUrl);
  const path = u.pathname.replace(/\/+$/, "");
  const origin = u.origin;

  const candidates = [];
  if (path && path !== "/") candidates.push(`${origin}/.well-known/oauth-protected-resource${path}`);
  candidates.push(`${origin}/.well-known/oauth-protected-resource`);
  if (path && path !== "/") candidates.push(`${origin}${path}/.well-known/oauth-protected-resource`);
  return uniqueUrls(candidates);
}

function extractPrmUrlsFromWwwAuthenticate(wwwAuth) {
  const directMatches = [
    ...wwwAuth.matchAll(/(?:resource_metadata|resource_metadata_uri)="([^"]+)"/gi),
  ].map((m) => m[1]);
  const resourceMatches = [...wwwAuth.matchAll(/\bresource="([^"]+)"/gi)].map((m) => m[1]);

  const derivedFromResources = resourceMatches.flatMap((url) => {
    if (!isHttpUrl(url)) return [];
    if (url.includes("/.well-known/oauth-protected-resource")) return [url];
    return derivePrmUrlsFromResource(url);
  });

  return uniqueUrls([...directMatches, ...derivedFromResources]);
}

function inferCraftOAuthConfig(upstreamUrl) {
  try {
    const u = new URL(upstreamUrl);
    const m = u.pathname.match(/^\/links\/([^/]+)\/mcp\/?$/);
    if (u.hostname !== "mcp.craft.do" || !m) return null;

    const linkId = m[1];
    const base = `${u.origin}/links/${linkId}/auth`;
    return {
      issuer: base,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      registration_endpoint: `${base}/register`,
      scopes_supported: ["mcp:tools", "mcp:resources", "offline_access"],
      resource: upstreamUrl,
    };
  } catch {
    return null;
  }
}

/** --------- OAuth discovery via MCP PRM --------- */
async function discoverFromMcp() {
  const debug = { startedAt: new Date().toISOString(), attempts: [] };
  const record = (type, url, ok, status, note) => {
    debug.attempts.push({ type, url, ok, status: status ?? null, note: note || null });
  };

  // Try hitting upstream and common MCP path variants.
  // Expect 401 with WWW-Authenticate: Bearer ... resource_metadata=".../.well-known/oauth-protected-resource"
  const baseProbe = new URL(UPSTREAM_MCP_URL);
  const probeUrls = [];
  if (Env.PROBE_PATH) {
    const forced = new URL(baseProbe.toString());
    forced.pathname = forced.pathname.replace(/\/$/, "") + "/" + Env.PROBE_PATH.replace(/^\//, "");
    probeUrls.push(forced.toString());
  } else {
    probeUrls.push(baseProbe.toString());
    if (!/\/mcp\/?$/.test(baseProbe.pathname)) {
      const withMcp = new URL(baseProbe.toString());
      withMcp.pathname = withMcp.pathname.replace(/\/$/, "") + "/mcp";
      probeUrls.push(withMcp.toString());
    }
  }

  const prmCandidates = new Set();
  for (const probeUrl of uniqueUrls(probeUrls)) {
    for (const derived of derivePrmUrlsFromResource(probeUrl)) prmCandidates.add(derived);
    try {
      const res = await fetch(probeUrl, {
        method: "GET",
        redirect: "manual",
        headers: { accept: "application/json" },
      });
      const wwwAuth = res.headers.get("www-authenticate") || "";
      record("probe", probeUrl, true, res.status, wwwAuth ? "www-authenticate present" : "no www-authenticate");
      for (const prmUrl of extractPrmUrlsFromWwwAuthenticate(wwwAuth)) prmCandidates.add(prmUrl);
    } catch (e) {
      record("probe", probeUrl, false, null, String(e?.message || e));
    }
  }

  let selectedPrm = null;
  for (const prmUrl of uniqueUrls([...prmCandidates])) {
    try {
      const prmRes = await fetch(prmUrl, { headers: { accept: "application/json" } });
      if (!prmRes.ok) {
        record("prm", prmUrl, false, prmRes.status, "non-2xx");
        continue;
      }
      const prm = await prmRes.json();
      const authServers = prm?.authorization_servers;
      if (!Array.isArray(authServers) || authServers.length === 0) {
        record("prm", prmUrl, false, prmRes.status, "missing authorization_servers");
        continue;
      }
      selectedPrm = { prm, prmUrl };
      record("prm", prmUrl, true, prmRes.status, "selected");
      break;
    } catch (e) {
      record("prm", prmUrl, false, null, String(e?.message || e));
    }
  }

  if (!selectedPrm) {
    lastDiscoveryDebug = debug;
    return null;
  }

  const { prm } = selectedPrm;
  const issuer = prm.authorization_servers[0];

  // Try OIDC discovery first, else OAuth AS metadata
  const oidc = new URL("/.well-known/openid-configuration", issuer).toString();
  let meta = null;

  try {
    const oidcRes = await fetch(oidc, { method: "GET", headers: { accept: "application/json" } });
    if (oidcRes.ok) {
      meta = await oidcRes.json();
      record("as-meta", oidc, true, oidcRes.status, "openid-configuration");
    } else {
      record("as-meta", oidc, false, oidcRes.status, "openid-configuration non-2xx");
    }
  } catch (e) {
    record("as-meta", oidc, false, null, String(e?.message || e));
  }

  if (!meta?.authorization_endpoint || !meta?.token_endpoint) {
    const oauthMeta = new URL("/.well-known/oauth-authorization-server", issuer).toString();
    try {
      const oauthRes = await fetch(oauthMeta, { method: "GET", headers: { accept: "application/json" } });
      if (oauthRes.ok) {
        meta = await oauthRes.json();
        record("as-meta", oauthMeta, true, oauthRes.status, "oauth-authorization-server");
      } else {
        record("as-meta", oauthMeta, false, oauthRes.status, "oauth-authorization-server non-2xx");
      }
    } catch (e) {
      record("as-meta", oauthMeta, false, null, String(e?.message || e));
    }
  }

  if (!meta?.authorization_endpoint || !meta?.token_endpoint) {
    lastDiscoveryDebug = debug;
    return null;
  }

  lastDiscoveryDebug = debug;
  return {
    issuer,
    authorization_endpoint: meta.authorization_endpoint,
    token_endpoint: meta.token_endpoint,
    registration_endpoint: meta.registration_endpoint || null,
    scopes_supported: Array.isArray(prm.scopes_supported) ? prm.scopes_supported : null,
    resource: prm.resource,
  };
}

/** --------- Token state (in-memory access token; refresh in keychain) --------- */
const account = process.env.USER || "user";
const tokenState = {
  access_token: null,
  expires_at_ms: 0,
  token_type: "Bearer",
  refreshed_at_ms: 0,
};

function hasValidAccessToken(leewayMs = ACCESS_TOKEN_LEEWAY_MS) {
  return Boolean(tokenState.access_token) && Date.now() + leewayMs < tokenState.expires_at_ms;
}

function getStoredRefreshToken() {
  return keychainGet(Env.KEYCHAIN_SERVICE, account);
}

function hasStoredRefreshToken() {
  return Boolean(getStoredRefreshToken());
}

/** --------- Build endpoints --------- */
let discoveredOAuthCache = null;
let discoveredOAuthCacheAtMs = 0;

async function getOAuthConfig() {
  const hasAuthOverride = Boolean(Env.AUTHORIZATION_ENDPOINT);
  const hasTokenOverride = Boolean(Env.TOKEN_ENDPOINT);

  // Prefer explicit env overrides only when both endpoints are valid and non-placeholder.
  if (hasAuthOverride && hasTokenOverride) {
    if (looksLikePlaceholderUrl(Env.AUTHORIZATION_ENDPOINT) || looksLikePlaceholderUrl(Env.TOKEN_ENDPOINT)) {
      logAuthOverrideWarningOnce(
        "Ignoring AUTHORIZATION_ENDPOINT/TOKEN_ENDPOINT because they look like placeholders. Falling back to OAuth discovery."
      );
    } else {
      return {
        issuer: Env.ISSUER || null,
        authorization_endpoint: Env.AUTHORIZATION_ENDPOINT,
        token_endpoint: Env.TOKEN_ENDPOINT,
        registration_endpoint: null,
        scopes_supported: null,
        resource: UPSTREAM_MCP_URL,
      };
    }
  } else if (hasAuthOverride || hasTokenOverride) {
    logAuthOverrideWarningOnce(
      "Ignoring OAuth endpoint overrides because only one of AUTHORIZATION_ENDPOINT/TOKEN_ENDPOINT is set. Falling back to OAuth discovery."
    );
  }

  if (discoveredOAuthCache && Date.now() - discoveredOAuthCacheAtMs < OAUTH_DISCOVERY_CACHE_TTL_MS) {
    return discoveredOAuthCache;
  }

  const discovered = await discoverFromMcp();
  if (discovered) {
    discoveredOAuthCache = discovered;
    discoveredOAuthCacheAtMs = Date.now();
    return discovered;
  }

  const inferredCraft = inferCraftOAuthConfig(UPSTREAM_MCP_URL);
  if (inferredCraft) {
    logAuthOverrideWarningOnce(
      `OAuth discovery failed; using inferred Craft OAuth endpoints: ${inferredCraft.authorization_endpoint}`
    );
    return inferredCraft;
  }

  throw new Error(
    "OAuth discovery failed. Ensure UPSTREAM_MCP_URL points to your actual Craft MCP endpoint (often includes /links/<id>/mcp), or set AUTHORIZATION_ENDPOINT and TOKEN_ENDPOINT explicitly."
  );
}

const OAUTH_CLIENT_KEYCHAIN_SERVICE = `${Env.KEYCHAIN_SERVICE}-oauth-client`;

function getOAuthClientCacheAccount() {
  const hash = crypto.createHash("sha256").update(UPSTREAM_MCP_URL).digest("hex");
  return `oauth-client:${hash}`;
}

function getCachedOAuthClient() {
  const raw = keychainGet(OAUTH_CLIENT_KEYCHAIN_SERVICE, getOAuthClientCacheAccount());
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed?.client_id) return null;
    return parsed;
  } catch {
    return null;
  }
}

function setCachedOAuthClient(client) {
  keychainSet(OAUTH_CLIENT_KEYCHAIN_SERVICE, getOAuthClientCacheAccount(), JSON.stringify(client));
}

function inferClientAuthMethod(client) {
  if (client?.token_endpoint_auth_method) return client.token_endpoint_auth_method;
  return client?.client_secret ? "client_secret_post" : "none";
}

function applyTokenClientAuth(params, headers, client) {
  params.set("client_id", client.client_id);
  const method = inferClientAuthMethod(client);
  if (!client.client_secret) return;

  if (method === "client_secret_basic") {
    const basic = Buffer.from(`${client.client_id}:${client.client_secret}`).toString("base64");
    headers.authorization = `Basic ${basic}`;
    return;
  }
  if (method === "client_secret_post") {
    params.set("client_secret", client.client_secret);
  }
}

async function registerOAuthClient(oauth) {
  if (!oauth.registration_endpoint) {
    throw new Error(
      "OAuth server rejected current client_id and does not expose registration_endpoint. Set CLIENT_ID to a valid value."
    );
  }

  const payload = {
    client_name: "mcp-auth-proxy",
    redirect_uris: [buildRedirectUri()],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
  };

  const resp = await fetch(oauth.registration_endpoint, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(payload),
  });

  if (!resp.ok) {
    const t = await resp.text();
    throw new Error(`OAuth client registration failed: ${resp.status} ${t}`);
  }

  const json = await resp.json();
  if (!json.client_id) {
    throw new Error("OAuth client registration failed: missing client_id in response.");
  }

  const client = {
    client_id: json.client_id,
    client_secret: json.client_secret || null,
    token_endpoint_auth_method: json.token_endpoint_auth_method || "none",
    redirect_uri: buildRedirectUri(),
  };
  setCachedOAuthClient(client);
  return client;
}

async function getOAuthClient(oauth, options = {}) {
  const forceRegister = Boolean(options.forceRegister);
  // Explicit client from env always wins.
  if (Env.CLIENT_ID !== "mcp-auth-proxy") {
    return {
      client_id: Env.CLIENT_ID,
      client_secret: Env.CLIENT_SECRET || null,
      token_endpoint_auth_method: Env.CLIENT_SECRET ? "client_secret_post" : "none",
      redirect_uri: buildRedirectUri(),
      source: "env",
    };
  }

  const cached = getCachedOAuthClient();
  if (!forceRegister && cached?.client_id && cached.redirect_uri === buildRedirectUri()) {
    return { ...cached, source: "keychain" };
  }

  if (!Env.AUTO_REGISTER_CLIENT) {
    return {
      client_id: Env.CLIENT_ID,
      client_secret: Env.CLIENT_SECRET || null,
      token_endpoint_auth_method: Env.CLIENT_SECRET ? "client_secret_post" : "none",
      redirect_uri: buildRedirectUri(),
      source: "default",
    };
  }

  const registered = await registerOAuthClient(oauth);
  return { ...registered, source: "registration" };
}

let refreshInFlight = null;

async function refreshAccessTokenIfNeeded(oauth, options = {}) {
  const forceRefresh = Boolean(options.forceRefresh);
  if (!forceRefresh && hasValidAccessToken()) return false;
  if (refreshInFlight) {
    await refreshInFlight;
    return true;
  }

  refreshInFlight = (async () => {
    const refresh_token = getStoredRefreshToken();
    if (!refresh_token) return false; // not logged in yet

    const oauthClient = await getOAuthClient(oauth);
    const params = new URLSearchParams();
    params.set("grant_type", "refresh_token");
    params.set("refresh_token", refresh_token);
    params.set("resource", getResource(oauth));
    const headers = { "content-type": "application/x-www-form-urlencoded" };
    applyTokenClientAuth(params, headers, oauthClient);

    const resp = await fetch(oauth.token_endpoint, {
      method: "POST",
      headers,
      body: params.toString(),
    });

    if (!resp.ok) {
      // Refresh token might be revoked/expired; clear it so user can re-auth
      keychainDelete(Env.KEYCHAIN_SERVICE, account);
      tokenState.access_token = null;
      tokenState.expires_at_ms = 0;
      const t = await resp.text();
      throw new Error(`Refresh failed: ${resp.status} ${t}`);
    }

    const json = await resp.json();
    if (!json.access_token) {
      throw new Error("Refresh failed: token endpoint response missing access_token.");
    }

    tokenState.access_token = json.access_token;
    tokenState.token_type = json.token_type || "Bearer";
    // expires_in is seconds
    const expiresInSec = Number(json.expires_in || 3600);
    tokenState.expires_at_ms = Date.now() + expiresInSec * 1000;

    // Some servers rotate refresh_token
    if (json.refresh_token) {
      keychainSet(Env.KEYCHAIN_SERVICE, account, json.refresh_token);
    }
    tokenState.refreshed_at_ms = Date.now();
    return true;
  })();

  try {
    return await refreshInFlight;
  } finally {
    refreshInFlight = null;
  }
}

/** --------- OAuth login routes --------- */
const loginCache = new Map(); // state -> { verifier, createdAt, oauthClient }

app.get("/health", (req, res) => res.json({ ok: true }));
app.head("/", (req, res) => res.status(200).end());
app.get("/", (req, res) => {
  res.json({
    ok: true,
    message: "mcp-auth-proxy is running",
    mcpEndpoint: `${getPublicBaseUrl()}/mcp`,
    loginUrl: `${getPublicBaseUrl()}/oauth/login`,
    statusUrl: `${getPublicBaseUrl()}/oauth/status`,
  });
});
app.get("/oauth/status", async (req, res) => {
  let oauthDiscoveryOk = false;
  let oauthError = null;
  let oauth = null;
  try {
    oauth = await getOAuthConfig();
    oauthDiscoveryOk = true;
  } catch (e) {
    oauthError = String(e?.message || e);
  }
  const cachedClient = getCachedOAuthClient();

  res.json({
    oauthDiscoveryOk,
    oauthError,
    upstreamMcpUrl: UPSTREAM_MCP_URL,
    hasEndpointOverrides: Boolean(Env.AUTHORIZATION_ENDPOINT || Env.TOKEN_ENDPOINT),
    hasRefreshToken: hasStoredRefreshToken(),
    hasValidAccessToken: hasValidAccessToken(0),
    accessTokenExpiresAt: tokenState.expires_at_ms || null,
    accessTokenRefreshedAt: tokenState.refreshed_at_ms || null,
    clientIdMode: Env.CLIENT_ID === "mcp-auth-proxy" ? "auto-register" : "env",
    envClientId: Env.CLIENT_ID,
    registrationEndpoint: oauth?.registration_endpoint || null,
    hasCachedClient: Boolean(cachedClient?.client_id),
    cachedClientId: cachedClient?.client_id || null,
    loginUrl: `${getPublicBaseUrl()}/oauth/login`,
    loginUrlForceRegister: `${getPublicBaseUrl()}/oauth/login?reregister=1`,
    lastDiscoveryDebug,
    lastProxyDebug,
  });
});

app.all("/oauth/logout", (req, res) => {
  keychainDelete(Env.KEYCHAIN_SERVICE, account);
  keychainDelete(OAUTH_CLIENT_KEYCHAIN_SERVICE, getOAuthClientCacheAccount());
  tokenState.access_token = null;
  tokenState.expires_at_ms = 0;
  tokenState.token_type = "Bearer";
  tokenState.refreshed_at_ms = 0;
  res
    .status(200)
    .send("Logged out. Local refresh token/access token/client registration cache cleared.");
});

function pruneLoginCache() {
  const now = Date.now();
  for (const [state, value] of loginCache.entries()) {
    if (now - value.createdAt > LOGIN_STATE_TTL_MS) loginCache.delete(state);
  }
}

app.get("/oauth/login", async (req, res) => {
  try {
    const oauth = await getOAuthConfig();
    const forceRegister = String(req.query.reregister || "") === "1";
    const oauthClient = await getOAuthClient(oauth, { forceRegister });
    pruneLoginCache();
    const { verifier, challenge } = makePKCE();
    const state = base64url(crypto.randomBytes(16));

    loginCache.set(state, { verifier, oauthClient, createdAt: Date.now() });

    const redirectUri = buildRedirectUri();
    const scopes = buildScopes(oauth);

    const authorize = new URL(oauth.authorization_endpoint);
    authorize.searchParams.set("response_type", "code");
    authorize.searchParams.set("client_id", oauthClient.client_id);
    authorize.searchParams.set("redirect_uri", redirectUri);
    authorize.searchParams.set("scope", scopes);
    authorize.searchParams.set("state", state);
    authorize.searchParams.set("code_challenge", challenge);
    authorize.searchParams.set("code_challenge_method", "S256");
    authorize.searchParams.set("resource", getResource(oauth));
    // Some providers only issue refresh_token after explicit offline + consent hints.
    authorize.searchParams.set("access_type", "offline");
    authorize.searchParams.set("prompt", "consent");

    res.redirect(authorize.toString());
  } catch (e) {
    res.status(500).send(String(e?.message || e));
  }
});

app.get(Env.REDIRECT_PATH, async (req, res) => {
  try {
    const oauth = await getOAuthConfig();
    const code = String(req.query.code || "");
    const state = String(req.query.state || "");

    if (!code || !state || !loginCache.has(state)) {
      res.status(400).send("Invalid callback: missing code/state.");
      return;
    }

    const { verifier, oauthClient } = loginCache.get(state);
    loginCache.delete(state);

    const redirectUri = buildRedirectUri();

    const params = new URLSearchParams();
    params.set("grant_type", "authorization_code");
    params.set("code", code);
    params.set("redirect_uri", redirectUri);
    params.set("code_verifier", verifier);
    params.set("resource", getResource(oauth));
    const headers = { "content-type": "application/x-www-form-urlencoded" };
    applyTokenClientAuth(params, headers, oauthClient);

    const resp = await fetch(oauth.token_endpoint, {
      method: "POST",
      headers,
      body: params.toString(),
    });

    if (!resp.ok) {
      const t = await resp.text();
      res.status(500).send(`Token exchange failed: ${resp.status}\n${t}`);
      return;
    }

    const json = await resp.json();
    if (!json.access_token) {
      res.status(500).send("Token exchange failed: response missing access_token.");
      return;
    }

    // Persist refresh token in Keychain
    if (json.refresh_token) {
      keychainSet(Env.KEYCHAIN_SERVICE, account, json.refresh_token);
    }

    tokenState.access_token = json.access_token;
    tokenState.token_type = json.token_type || "Bearer";
    const expiresInSec = Number(json.expires_in || 3600);
    tokenState.expires_at_ms = Date.now() + expiresInSec * 1000;
    tokenState.refreshed_at_ms = Date.now();

    const hasRefreshToken = hasStoredRefreshToken();
    const refreshInfo = hasRefreshToken
      ? "Refresh token stored. Auto-refresh is enabled."
      : "No refresh token returned. Set SCOPES to include offline_access and login again.";

    res
      .status(200)
      .send(
        `Login OK. You can close this tab.\n${refreshInfo}\nCheck status: ${getPublicBaseUrl()}/oauth/status`
      );
  } catch (e) {
    res.status(500).send(String(e?.message || e));
  }
});

/** --------- Reverse proxy with auth injection --------- */
async function ensureUpstreamAuth(req, res, next) {
  try {
    const oauth = await getOAuthConfig();
    const hasRefreshToken = hasStoredRefreshToken();
    const shouldProactiveRefresh =
      hasRefreshToken &&
      (!hasValidAccessToken() || Date.now() - tokenState.refreshed_at_ms >= PROACTIVE_REFRESH_INTERVAL_MS);
    await refreshAccessTokenIfNeeded(oauth, { forceRefresh: shouldProactiveRefresh });
    if (!hasValidAccessToken(0)) {
      lastProxyDebug = {
        at: new Date().toISOString(),
        phase: "auth-missing-token",
        method: req.method,
        path: req.originalUrl,
        hasRefreshToken,
        hasAccessToken: false,
      };
      res.status(401).json({
        error: "not_authenticated",
        message: "No usable access token. Complete OAuth login first.",
        loginUrl: `${getPublicBaseUrl()}/oauth/login`,
        statusUrl: `${getPublicBaseUrl()}/oauth/status`,
      });
      return;
    }
    lastProxyDebug = {
      at: new Date().toISOString(),
      phase: "auth-ready",
      method: req.method,
      path: req.originalUrl,
      hasRefreshToken,
      hasAccessToken: true,
      accessTokenExpiresAt: tokenState.expires_at_ms,
    };
    next();
  } catch (e) {
    lastProxyDebug = {
      at: new Date().toISOString(),
      phase: "auth-error",
      method: req.method,
      path: req.originalUrl,
      error: String(e?.message || e),
    };
    res.status(500).send(String(e?.message || e));
  }
}

function createUpstreamProxy(extra = {}) {
  const extraOn = extra.on || {};
  const { on: _extraOnIgnored, ...extraOptions } = extra;
  return createProxyMiddleware({
    target: UPSTREAM_MCP_URL,
    changeOrigin: true,
    ws: true,
    secure: true,
    logLevel: "warn",
    ...extraOptions,
    on: {
      proxyReq: (proxyReq, req, res) => {
        const hadAccessToken = Boolean(tokenState.access_token);
        if (hadAccessToken) {
          proxyReq.setHeader("Authorization", `${tokenState.token_type} ${tokenState.access_token}`);
        }
        lastProxyDebug = {
          at: new Date().toISOString(),
          phase: "proxy-request",
          method: req.method,
          path: req.originalUrl,
          hasAccessToken: hadAccessToken,
          hasRefreshToken: hasStoredRefreshToken(),
          authorizationInjected: hadAccessToken,
        };
        if (typeof extraOn.proxyReq === "function") extraOn.proxyReq(proxyReq, req, res);
      },
      proxyRes: async (proxyRes, req, res) => {
        // If upstream says 401, token might be stale; clear access token so next request refreshes
        if (proxyRes.statusCode === 401) {
          tokenState.access_token = null;
          tokenState.expires_at_ms = 0;
          tokenState.refreshed_at_ms = 0;
        }
        lastProxyDebug = {
          at: new Date().toISOString(),
          phase: "proxy-response",
          method: req.method,
          path: req.originalUrl,
          upstreamStatusCode: proxyRes.statusCode,
          hasAccessToken: Boolean(tokenState.access_token),
          hasRefreshToken: hasStoredRefreshToken(),
        };
        if (typeof extraOn.proxyRes === "function") await extraOn.proxyRes(proxyRes, req, res);
      },
    },
  });
}

app.get("/mcp/health", (req, res) => {
  res.json({
    ok: true,
    message: "mcp-auth-proxy MCP endpoint is reachable",
    endpoint: `${getPublicBaseUrl()}/mcp`,
  });
});

app.use(
  "/mcp",
  ensureUpstreamAuth,
  createUpstreamProxy({
    pathRewrite: (path) => path.replace(/^\/mcp/, "") || "/",
  })
);

// Backward-compatible root endpoint for clients that post directly to "/".
app.use("/", ensureUpstreamAuth, createUpstreamProxy());

app.listen(Env.PORT, Env.BIND, () => {
  console.log(`MCP Auth Proxy listening at http://${Env.BIND}:${Env.PORT}`);
  console.log(`Public base URL: ${getPublicBaseUrl()}`);
  console.log(`Upstream MCP: ${UPSTREAM_MCP_URL}`);
  console.log(`Client mode: ${Env.CLIENT_ID === "mcp-auth-proxy" ? "auto-register" : "env"}`);
  if (Env.CLIENT_ID !== "mcp-auth-proxy") {
    console.log(`Client ID: ${Env.CLIENT_ID}`);
  }
  console.log(`MCP URL:     ${getPublicBaseUrl()}/mcp`);
  console.log(`Login URL:   ${getPublicBaseUrl()}/oauth/login`);
  console.log(`Status URL:  ${getPublicBaseUrl()}/oauth/status`);

  void getOAuthConfig()
    .then((oauth) => {
      console.log(`OAuth authorization endpoint: ${oauth.authorization_endpoint}`);
      console.log(`OAuth token endpoint: ${oauth.token_endpoint}`);
    })
    .catch((error) => {
      console.warn(`OAuth config check failed on startup: ${String(error?.message || error)}`);
    });
});
