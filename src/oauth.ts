import {
  generateRandomToken,
  sha256Hex,
  timingSafeEqual,
  verifyPkceS256,
} from './crypto';
import {
  buildFeishuAuthorizeUrl,
  exchangeFeishuCode,
  FeishuApiError,
  refreshFeishuUserToken,
  refreshFeishuUserTokenSingleflight,
} from './feishu';
import { logger } from './logger';
import type { OAuthStorage } from './storage';
import type {
  AppConfig,
  OAuthClientRecord,
  SessionRecord,
  TokenEndpointAuthMethod,
} from './types';

export const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers':
    'Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID',
  'Access-Control-Expose-Headers':
    'Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate',
};

const VALID_AUTH_METHODS = new Set<TokenEndpointAuthMethod>([
  'none',
  'client_secret_post',
  'client_secret_basic',
]);

// SHA-256 base64url digest is always 43 characters
const PKCE_S256_CHALLENGE_REGEX = /^[A-Za-z0-9\-_]{43}$/;

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function oauthErrorJson(
  error: string,
  errorDescription: string,
  status = 400,
  extraHeaders: Record<string, string> = {}
): Response {
  return jsonResponse(
    { error, error_description: errorDescription },
    status,
    { 'Cache-Control': 'no-store', Pragma: 'no-cache', ...extraHeaders }
  );
}

function redirectWithParams(
  redirectUri: string,
  params: Record<string, string | undefined>
): Response {
  const target = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') {
      target.searchParams.set(key, value);
    }
  }
  return new Response(null, {
    status: 302,
    headers: {
      Location: target.toString(),
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
    },
  });
}

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isValidRedirectUriFormat(rawUri: string): boolean {
  // Reject any fragment, including empty trailing `#` (RFC 6749 §3.1.2)
  if (rawUri.includes('#')) {
    return false;
  }
  try {
    const parsed = new URL(rawUri);
    // Reject embedded userinfo (e.g. https://trusted.com@evil.com/cb)
    if (parsed.username !== '' || parsed.password !== '') {
      return false;
    }
    if (parsed.protocol === 'https:') {
      return true;
    }
    if (parsed.protocol === 'http:') {
      const host = parsed.hostname.toLowerCase();
      return host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Matches a redirect URI against an allowlist entry.
 * Supports exact match or origin + path-prefix wildcard (e.g. `https://gemini.google.com/*`).
 * Always enforces exact origin equality so `https://gemini.google.com*` cannot match `https://gemini.google.com.evil.com`.
 */
export function matchesAllowedRedirectPattern(
  uri: string,
  pattern: string
): boolean {
  if (!pattern.endsWith('*')) {
    return uri === pattern;
  }
  const basePattern = pattern.slice(0, -1);
  try {
    const candidateUrl = new URL(uri);
    const patternUrl = new URL(basePattern);
    if (candidateUrl.origin !== patternUrl.origin) {
      return false;
    }
    return candidateUrl.pathname.startsWith(patternUrl.pathname);
  } catch {
    return false;
  }
}

function matchesGlobalAllowlist(uri: string, config: AppConfig): boolean {
  if (config.allowedRedirectUris.length === 0) {
    return true;
  }
  return config.allowedRedirectUris.some((pattern) =>
    matchesAllowedRedirectPattern(uri, pattern)
  );
}

function isRedirectUriAllowed(
  uri: string,
  client: OAuthClientRecord,
  config: AppConfig
): boolean {
  if (!isValidRedirectUriFormat(uri)) {
    return false;
  }
  if (!client.isStatic) {
    return client.redirectUris.includes(uri) && matchesGlobalAllowlist(uri, config);
  }
  // Fail closed for public static clients (no client_secret) unless an explicit allowlist is configured
  if (!config.staticClientSecret && config.allowedRedirectUris.length === 0) {
    return false;
  }
  return matchesGlobalAllowlist(uri, config);
}

function isAllowedResourceIndicator(
  resource: string,
  config: AppConfig
): boolean {
  const normalized = resource.replace(/\/+$/, '');
  return (
    normalized === config.mcpResourceUrl || normalized === config.publicBaseUrl
  );
}

async function resolveClient(
  clientId: string,
  config: AppConfig,
  storage: OAuthStorage
): Promise<OAuthClientRecord | null> {
  if (
    config.staticClientId &&
    (await timingSafeEqual(clientId, config.staticClientId))
  ) {
    return {
      clientId: config.staticClientId,
      tokenEndpointAuthMethod: config.staticClientSecret
        ? 'client_secret_post'
        : 'none',
      redirectUris: config.allowedRedirectUris,
      isStatic: true,
      createdAt: 0,
    };
  }

  if (!config.enableDynamicRegistration) {
    return null;
  }

  return storage.getClient(clientId);
}

function decodeFormComponent(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch {
    return value;
  }
}

interface ExtractedClientCredentials {
  clientId?: string;
  clientSecretCandidates: string[];
  usedBasicAuth: boolean;
  error?: string;
}

function extractClientCredentials(
  request: Request,
  bodyParams: URLSearchParams
): ExtractedClientCredentials {
  let basicClientId: string | undefined;
  let basicSecretRaw: string | undefined;
  let basicSecretDecoded: string | undefined;
  let usedBasicAuth = false;

  const authHeader = request.headers.get('Authorization');
  if (authHeader && authHeader.toLowerCase().startsWith('basic ')) {
    usedBasicAuth = true;
    const encoded = authHeader.slice(6).trim();
    try {
      const decoded = atob(encoded);
      const colonIdx = decoded.indexOf(':');
      if (colonIdx === -1) {
        return {
          clientSecretCandidates: [],
          usedBasicAuth,
          error: 'Malformed Basic authorization header',
        };
      }
      const rawId = decoded.slice(0, colonIdx);
      basicSecretRaw = decoded.slice(colonIdx + 1);
      basicClientId = decodeFormComponent(rawId);
      basicSecretDecoded = decodeFormComponent(basicSecretRaw);
    } catch {
      return {
        clientSecretCandidates: [],
        usedBasicAuth,
        error: 'Invalid Base64 in Basic authorization header',
      };
    }
  }

  const bodyClientId = bodyParams.get('client_id') ?? undefined;
  const bodyClientSecret = bodyParams.get('client_secret') ?? undefined;

  // RFC 6749 §2.3: client MUST NOT use more than one authentication method in each request
  if (usedBasicAuth && bodyClientSecret !== undefined) {
    return {
      clientSecretCandidates: [],
      usedBasicAuth,
      error:
        'Multiple client authentication methods provided (Basic header and body client_secret)',
    };
  }

  if (basicClientId && bodyClientId && basicClientId !== bodyClientId) {
    return {
      clientSecretCandidates: [],
      usedBasicAuth,
      error: 'Conflicting client_id between Authorization header and request body',
    };
  }

  const candidates: string[] = [];
  if (usedBasicAuth) {
    if (basicSecretDecoded !== undefined) {
      candidates.push(basicSecretDecoded);
    }
    // Also accept un-form-encoded Basic secrets (e.g. Base64 secrets containing `+`)
    if (
      basicSecretRaw !== undefined &&
      basicSecretRaw !== basicSecretDecoded
    ) {
      candidates.push(basicSecretRaw);
    }
  } else if (bodyClientSecret !== undefined) {
    candidates.push(bodyClientSecret);
  }

  return {
    clientId: basicClientId ?? bodyClientId,
    clientSecretCandidates: candidates,
    usedBasicAuth,
  };
}

async function authenticateClient(
  client: OAuthClientRecord,
  secretCandidates: string[],
  config: AppConfig
): Promise<boolean> {
  if (client.isStatic) {
    if (!config.staticClientSecret) {
      return true;
    }
    if (secretCandidates.length === 0) {
      return false;
    }
    for (const candidate of secretCandidates) {
      if (await timingSafeEqual(candidate, config.staticClientSecret)) {
        return true;
      }
    }
    return false;
  }

  if (client.tokenEndpointAuthMethod === 'none') {
    return true;
  }

  if (!client.clientSecretHash || secretCandidates.length === 0) {
    return false;
  }
  for (const candidate of secretCandidates) {
    const providedHash = await sha256Hex(candidate);
    if (await timingSafeEqual(providedHash, client.clientSecretHash)) {
      return true;
    }
  }
  return false;
}

function computeSessionTtlSeconds(
  config: AppConfig,
  feishuRefreshExpiresAt?: number
): number {
  const defaultTtl = config.proxyRefreshTokenTtlSeconds;
  if (!feishuRefreshExpiresAt) {
    return defaultTtl;
  }
  const remainingFeishuSeconds = Math.ceil(
    (feishuRefreshExpiresAt - Date.now()) / 1000
  );
  return Math.max(defaultTtl, remainingFeishuSeconds, 3600);
}

// ---- Metadata Endpoints ----

export function handleProtectedResourceMetadata(config: AppConfig): Response {
  return jsonResponse({
    resource: config.mcpResourceUrl,
    authorization_servers: [config.publicBaseUrl],
    bearer_methods_supported: ['header'],
    scopes_supported: config.feishuScopes,
  });
}

export function handleAuthorizationServerMetadata(config: AppConfig): Response {
  const metadata: Record<string, unknown> = {
    issuer: config.publicBaseUrl,
    authorization_endpoint: `${config.publicBaseUrl}/authorize`,
    token_endpoint: `${config.publicBaseUrl}/token`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: [
      'client_secret_post',
      'client_secret_basic',
      'none',
    ],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: config.feishuScopes,
  };

  if (config.enableDynamicRegistration) {
    metadata.registration_endpoint = `${config.publicBaseUrl}/register`;
  }

  return jsonResponse(metadata);
}

// ---- Dynamic Client Registration (RFC 7591) ----

export async function handleRegister(
  request: Request,
  config: AppConfig,
  storage: OAuthStorage
): Promise<Response> {
  if (!config.enableDynamicRegistration) {
    return oauthErrorJson(
      'invalid_request',
      'Dynamic client registration is disabled on this server',
      403
    );
  }

  let parsedBody: unknown;
  try {
    parsedBody = await request.json();
  } catch {
    return oauthErrorJson(
      'invalid_client_metadata',
      'Request body must be valid JSON',
      400
    );
  }

  if (!isPlainJsonObject(parsedBody)) {
    return oauthErrorJson(
      'invalid_client_metadata',
      'Request body must be a JSON object',
      400
    );
  }

  const rawRedirectUris = parsedBody.redirect_uris;
  if (
    !Array.isArray(rawRedirectUris) ||
    rawRedirectUris.length === 0 ||
    rawRedirectUris.some(
      (uri) =>
        typeof uri !== 'string' ||
        !isValidRedirectUriFormat(uri) ||
        !matchesGlobalAllowlist(uri, config)
    )
  ) {
    return oauthErrorJson(
      'invalid_redirect_uri',
      'redirect_uris must be a non-empty array of allowed HTTPS or localhost URLs',
      400
    );
  }

  const redirectUris = Array.from(new Set(rawRedirectUris as string[]));

  // RFC 7591 §2: default is client_secret_basic; reject unsupported values
  const requestedMethod = parsedBody.token_endpoint_auth_method;
  let authMethod: TokenEndpointAuthMethod = 'client_secret_basic';
  if (requestedMethod !== undefined) {
    if (
      typeof requestedMethod !== 'string' ||
      !VALID_AUTH_METHODS.has(requestedMethod as TokenEndpointAuthMethod)
    ) {
      return oauthErrorJson(
        'invalid_client_metadata',
        'Unsupported token_endpoint_auth_method; supported values are none, client_secret_post, client_secret_basic',
        400
      );
    }
    authMethod = requestedMethod as TokenEndpointAuthMethod;
  }

  const clientId = generateRandomToken(18, 'fmp_cid_');
  const clientName =
    typeof parsedBody.client_name === 'string'
      ? parsedBody.client_name.slice(0, 128)
      : undefined;

  let rawClientSecret: string | undefined;
  let clientSecretHash: string | undefined;
  if (authMethod !== 'none') {
    rawClientSecret = generateRandomToken(32, 'fmp_cs_');
    clientSecretHash = await sha256Hex(rawClientSecret);
  }

  const now = Date.now();
  const record: OAuthClientRecord = {
    clientId,
    clientSecretHash,
    tokenEndpointAuthMethod: authMethod,
    redirectUris,
    clientName,
    createdAt: now,
  };
  await storage.saveClient(record, config.dynamicClientTtlSeconds);

  logger.info('oauth_client_registered', {
    clientId,
    authMethod,
    redirectUriCount: redirectUris.length,
  });

  return jsonResponse(
    {
      client_id: clientId,
      ...(rawClientSecret
        ? { client_secret: rawClientSecret, client_secret_expires_at: 0 }
        : {}),
      client_id_issued_at: Math.floor(now / 1000),
      redirect_uris: redirectUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: authMethod,
      ...(clientName ? { client_name: clientName } : {}),
    },
    201,
    { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
  );
}

// ---- Authorization Endpoint (GET /authorize) ----

export async function handleAuthorize(
  request: Request,
  config: AppConfig,
  storage: OAuthStorage
): Promise<Response> {
  const url = new URL(request.url);
  const responseType = url.searchParams.get('response_type');
  const clientId = url.searchParams.get('client_id');
  const redirectUri = url.searchParams.get('redirect_uri');
  const clientState = url.searchParams.get('state') ?? undefined;
  const requestedScope = url.searchParams.get('scope') ?? undefined;
  const codeChallenge = url.searchParams.get('code_challenge') ?? undefined;
  const codeChallengeMethod =
    url.searchParams.get('code_challenge_method') ?? undefined;
  const resource = url.searchParams.get('resource') ?? undefined;

  // Validate client_id and redirect_uri BEFORE redirecting any error (RFC 6749 §4.1.2.1)
  if (!clientId) {
    return oauthErrorJson('invalid_request', 'Missing client_id', 400);
  }
  const client = await resolveClient(clientId, config, storage);
  if (!client) {
    return oauthErrorJson('invalid_client', 'Unknown client_id', 400);
  }
  if (!redirectUri || !isRedirectUriAllowed(redirectUri, client, config)) {
    return oauthErrorJson(
      'invalid_request',
      'Missing or disallowed redirect_uri',
      400
    );
  }

  if (responseType !== 'code') {
    return redirectWithParams(redirectUri, {
      error: 'unsupported_response_type',
      error_description: 'Only response_type=code is supported',
      state: clientState,
    });
  }

  if (resource && !isAllowedResourceIndicator(resource, config)) {
    return redirectWithParams(redirectUri, {
      error: 'invalid_target',
      error_description: 'Requested resource does not match this MCP server',
      state: clientState,
    });
  }

  const pkceRequired =
    config.requirePkce || client.tokenEndpointAuthMethod === 'none';
  if (pkceRequired && !codeChallenge) {
    return redirectWithParams(redirectUri, {
      error: 'invalid_request',
      error_description: 'PKCE code_challenge is required',
      state: clientState,
    });
  }

  if (codeChallenge) {
    if (codeChallengeMethod !== 'S256') {
      return redirectWithParams(redirectUri, {
        error: 'invalid_request',
        error_description: 'Only code_challenge_method=S256 is supported',
        state: clientState,
      });
    }
    if (!PKCE_S256_CHALLENGE_REGEX.test(codeChallenge)) {
      return redirectWithParams(redirectUri, {
        error: 'invalid_request',
        error_description: 'Invalid PKCE S256 code_challenge format',
        state: clientState,
      });
    }
  }

  if (!config.feishuAppId || !config.feishuAppSecret) {
    logger.error('authorize_missing_feishu_secrets');
    return redirectWithParams(redirectUri, {
      error: 'server_error',
      error_description: 'Feishu application credentials are not configured',
      state: clientState,
    });
  }

  const feishuState = generateRandomToken(32);
  await storage.savePendingAuth({
    feishuState,
    clientId: client.clientId,
    redirectUri,
    clientState,
    codeChallenge,
    codeChallengeMethod: codeChallenge ? 'S256' : undefined,
    requestedScope,
    resource,
    createdAt: Date.now(),
  });

  const feishuAuthorizeUrl = buildFeishuAuthorizeUrl(config, feishuState);
  logger.info('oauth_authorize_redirect', {
    clientId: client.clientId,
    hasClientState: Boolean(clientState),
    hasPkce: Boolean(codeChallenge),
  });

  return new Response(null, {
    status: 302,
    headers: {
      Location: feishuAuthorizeUrl,
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
    },
  });
}

// ---- Feishu OAuth Callback (GET /callback) ----

export async function handleCallback(
  request: Request,
  config: AppConfig,
  storage: OAuthStorage,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  const url = new URL(request.url);
  const feishuState = url.searchParams.get('state');
  const feishuCode = url.searchParams.get('code');
  const feishuError = url.searchParams.get('error');
  const feishuErrorDesc = url.searchParams.get('error_description');

  if (!feishuState) {
    return oauthErrorJson(
      'invalid_request',
      'Missing state parameter on OAuth callback',
      400
    );
  }

  const pending = await storage.consumePendingAuth(feishuState);
  if (!pending) {
    logger.warn('oauth_callback_invalid_state');
    return oauthErrorJson(
      'invalid_request',
      'Invalid or expired OAuth state parameter',
      400
    );
  }

  if (feishuError) {
    logger.warn('feishu_authorize_error', {
      clientId: pending.clientId,
      error: feishuError,
    });
    return redirectWithParams(pending.redirectUri, {
      error: feishuError === 'access_denied' ? 'access_denied' : 'server_error',
      error_description: feishuErrorDesc || 'Feishu authorization was denied',
      state: pending.clientState,
    });
  }

  if (!feishuCode) {
    return redirectWithParams(pending.redirectUri, {
      error: 'server_error',
      error_description: 'Missing authorization code from Feishu',
      state: pending.clientState,
    });
  }

  let feishuBundle;
  try {
    feishuBundle = await exchangeFeishuCode(config, feishuCode, fetchFn);
  } catch (err) {
    logger.error('feishu_code_exchange_failed', {
      clientId: pending.clientId,
      error: err instanceof Error ? err.message : 'unknown',
      feishuCode: err instanceof FeishuApiError ? err.feishuCode : undefined,
    });
    return redirectWithParams(pending.redirectUri, {
      error: 'server_error',
      error_description: 'Failed to exchange Feishu authorization code',
      state: pending.clientState,
    });
  }

  const proxyCode = generateRandomToken(32, 'fmp_code_');
  const grantedScope =
    feishuBundle.scope || pending.requestedScope || config.feishuScopes.join(' ');

  await storage.saveAuthCode(proxyCode, {
    clientId: pending.clientId,
    redirectUri: pending.redirectUri,
    codeChallenge: pending.codeChallenge,
    codeChallengeMethod: pending.codeChallengeMethod,
    scope: grantedScope,
    resource: pending.resource,
    feishu: feishuBundle,
    createdAt: Date.now(),
  });

  logger.info('oauth_callback_code_issued', {
    clientId: pending.clientId,
    refreshable: Boolean(feishuBundle.refreshToken),
  });

  return redirectWithParams(pending.redirectUri, {
    code: proxyCode,
    state: pending.clientState,
  });
}

// ---- Token Endpoint (POST /token) ----

async function parseTokenRequestBody(
  request: Request
): Promise<URLSearchParams | null> {
  const contentType = request.headers.get('Content-Type') ?? '';
  const rawText = await request.text();
  if (!rawText) {
    return new URLSearchParams();
  }
  if (contentType.toLowerCase().includes('application/json')) {
    try {
      const parsed: unknown = JSON.parse(rawText);
      if (!isPlainJsonObject(parsed)) {
        return null;
      }
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === 'string' || typeof v === 'number') {
          params.set(k, String(v));
        }
      }
      return params;
    } catch {
      return null;
    }
  }
  return new URLSearchParams(rawText);
}

export async function handleToken(
  request: Request,
  config: AppConfig,
  storage: OAuthStorage,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  const params = await parseTokenRequestBody(request);
  if (!params) {
    return oauthErrorJson('invalid_request', 'Malformed request body', 400);
  }

  const grantType = params.get('grant_type');
  const creds = extractClientCredentials(request, params);
  if (creds.error) {
    return oauthErrorJson('invalid_request', creds.error, 400);
  }

  const basicAuthFailHeaders: Record<string, string> = creds.usedBasicAuth
    ? { 'WWW-Authenticate': 'Basic realm="feishu-mcp"' }
    : {};

  if (!creds.clientId) {
    return oauthErrorJson(
      'invalid_client',
      'Missing client_id',
      401,
      basicAuthFailHeaders
    );
  }

  const client = await resolveClient(creds.clientId, config, storage);
  if (!client) {
    return oauthErrorJson(
      'invalid_client',
      'Unknown client_id',
      401,
      basicAuthFailHeaders
    );
  }

  const clientAuthed = await authenticateClient(
    client,
    creds.clientSecretCandidates,
    config
  );
  if (!clientAuthed) {
    logger.warn('oauth_token_client_auth_failed', { clientId: client.clientId });
    return oauthErrorJson(
      'invalid_client',
      'Client authentication failed',
      401,
      basicAuthFailHeaders
    );
  }

  const requestedResource = params.get('resource');
  if (requestedResource && !isAllowedResourceIndicator(requestedResource, config)) {
    return oauthErrorJson(
      'invalid_target',
      'Requested resource does not match this MCP server',
      400
    );
  }

  if (grantType === 'authorization_code') {
    return handleAuthorizationCodeGrant(params, client, config, storage);
  }

  if (grantType === 'refresh_token') {
    return handleRefreshTokenGrant(params, client, config, storage, fetchFn);
  }

  return oauthErrorJson(
    'unsupported_grant_type',
    'Supported grant types are authorization_code and refresh_token',
    400
  );
}

async function handleAuthorizationCodeGrant(
  params: URLSearchParams,
  client: OAuthClientRecord,
  config: AppConfig,
  storage: OAuthStorage
): Promise<Response> {
  const code = params.get('code');
  const redirectUri = params.get('redirect_uri');
  const codeVerifier = params.get('code_verifier');

  if (!code) {
    return oauthErrorJson('invalid_request', 'Missing code parameter', 400);
  }

  const authCode = await storage.consumeAuthCode(code);
  if (!authCode) {
    return oauthErrorJson(
      'invalid_grant',
      'Authorization code is invalid, expired, or already used',
      400
    );
  }

  if (authCode.clientId !== client.clientId) {
    return oauthErrorJson(
      'invalid_grant',
      'Authorization code was not issued to this client',
      400
    );
  }

  if (!redirectUri || authCode.redirectUri !== redirectUri) {
    return oauthErrorJson(
      'invalid_grant',
      'redirect_uri does not match authorization request',
      400
    );
  }

  const pkceRequired =
    config.requirePkce || client.tokenEndpointAuthMethod === 'none';

  if (authCode.codeChallenge) {
    if (!codeVerifier) {
      return oauthErrorJson(
        'invalid_grant',
        'Missing PKCE code_verifier',
        400
      );
    }
    const pkceValid = await verifyPkceS256(codeVerifier, authCode.codeChallenge);
    if (!pkceValid) {
      return oauthErrorJson(
        'invalid_grant',
        'PKCE code_verifier validation failed',
        400
      );
    }
  } else if (pkceRequired || codeVerifier) {
    return oauthErrorJson(
      'invalid_grant',
      'PKCE code_challenge/code_verifier mismatch',
      400
    );
  }

  const now = Date.now();
  const sessionId = generateRandomToken(24, 'sess_');
  const proxyAccessToken = generateRandomToken(32, 'fmp_at_');
  const proxyRefreshToken = generateRandomToken(32, 'fmp_rt_');

  const accessTokenExpiresAt = now + config.proxyAccessTokenTtlSeconds * 1000;
  const refreshTokenExpiresAt = now + config.proxyRefreshTokenTtlSeconds * 1000;

  const [accessTokenHash, refreshTokenHash] = await Promise.all([
    sha256Hex(proxyAccessToken),
    sha256Hex(proxyRefreshToken),
  ]);

  const session: SessionRecord = {
    sessionId,
    clientId: client.clientId,
    scope: authCode.scope,
    resource: authCode.resource ?? config.mcpResourceUrl,
    feishu: authCode.feishu,
    accessTokenHash,
    refreshTokenHash,
    createdAt: now,
    updatedAt: now,
  };

  // Persist session first so token index lookups never point to a missing session
  await storage.saveSession(
    session,
    computeSessionTtlSeconds(config, authCode.feishu.refreshExpiresAt)
  );

  await Promise.all([
    storage.saveAccessTokenIndex(
      proxyAccessToken,
      { sessionId, clientId: client.clientId, expiresAt: accessTokenExpiresAt },
      config.proxyAccessTokenTtlSeconds
    ),
    storage.saveRefreshTokenIndex(
      proxyRefreshToken,
      { sessionId, clientId: client.clientId, expiresAt: refreshTokenExpiresAt },
      config.proxyRefreshTokenTtlSeconds
    ),
  ]);

  logger.info('oauth_token_issued', {
    clientId: client.clientId,
    sessionId,
    grantType: 'authorization_code',
  });

  return jsonResponse(
    {
      access_token: proxyAccessToken,
      token_type: 'Bearer',
      expires_in: config.proxyAccessTokenTtlSeconds,
      refresh_token: proxyRefreshToken,
      scope: session.scope,
    },
    200,
    { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
  );
}

async function handleRefreshTokenGrant(
  params: URLSearchParams,
  client: OAuthClientRecord,
  config: AppConfig,
  storage: OAuthStorage,
  fetchFn: typeof fetch
): Promise<Response> {
  const rawRefreshToken = params.get('refresh_token');
  if (!rawRefreshToken) {
    return oauthErrorJson(
      'invalid_request',
      'Missing refresh_token parameter',
      400
    );
  }

  const refreshEntry = await storage.getRefreshTokenIndex(rawRefreshToken);
  if (!refreshEntry || refreshEntry.record.clientId !== client.clientId) {
    return oauthErrorJson(
      'invalid_grant',
      'Refresh token is invalid or expired',
      400
    );
  }

  const session = await storage.getSession(refreshEntry.record.sessionId);
  if (!session || session.clientId !== client.clientId) {
    await storage.deleteRefreshTokenByHash(refreshEntry.hash);
    return oauthErrorJson('invalid_grant', 'Session no longer exists', 400);
  }

  const now = Date.now();
  const bufferMs = config.feishuRefreshBufferSeconds * 1000;
  let updatedFeishu = session.feishu;

  // Proactively refresh Feishu UAT if near expiry so mapping stays healthy
  if (session.feishu.expiresAt - now <= bufferMs) {
    if (!session.feishu.refreshToken) {
      await storage.deleteRefreshTokenByHash(refreshEntry.hash);
      return oauthErrorJson(
        'invalid_grant',
        'Feishu user token expired and no Feishu refresh_token is available; re-authorization required',
        400
      );
    }
    try {
      const refreshed = await refreshFeishuUserTokenSingleflight(
        session.sessionId,
        () =>
          refreshFeishuUserToken(
            config,
            session.feishu.refreshToken!,
            fetchFn
          )
      );
      updatedFeishu = {
        ...refreshed,
        refreshToken: refreshed.refreshToken ?? session.feishu.refreshToken,
        refreshExpiresAt:
          refreshed.refreshExpiresAt ?? session.feishu.refreshExpiresAt,
      };
    } catch (err) {
      // Check whether another isolate already refreshed this session in KV
      const reloaded = await storage.getSession(session.sessionId);
      if (reloaded && reloaded.feishu.expiresAt > session.feishu.expiresAt) {
        updatedFeishu = reloaded.feishu;
      } else if (err instanceof FeishuApiError && err.isPermanentAuthError()) {
        logger.warn('oauth_refresh_feishu_permanent_failure', {
          clientId: client.clientId,
          sessionId: session.sessionId,
          feishuCode: err.feishuCode,
        });
        await storage.deleteRefreshTokenByHash(refreshEntry.hash);
        return oauthErrorJson(
          'invalid_grant',
          'Feishu refresh token is invalid or expired; re-authorization required',
          400
        );
      } else {
        // Transient Feishu/network error: keep proxy refresh token intact so client can retry
        logger.warn('oauth_refresh_feishu_transient_failure', {
          clientId: client.clientId,
          sessionId: session.sessionId,
          error: err instanceof Error ? err.message : 'unknown',
        });
        return oauthErrorJson(
          'temporarily_unavailable',
          'Upstream Feishu OAuth service temporarily unavailable; please retry',
          503
        );
      }
    }
  }

  const oldAccessTokenHash = session.accessTokenHash;
  const oldRefreshTokenHash = refreshEntry.hash;

  const newProxyAccessToken = generateRandomToken(32, 'fmp_at_');
  const newProxyRefreshToken = generateRandomToken(32, 'fmp_rt_');
  const accessTokenExpiresAt = now + config.proxyAccessTokenTtlSeconds * 1000;
  const refreshTokenExpiresAt = now + config.proxyRefreshTokenTtlSeconds * 1000;

  const [newAccessTokenHash, newRefreshTokenHash] = await Promise.all([
    sha256Hex(newProxyAccessToken),
    sha256Hex(newProxyRefreshToken),
  ]);

  const updatedSession: SessionRecord = {
    ...session,
    feishu: updatedFeishu,
    accessTokenHash: newAccessTokenHash,
    refreshTokenHash: newRefreshTokenHash,
    updatedAt: now,
  };

  await storage.saveSession(
    updatedSession,
    computeSessionTtlSeconds(config, updatedFeishu.refreshExpiresAt)
  );

  await Promise.all([
    storage.saveAccessTokenIndex(
      newProxyAccessToken,
      {
        sessionId: session.sessionId,
        clientId: client.clientId,
        expiresAt: accessTokenExpiresAt,
      },
      config.proxyAccessTokenTtlSeconds
    ),
    storage.saveRefreshTokenIndex(
      newProxyRefreshToken,
      {
        sessionId: session.sessionId,
        clientId: client.clientId,
        expiresAt: refreshTokenExpiresAt,
      },
      config.proxyRefreshTokenTtlSeconds
    ),
  ]);

  // Revoke rotated proxy tokens
  const cleanupTasks: Promise<void>[] = [
    storage.deleteRefreshTokenByHash(oldRefreshTokenHash),
  ];
  if (oldAccessTokenHash) {
    cleanupTasks.push(storage.deleteAccessTokenByHash(oldAccessTokenHash));
  }
  await Promise.all(cleanupTasks);

  logger.info('oauth_token_refreshed', {
    clientId: client.clientId,
    sessionId: session.sessionId,
  });

  return jsonResponse(
    {
      access_token: newProxyAccessToken,
      token_type: 'Bearer',
      expires_in: config.proxyAccessTokenTtlSeconds,
      refresh_token: newProxyRefreshToken,
      scope: updatedSession.scope,
    },
    200,
    { 'Cache-Control': 'no-store', Pragma: 'no-cache' }
  );
}
