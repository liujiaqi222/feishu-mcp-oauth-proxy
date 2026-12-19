import { timingSafeEqual } from './crypto';
import {
  FeishuApiError,
  getValidFeishuTenantToken,
  refreshFeishuUserToken,
  refreshFeishuUserTokenSingleflight,
} from './feishu';
import { logger } from './logger';
import { CORS_HEADERS, jsonResponse } from './oauth';
import type { OAuthStorage } from './storage';
import type { AppConfig, SessionRecord } from './types';

const FORWARDED_REQUEST_HEADERS = [
  'content-type',
  'accept',
  'mcp-session-id',
  'mcp-protocol-version',
  'last-event-id',
  'user-agent',
  'accept-language',
];

const STRIPPED_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'content-encoding',
  'set-cookie',
  'www-authenticate',
]);

type UatResolution =
  | { kind: 'ok'; uat: string }
  | { kind: 'reauth' }
  | { kind: 'transient' };

function extractBearerToken(request: Request): string | null {
  const header = request.headers.get('Authorization');
  if (!header) {
    return null;
  }
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match || !match[1]) {
    return null;
  }
  const token = match[1].trim();
  return token.length > 0 ? token : null;
}

function buildWwwAuthenticateHeader(
  config: AppConfig,
  error?: string,
  errorDescription?: string
): string {
  const resourceMetadataUrl = `${config.publicBaseUrl}/.well-known/oauth-protected-resource`;
  const parts = [
    'realm="feishu-mcp"',
    `resource_metadata="${resourceMetadataUrl}"`,
  ];
  if (error) {
    parts.push(`error="${error.replace(/"/g, '')}"`);
  }
  if (errorDescription) {
    parts.push(`error_description="${errorDescription.replace(/"/g, '')}"`);
  }
  return `Bearer ${parts.join(', ')}`;
}

function unauthorizedResponse(
  config: AppConfig,
  error?: string,
  errorDescription?: string
): Response {
  return jsonResponse(
    {
      error: error ?? 'unauthorized',
      error_description:
        errorDescription ??
        'Valid Bearer access token required; authenticate via OAuth 2.0',
    },
    401,
    {
      'WWW-Authenticate': buildWwwAuthenticateHeader(
        config,
        error,
        errorDescription
      ),
      'Cache-Control': 'no-store',
    }
  );
}

async function resolveSessionForBearer(
  rawToken: string,
  storage: OAuthStorage
): Promise<SessionRecord | null> {
  const tokenIndex = await storage.getAccessTokenIndex(rawToken);
  if (!tokenIndex) {
    return null;
  }
  return storage.getSession(tokenIndex.sessionId);
}

async function ensureFreshUserAccessToken(
  session: SessionRecord,
  config: AppConfig,
  storage: OAuthStorage,
  fetchFn: typeof fetch
): Promise<UatResolution> {
  const now = Date.now();
  const bufferMs = config.feishuRefreshBufferSeconds * 1000;

  if (session.feishu.expiresAt - now > bufferMs) {
    return { kind: 'ok', uat: session.feishu.accessToken };
  }

  if (!session.feishu.refreshToken) {
    if (session.feishu.expiresAt > now) {
      return { kind: 'ok', uat: session.feishu.accessToken };
    }
    logger.warn('proxy_uat_expired_no_refresh_token', {
      sessionId: session.sessionId,
    });
    return { kind: 'reauth' };
  }

  try {
    const updatedFeishu = await refreshFeishuUserTokenSingleflight(
      session.sessionId,
      async () => {
        const refreshed = await refreshFeishuUserToken(
          config,
          session.feishu.refreshToken!,
          fetchFn
        );
        const merged = {
          ...refreshed,
          refreshToken: refreshed.refreshToken ?? session.feishu.refreshToken,
          refreshExpiresAt:
            refreshed.refreshExpiresAt ?? session.feishu.refreshExpiresAt,
        };
        const updatedSession: SessionRecord = {
          ...session,
          feishu: merged,
          updatedAt: Date.now(),
        };
        const remainingRefreshSeconds = merged.refreshExpiresAt
          ? Math.ceil((merged.refreshExpiresAt - Date.now()) / 1000)
          : config.proxyRefreshTokenTtlSeconds;
        await storage.saveSession(
          updatedSession,
          Math.max(
            config.proxyRefreshTokenTtlSeconds,
            remainingRefreshSeconds,
            3600
          )
        );
        return merged;
      }
    );

    logger.info('proxy_uat_auto_refreshed', { sessionId: session.sessionId });
    return { kind: 'ok', uat: updatedFeishu.accessToken };
  } catch (err) {
    // Re-read KV in case another Worker isolate already rotated the refresh token
    const reloaded = await storage.getSession(session.sessionId);
    if (reloaded && reloaded.feishu.expiresAt > session.feishu.expiresAt) {
      logger.info('proxy_uat_reloaded_after_concurrent_refresh', {
        sessionId: session.sessionId,
      });
      return { kind: 'ok', uat: reloaded.feishu.accessToken };
    }

    // If current UAT is still unexpired (we only failed the proactive 5-min refresh), keep serving
    if (session.feishu.expiresAt > Date.now()) {
      logger.warn('proxy_uat_proactive_refresh_failed_using_current', {
        sessionId: session.sessionId,
        error: err instanceof Error ? err.message : 'unknown',
      });
      return { kind: 'ok', uat: session.feishu.accessToken };
    }

    if (err instanceof FeishuApiError && err.isPermanentAuthError()) {
      logger.warn('proxy_uat_auto_refresh_permanent_failure', {
        sessionId: session.sessionId,
        feishuCode: err.feishuCode,
      });
      return { kind: 'reauth' };
    }

    logger.warn('proxy_uat_auto_refresh_transient_failure', {
      sessionId: session.sessionId,
      error: err instanceof Error ? err.message : 'unknown',
    });
    return { kind: 'transient' };
  }
}

export async function handleMcpProxy(
  request: Request,
  config: AppConfig,
  storage: OAuthStorage,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  if (
    request.method !== 'POST' &&
    request.method !== 'GET' &&
    request.method !== 'DELETE'
  ) {
    return jsonResponse(
      {
        error: 'method_not_allowed',
        error_description: 'Use POST, GET, or DELETE for /mcp',
      },
      405,
      { Allow: 'POST, GET, DELETE, OPTIONS' }
    );
  }

  let upstreamAuthHeaderName: 'X-Lark-MCP-UAT' | 'X-Lark-MCP-TAT';
  let upstreamAuthHeaderValue: string;

  if (config.feishuAuthMode === 'tat') {
    // Fail closed in TAT debug mode unless DEBUG_BEARER_TOKEN is explicitly configured,
    // preventing arbitrary user OAuth sessions from escalating to app-wide tenant credentials.
    if (!config.debugBearerToken) {
      logger.error('proxy_tat_missing_debug_bearer_token');
      return jsonResponse(
        {
          error: 'service_unavailable',
          error_description:
            'TAT debug mode requires DEBUG_BEARER_TOKEN secret to be configured',
        },
        503
      );
    }

    const bearerToken = extractBearerToken(request);
    if (!bearerToken) {
      return unauthorizedResponse(config);
    }

    const isDebugBearer = await timingSafeEqual(
      bearerToken,
      config.debugBearerToken
    );
    if (!isDebugBearer) {
      return unauthorizedResponse(
        config,
        'invalid_token',
        'Invalid DEBUG_BEARER_TOKEN for TAT debug mode'
      );
    }

    try {
      upstreamAuthHeaderName = 'X-Lark-MCP-TAT';
      upstreamAuthHeaderValue = await getValidFeishuTenantToken(
        config,
        storage,
        fetchFn
      );
    } catch (err) {
      logger.error('proxy_tat_fetch_failed', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      return jsonResponse(
        {
          error: 'bad_gateway',
          error_description: 'Failed to obtain Feishu tenant_access_token',
        },
        502
      );
    }
  } else {
    const bearerToken = extractBearerToken(request);
    if (!bearerToken) {
      return unauthorizedResponse(config);
    }

    const session = await resolveSessionForBearer(bearerToken, storage);
    if (!session) {
      return unauthorizedResponse(
        config,
        'invalid_token',
        'Access token is invalid or expired'
      );
    }

    const uatResult = await ensureFreshUserAccessToken(
      session,
      config,
      storage,
      fetchFn
    );
    if (uatResult.kind === 'reauth') {
      return unauthorizedResponse(
        config,
        'invalid_token',
        'Feishu user authorization expired; please re-authenticate'
      );
    }
    if (uatResult.kind === 'transient') {
      return jsonResponse(
        {
          error: 'temporarily_unavailable',
          error_description:
            'Upstream Feishu OAuth service temporarily unavailable while refreshing token',
        },
        503
      );
    }

    upstreamAuthHeaderName = 'X-Lark-MCP-UAT';
    upstreamAuthHeaderValue = uatResult.uat;
  }

  // Construct upstream URL (preserving query parameters if any)
  const incomingUrl = new URL(request.url);
  const upstreamUrl = new URL(config.feishuMcpUpstreamUrl);
  if (incomingUrl.search) {
    upstreamUrl.search = incomingUrl.search;
  }

  const upstreamHeaders = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) {
      upstreamHeaders.set(name, value);
    }
  }
  if (!upstreamHeaders.has('accept')) {
    upstreamHeaders.set('Accept', 'application/json, text/event-stream');
  }
  // Avoid upstream gzip buffering SSE stream chunks
  if (
    request.method === 'GET' ||
    (upstreamHeaders.get('accept') ?? '')
      .toLowerCase()
      .includes('text/event-stream')
  ) {
    upstreamHeaders.set('Accept-Encoding', 'identity');
  }

  upstreamHeaders.set(upstreamAuthHeaderName, upstreamAuthHeaderValue);
  if (config.feishuAllowedTools) {
    upstreamHeaders.set('X-Lark-MCP-Allowed-Tools', config.feishuAllowedTools);
  }

  let upstreamResponse: Response;
  try {
    const hasBody = request.method !== 'GET';
    upstreamResponse = await fetchFn(upstreamUrl.toString(), {
      method: request.method,
      headers: upstreamHeaders,
      body: hasBody ? request.body : undefined,
      redirect: 'manual',
    });
  } catch (err) {
    logger.error('proxy_upstream_network_error', {
      method: request.method,
      error: err instanceof Error ? err.message : 'unknown',
    });
    return jsonResponse(
      {
        error: 'bad_gateway',
        error_description: 'Failed to connect to upstream Feishu MCP server',
      },
      502
    );
  }

  // Stream upstream response body directly without buffering into text/JSON
  const responseHeaders = new Headers();
  upstreamResponse.headers.forEach((value, key) => {
    if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
      responseHeaders.append(key, value);
    }
  });

  if (upstreamResponse.status === 401) {
    responseHeaders.set(
      'WWW-Authenticate',
      buildWwwAuthenticateHeader(
        config,
        'invalid_token',
        'Upstream Feishu MCP rejected credentials; please re-authenticate'
      )
    );
  }

  const contentType = responseHeaders.get('content-type') ?? '';
  if (
    contentType.toLowerCase().includes('text/event-stream') &&
    !responseHeaders.has('cache-control')
  ) {
    responseHeaders.set('Cache-Control', 'no-cache, no-transform');
  }

  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    responseHeaders.set(key, value);
  }

  logger.info('proxy_mcp_forwarded', {
    method: request.method,
    authMode: config.feishuAuthMode,
    upstreamStatus: upstreamResponse.status,
    contentType,
  });

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: responseHeaders,
  });
}
