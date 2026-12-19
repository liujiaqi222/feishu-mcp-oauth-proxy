import { logger } from './logger';
import type { OAuthStorage } from './storage';
import type { AppConfig, FeishuTokenBundle } from './types';

const TRANSIENT_FEISHU_ERROR_CODES = new Set<number | string>([
  'non_json_response',
  'temporarily_unavailable',
  'server_error',
  99991400, // Feishu rate limit
  99991403, // Feishu quota / throttling
  2200, // Internal server error
]);

export class FeishuApiError extends Error {
  constructor(
    message: string,
    public readonly httpStatus: number,
    public readonly feishuCode?: number | string
  ) {
    super(message);
    this.name = 'FeishuApiError';
  }

  /**
   * Returns true only when Feishu definitively rejected the grant/token
   * (invalid_grant, expired/revoked refresh_token, etc.), as opposed to
   * transient 5xx / 429 / network failures where the user's session should be preserved.
   */
  isPermanentAuthError(): boolean {
    if (this.httpStatus === 0 || this.httpStatus === 408 || this.httpStatus === 429 || this.httpStatus >= 500) {
      return false;
    }
    if (
      this.feishuCode !== undefined &&
      TRANSIENT_FEISHU_ERROR_CODES.has(this.feishuCode)
    ) {
      return false;
    }
    return true;
  }
}

interface RawFeishuTokenResponse {
  code?: number;
  msg?: string;
  error?: string;
  error_description?: string;
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  refresh_token_expires_in?: number;
  refresh_expires_in?: number;
  scope?: string;
  data?: {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    refresh_token_expires_in?: number;
    refresh_expires_in?: number;
    scope?: string;
  };
}

interface RawFeishuTatResponse {
  code?: number;
  msg?: string;
  tenant_access_token?: string;
  expire?: number;
}

const inFlightUserRefreshes = new Map<string, Promise<FeishuTokenBundle>>();

function assertFeishuAppCredentials(config: AppConfig): void {
  if (!config.feishuAppId || !config.feishuAppSecret) {
    throw new FeishuApiError(
      'FEISHU_APP_ID and FEISHU_APP_SECRET must be configured via wrangler secret put',
      500,
      'missing_feishu_credentials'
    );
  }
}

export function buildFeishuAuthorizeUrl(
  config: AppConfig,
  feishuState: string
): string {
  assertFeishuAppCredentials(config);

  const url = new URL(config.feishuAuthorizeUrl);
  url.searchParams.set('client_id', config.feishuAppId);
  url.searchParams.set('redirect_uri', `${config.publicBaseUrl}/callback`);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', config.feishuScopes.join(' '));
  url.searchParams.set('state', feishuState);
  return url.toString();
}

function parseFeishuTokenResponse(
  status: number,
  body: RawFeishuTokenResponse
): FeishuTokenBundle {
  const apiError =
    body.error ||
    (typeof body.code === 'number' && body.code !== 0 ? body.code : undefined);

  if (status < 200 || status >= 300 || apiError !== undefined) {
    const description =
      body.error_description || body.msg || `Feishu token request failed (${status})`;
    throw new FeishuApiError(description, status, apiError);
  }

  const payload = body.access_token ? body : body.data;
  const accessToken = payload?.access_token;
  if (!accessToken) {
    throw new FeishuApiError(
      'Feishu token response missing access_token',
      502,
      'missing_access_token'
    );
  }

  const now = Date.now();
  const expiresInSeconds =
    typeof payload?.expires_in === 'number' && payload.expires_in > 0
      ? payload.expires_in
      : 7200;
  const refreshExpiresInSeconds =
    typeof payload?.refresh_token_expires_in === 'number' &&
    payload.refresh_token_expires_in > 0
      ? payload.refresh_token_expires_in
      : typeof payload?.refresh_expires_in === 'number' &&
          payload.refresh_expires_in > 0
        ? payload.refresh_expires_in
        : undefined;

  return {
    accessToken,
    refreshToken: payload?.refresh_token,
    expiresAt: now + expiresInSeconds * 1000,
    refreshExpiresAt: refreshExpiresInSeconds
      ? now + refreshExpiresInSeconds * 1000
      : undefined,
    scope: payload?.scope,
  };
}

export async function exchangeFeishuCode(
  config: AppConfig,
  code: string,
  fetchFn: typeof fetch = fetch
): Promise<FeishuTokenBundle> {
  assertFeishuAppCredentials(config);

  const response = await fetchFn(config.feishuTokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      grant_type: 'authorization_code',
      client_id: config.feishuAppId,
      client_secret: config.feishuAppSecret,
      code,
      redirect_uri: `${config.publicBaseUrl}/callback`,
    }),
  });

  const rawText = await response.text();
  let parsed: RawFeishuTokenResponse;
  try {
    parsed = JSON.parse(rawText) as RawFeishuTokenResponse;
  } catch {
    logger.error('feishu_code_exchange_non_json', { status: response.status });
    throw new FeishuApiError(
      'Feishu token endpoint returned non-JSON response',
      502,
      'non_json_response'
    );
  }

  const bundle = parseFeishuTokenResponse(response.status, parsed);
  logger.info('feishu_code_exchanged', {
    refreshable: Boolean(bundle.refreshToken),
    expiresInMs: bundle.expiresAt - Date.now(),
  });
  return bundle;
}

export async function refreshFeishuUserToken(
  config: AppConfig,
  refreshToken: string,
  fetchFn: typeof fetch = fetch
): Promise<FeishuTokenBundle> {
  assertFeishuAppCredentials(config);

  let response: Response;
  try {
    response = await fetchFn(config.feishuTokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        grant_type: 'refresh_token',
        client_id: config.feishuAppId,
        client_secret: config.feishuAppSecret,
        refresh_token: refreshToken,
      }),
    });
  } catch (err) {
    throw new FeishuApiError(
      err instanceof Error ? err.message : 'Network error refreshing Feishu token',
      0,
      'temporarily_unavailable'
    );
  }

  const rawText = await response.text();
  let parsed: RawFeishuTokenResponse;
  try {
    parsed = JSON.parse(rawText) as RawFeishuTokenResponse;
  } catch {
    logger.error('feishu_refresh_non_json', { status: response.status });
    throw new FeishuApiError(
      'Feishu token refresh returned non-JSON response',
      502,
      'non_json_response'
    );
  }

  const bundle = parseFeishuTokenResponse(response.status, parsed);
  logger.info('feishu_uat_refreshed', {
    refreshRotated: Boolean(bundle.refreshToken),
    expiresInMs: bundle.expiresAt - Date.now(),
  });
  return bundle;
}

/**
 * Coalesces concurrent Feishu UAT refreshes for the same session within the
 * current Worker isolate so single-use rotating refresh_tokens are not spent twice.
 */
export function refreshFeishuUserTokenSingleflight(
  sessionId: string,
  task: () => Promise<FeishuTokenBundle>
): Promise<FeishuTokenBundle> {
  const existing = inFlightUserRefreshes.get(sessionId);
  if (existing) {
    return existing;
  }
  const promise = task().finally(() => {
    inFlightUserRefreshes.delete(sessionId);
  });
  inFlightUserRefreshes.set(sessionId, promise);
  return promise;
}

export async function getValidFeishuTenantToken(
  config: AppConfig,
  storage: OAuthStorage,
  fetchFn: typeof fetch = fetch
): Promise<string> {
  assertFeishuAppCredentials(config);

  const bufferMs = config.feishuRefreshBufferSeconds * 1000;
  const cached = await storage.getCachedTat();
  if (cached && cached.expiresAt - Date.now() > bufferMs) {
    return cached.tenantAccessToken;
  }

  const response = await fetchFn(config.feishuTatUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      app_id: config.feishuAppId,
      app_secret: config.feishuAppSecret,
    }),
  });

  const rawText = await response.text();
  let parsed: RawFeishuTatResponse;
  try {
    parsed = JSON.parse(rawText) as RawFeishuTatResponse;
  } catch {
    logger.error('feishu_tat_non_json', { status: response.status });
    throw new FeishuApiError(
      'Feishu tenant_access_token endpoint returned non-JSON response',
      502,
      'non_json_response'
    );
  }

  if (
    !response.ok ||
    (typeof parsed.code === 'number' && parsed.code !== 0) ||
    !parsed.tenant_access_token
  ) {
    throw new FeishuApiError(
      parsed.msg || `Failed to obtain tenant_access_token (${response.status})`,
      response.status,
      parsed.code
    );
  }

  const expireSeconds =
    typeof parsed.expire === 'number' && parsed.expire > 0
      ? parsed.expire
      : 7200;
  const expiresAt = Date.now() + expireSeconds * 1000;

  await storage.saveCachedTat(
    { tenantAccessToken: parsed.tenant_access_token, expiresAt },
    expireSeconds
  );

  logger.info('feishu_tat_fetched', { expireSeconds });
  return parsed.tenant_access_token;
}
