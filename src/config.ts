import type { AppConfig, Env, FeishuAuthMode } from './types';

const DEFAULT_UPSTREAM_MCP_URL = 'https://mcp.feishu.cn/mcp';
const DEFAULT_FEISHU_AUTHORIZE_URL =
  'https://accounts.feishu.cn/open-apis/authen/v1/authorize';
const DEFAULT_FEISHU_TOKEN_URL =
  'https://open.feishu.cn/open-apis/authen/v2/oauth/token';
const DEFAULT_FEISHU_TAT_URL =
  'https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal';
const DEFAULT_FEISHU_SCOPES = [
  'offline_access',
  'docx:document',
  'wiki:wiki',
  'drive:drive',
];

function parseBoolean(value: string | undefined, defaultValue: boolean): boolean {
  if (value === undefined || value.trim() === '') {
    return defaultValue;
  }
  const normalized = value.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') {
    return true;
  }
  if (normalized === 'false' || normalized === '0' || normalized === 'no') {
    return false;
  }
  return defaultValue;
}

function parsePositiveInt(
  value: string | undefined,
  defaultValue: number,
  minValue = 1
): number {
  if (!value || value.trim() === '') {
    return defaultValue;
  }
  const parsed = Number.parseInt(value.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < minValue) {
    return defaultValue;
  }
  return parsed;
}

function parseList(value: string | undefined, separator: RegExp): string[] {
  if (!value) {
    return [];
  }
  return value
    .split(separator)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseFeishuScopes(raw: string | undefined): string[] {
  const scopes = parseList(raw, /[\s,]+/);
  const resolved = scopes.length > 0 ? scopes : [...DEFAULT_FEISHU_SCOPES];
  // Always ensure offline_access is requested so Feishu returns a refresh_token
  if (!resolved.includes('offline_access')) {
    resolved.unshift('offline_access');
  }
  return Array.from(new Set(resolved));
}

function parseAuthMode(raw: string | undefined): FeishuAuthMode {
  return raw?.trim().toLowerCase() === 'tat' ? 'tat' : 'uat';
}

function normalizeBaseUrl(raw: string | undefined, requestUrl: string): string {
  const candidate = raw?.trim();
  if (candidate) {
    return candidate.replace(/\/+$/, '');
  }
  return new URL(requestUrl).origin;
}

export function loadConfig(env: Env, requestUrl: string): AppConfig {
  const publicBaseUrl = normalizeBaseUrl(env.PUBLIC_BASE_URL, requestUrl);
  const feishuAllowedTools = env.FEISHU_ALLOWED_TOOLS?.trim() || undefined;
  const staticClientId = env.OAUTH_CLIENT_ID?.trim() || undefined;
  const staticClientSecret = env.OAUTH_CLIENT_SECRET?.trim() || undefined;
  const tokenEncryptionKey = env.TOKEN_ENCRYPTION_KEY?.trim() || undefined;
  const debugBearerToken = env.DEBUG_BEARER_TOKEN?.trim() || undefined;

  return {
    publicBaseUrl,
    mcpResourceUrl: `${publicBaseUrl}/mcp`,
    feishuMcpUpstreamUrl:
      env.FEISHU_MCP_UPSTREAM_URL?.trim() || DEFAULT_UPSTREAM_MCP_URL,
    feishuAuthorizeUrl:
      env.FEISHU_AUTHORIZE_URL?.trim() || DEFAULT_FEISHU_AUTHORIZE_URL,
    feishuTokenUrl: env.FEISHU_TOKEN_URL?.trim() || DEFAULT_FEISHU_TOKEN_URL,
    feishuTatUrl: env.FEISHU_TAT_URL?.trim() || DEFAULT_FEISHU_TAT_URL,
    feishuAuthMode: parseAuthMode(env.FEISHU_AUTH_MODE),
    feishuAppId: env.FEISHU_APP_ID?.trim() || '',
    feishuAppSecret: env.FEISHU_APP_SECRET?.trim() || '',
    feishuScopes: parseFeishuScopes(env.FEISHU_SCOPES),
    feishuAllowedTools,
    staticClientId,
    staticClientSecret,
    allowedRedirectUris: parseList(env.OAUTH_ALLOWED_REDIRECT_URIS, /,+/),
    enableDynamicRegistration: parseBoolean(
      env.ENABLE_DYNAMIC_REGISTRATION,
      false
    ),
    requirePkce: parseBoolean(env.REQUIRE_PKCE, true),
    proxyAccessTokenTtlSeconds: parsePositiveInt(
      env.PROXY_ACCESS_TOKEN_TTL_SECONDS,
      3600,
      60
    ),
    proxyRefreshTokenTtlSeconds: parsePositiveInt(
      env.PROXY_REFRESH_TOKEN_TTL_SECONDS,
      2592000,
      300
    ),
    dynamicClientTtlSeconds: parsePositiveInt(
      env.DYNAMIC_CLIENT_TTL_SECONDS,
      2592000,
      300
    ),
    feishuRefreshBufferSeconds: parsePositiveInt(
      env.FEISHU_REFRESH_BUFFER_SECONDS,
      300,
      30
    ),
    tokenEncryptionKey,
    debugBearerToken,
  };
}
