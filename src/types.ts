export type FeishuAuthMode = 'uat' | 'tat';

export interface Env {
  OAUTH_KV: KVNamespace;

  // Feishu application secrets (configured via `wrangler secret put`)
  FEISHU_APP_ID?: string;
  FEISHU_APP_SECRET?: string;

  // Pre-configured static OAuth 2.0 client (configured via `wrangler secret put`)
  OAUTH_CLIENT_ID?: string;
  OAUTH_CLIENT_SECRET?: string;

  // Optional encryption key for encrypting Feishu tokens at rest in KV
  TOKEN_ENCRYPTION_KEY?: string;

  // Optional static Bearer token accepted ONLY when FEISHU_AUTH_MODE="tat"
  DEBUG_BEARER_TOKEN?: string;

  // Public vars (wrangler.toml [vars])
  FEISHU_MCP_UPSTREAM_URL?: string;
  FEISHU_AUTHORIZE_URL?: string;
  FEISHU_TOKEN_URL?: string;
  FEISHU_TAT_URL?: string;
  FEISHU_AUTH_MODE?: string;
  FEISHU_SCOPES?: string;
  FEISHU_ALLOWED_TOOLS?: string;
  PUBLIC_BASE_URL?: string;
  OAUTH_ALLOWED_REDIRECT_URIS?: string;
  ENABLE_DYNAMIC_REGISTRATION?: string;
  REQUIRE_PKCE?: string;
  PROXY_ACCESS_TOKEN_TTL_SECONDS?: string;
  PROXY_REFRESH_TOKEN_TTL_SECONDS?: string;
  DYNAMIC_CLIENT_TTL_SECONDS?: string;
  FEISHU_REFRESH_BUFFER_SECONDS?: string;
}

export interface AppConfig {
  publicBaseUrl: string;
  mcpResourceUrl: string;
  feishuMcpUpstreamUrl: string;
  feishuAuthorizeUrl: string;
  feishuTokenUrl: string;
  feishuTatUrl: string;
  feishuAuthMode: FeishuAuthMode;
  feishuAppId: string;
  feishuAppSecret: string;
  feishuScopes: string[];
  feishuAllowedTools?: string;
  staticClientId?: string;
  staticClientSecret?: string;
  allowedRedirectUris: string[];
  enableDynamicRegistration: boolean;
  requirePkce: boolean;
  proxyAccessTokenTtlSeconds: number;
  proxyRefreshTokenTtlSeconds: number;
  dynamicClientTtlSeconds: number;
  feishuRefreshBufferSeconds: number;
  tokenEncryptionKey?: string;
  debugBearerToken?: string;
}

export interface FeishuTokenBundle {
  accessToken: string;
  refreshToken?: string;
  /** Unix timestamp in milliseconds */
  expiresAt: number;
  /** Unix timestamp in milliseconds */
  refreshExpiresAt?: number;
  scope?: string;
}

export type TokenEndpointAuthMethod =
  | 'none'
  | 'client_secret_post'
  | 'client_secret_basic';

export interface OAuthClientRecord {
  clientId: string;
  clientSecretHash?: string;
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  redirectUris: string[];
  clientName?: string;
  isStatic?: boolean;
  createdAt: number;
}

export interface PendingAuthRecord {
  feishuState: string;
  clientId: string;
  redirectUri: string;
  clientState?: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256';
  requestedScope?: string;
  resource?: string;
  createdAt: number;
}

export interface AuthCodeRecord {
  clientId: string;
  redirectUri: string;
  codeChallenge?: string;
  codeChallengeMethod?: 'S256';
  scope: string;
  resource?: string;
  feishu: FeishuTokenBundle;
  createdAt: number;
}

export interface SessionRecord {
  sessionId: string;
  clientId: string;
  scope: string;
  resource?: string;
  feishu: FeishuTokenBundle;
  accessTokenHash?: string;
  refreshTokenHash?: string;
  createdAt: number;
  updatedAt: number;
}

export interface TokenIndexRecord {
  sessionId: string;
  clientId: string;
  /** Unix timestamp in milliseconds */
  expiresAt: number;
}

export interface CachedTatRecord {
  tenantAccessToken: string;
  /** Unix timestamp in milliseconds */
  expiresAt: number;
}
