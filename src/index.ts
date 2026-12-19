import { loadConfig } from './config';
import { logger } from './logger';
import {
  CORS_HEADERS,
  handleAuthorizationServerMetadata,
  handleAuthorize,
  handleCallback,
  handleProtectedResourceMetadata,
  handleRegister,
  handleToken,
  jsonResponse,
} from './oauth';
import { handleMcpProxy } from './proxy';
import { OAuthStorage } from './storage';
import type { Env } from './types';

export async function handleRequest(
  request: Request,
  env: Env,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        ...CORS_HEADERS,
        'Access-Control-Max-Age': '86400',
      },
    });
  }

  const config = loadConfig(env, request.url);
  const storage = new OAuthStorage(env.OAUTH_KV, config.tokenEncryptionKey);
  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/+$/, '') || '/';

  try {
    // Health check (intentionally minimal: no auth mode or secret metadata)
    if (pathname === '/health' && request.method === 'GET') {
      return jsonResponse({
        status: 'ok',
        service: 'feishu-mcp-oauth-proxy',
        timestamp: new Date().toISOString(),
      });
    }

    // OAuth 2.0 Protected Resource Metadata (RFC 9728)
    if (
      request.method === 'GET' &&
      (pathname === '/.well-known/oauth-protected-resource' ||
        pathname === '/.well-known/oauth-protected-resource/mcp')
    ) {
      return handleProtectedResourceMetadata(config);
    }

    // OAuth 2.0 Authorization Server Metadata (RFC 8414)
    if (
      request.method === 'GET' &&
      (pathname === '/.well-known/oauth-authorization-server' ||
        pathname === '/.well-known/oauth-authorization-server/mcp')
    ) {
      return handleAuthorizationServerMetadata(config);
    }

    // Dynamic Client Registration (RFC 7591, optional)
    if (pathname === '/register' && request.method === 'POST') {
      return await handleRegister(request, config, storage);
    }

    // OAuth 2.0 Authorization Endpoint
    if (pathname === '/authorize' && request.method === 'GET') {
      return await handleAuthorize(request, config, storage);
    }

    // Feishu OAuth Callback Endpoint
    if (pathname === '/callback' && request.method === 'GET') {
      return await handleCallback(request, config, storage, fetchFn);
    }

    // OAuth 2.0 Token Endpoint
    if (pathname === '/token' && request.method === 'POST') {
      return await handleToken(request, config, storage, fetchFn);
    }

    // Transparent Streamable HTTP / SSE MCP Proxy
    if (pathname === '/mcp') {
      return await handleMcpProxy(request, config, storage, fetchFn);
    }

    return jsonResponse(
      { error: 'not_found', error_description: 'Endpoint not found' },
      404
    );
  } catch (err) {
    logger.error('unhandled_worker_error', {
      path: pathname,
      method: request.method,
      error: err instanceof Error ? err.message : 'unknown',
    });
    return jsonResponse(
      { error: 'server_error', error_description: 'Internal server error' },
      500
    );
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
} satisfies ExportedHandler<Env>;
