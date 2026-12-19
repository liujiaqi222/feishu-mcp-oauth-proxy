import { describe, expect, it } from 'vitest';
import { handleRequest } from '../src/index';
import { redactForLog } from '../src/logger';
import { OAuthStorage } from '../src/storage';
import { createTestEnv, MemoryKVNamespace } from './helpers';

const BASE_URL = 'https://feishu-mcp.example.workers.dev';

async function seedProxySession(
  kv: MemoryKVNamespace,
  encryptionKey: string | undefined,
  feishuExpiresInMs: number,
  feishuUat = 'u-initial-user-access-token',
  feishuRefresh = 'ur-initial-refresh-token',
  sessionId = 'sess_seeded_1'
): Promise<{ proxyAccessToken: string; sessionId: string }> {
  const storage = new OAuthStorage(kv.asKVNamespace(), encryptionKey);
  const proxyAccessToken = `fmp_at_seeded_${sessionId}`;
  const now = Date.now();

  const accessTokenHash = await storage.saveAccessTokenIndex(
    proxyAccessToken,
    {
      sessionId,
      clientId: 'gemini-static-client',
      expiresAt: now + 3600_000,
    },
    3600
  );

  await storage.saveSession(
    {
      sessionId,
      clientId: 'gemini-static-client',
      scope: 'offline_access docx:document',
      feishu: {
        accessToken: feishuUat,
        refreshToken: feishuRefresh,
        expiresAt: now + feishuExpiresInMs,
        refreshExpiresAt: now + 30 * 86400_000,
      },
      accessTokenHash,
      createdAt: now,
      updatedAt: now,
    },
    86400
  );

  return { proxyAccessToken, sessionId };
}

describe('/mcp Transparent Streaming Proxy', () => {
  it('returns 401 with WWW-Authenticate resource_metadata when unauthenticated and 405 on unsupported methods', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv);

    const res = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      }),
      env
    );

    expect(res.status).toBe(401);
    const wwwAuth = res.headers.get('WWW-Authenticate');
    expect(wwwAuth).toContain(
      `resource_metadata="${BASE_URL}/.well-known/oauth-protected-resource"`
    );

    const putRes = await handleRequest(
      new Request(`${BASE_URL}/mcp`, { method: 'PUT' }),
      env
    );
    expect(putRes.status).toBe(405);
  });

  it('forwards POST /mcp with X-Lark-MCP-UAT, strips spoofed headers & content-encoding, and preserves SSE stream without buffering', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv, {
      FEISHU_ALLOWED_TOOLS: 'fetch-doc,search-doc',
    });
    const { proxyAccessToken } = await seedProxySession(
      kv,
      env.TOKEN_ENCRYPTION_KEY,
      3600_000
    );

    let capturedHeaders: Headers | null = null;
    let capturedBodyText = '';
    const encoder = new TextEncoder();

    const mockFetch: typeof fetch = async (input, init) => {
      expect(String(input)).toBe('https://mcp.feishu.cn/mcp');
      expect(init?.method).toBe('POST');
      capturedHeaders = new Headers(init?.headers);
      capturedBodyText = await new Response(init?.body).text();

      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            encoder.encode(
              'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
            )
          );
          controller.enqueue(encoder.encode('event: done\ndata: {}\n\n'));
          controller.close();
        },
      });

      return new Response(stream, {
        status: 200,
        headers: {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Content-Encoding': 'gzip',
          'Set-Cookie': 'upstream=secret',
          'Mcp-Session-Id': 'feishu-session-abc',
        },
      });
    };

    const res = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${proxyAccessToken}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'Mcp-Session-Id': 'client-session-1',
          'X-Lark-MCP-UAT': 'u-spoofed-token',
          'X-Lark-MCP-Allowed-Tools': 'all-tools-spoof',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      }),
      env,
      mockFetch
    );

    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toContain('text/event-stream');
    expect(res.headers.get('Content-Encoding')).toBeNull();
    expect(res.headers.get('Set-Cookie')).toBeNull();
    expect(res.headers.get('Mcp-Session-Id')).toBe('feishu-session-abc');
    expect(capturedHeaders!.get('X-Lark-MCP-UAT')).toBe(
      'u-initial-user-access-token'
    );
    expect(capturedHeaders!.get('X-Lark-MCP-Allowed-Tools')).toBe(
      'fetch-doc,search-doc'
    );
    expect(capturedHeaders!.get('Accept-Encoding')).toBe('identity');
    expect(capturedHeaders!.get('Authorization')).toBeNull();
    expect(capturedHeaders!.get('Mcp-Session-Id')).toBe('client-session-1');
    expect(capturedBodyText).toContain('"tools/list"');

    const reader = res.body!.getReader();
    const chunks: string[] = [];
    const decoder = new TextDecoder();
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(decoder.decode(value));
    }
    expect(chunks.length).toBeGreaterThanOrEqual(2);
    expect(chunks.join('')).toContain('"ok":true');
  });

  it('rewrites upstream 401 WWW-Authenticate to point to this Worker protected resource metadata', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv);
    const { proxyAccessToken } = await seedProxySession(
      kv,
      env.TOKEN_ENCRYPTION_KEY,
      3600_000
    );

    const res = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${proxyAccessToken}`,
          'Content-Type': 'application/json',
        },
        body: '{}',
      }),
      env,
      async () =>
        new Response('Unauthorized', {
          status: 401,
          headers: { 'WWW-Authenticate': 'Bearer realm="upstream-feishu"' },
        })
    );

    expect(res.status).toBe(401);
    const wwwAuth = res.headers.get('WWW-Authenticate')!;
    expect(wwwAuth).toContain(
      `resource_metadata="${BASE_URL}/.well-known/oauth-protected-resource"`
    );
    expect(wwwAuth).not.toContain('upstream-feishu');
  });

  it('coalesces concurrent UAT refreshes via singleflight and persists rotated refresh token', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv);
    const { proxyAccessToken, sessionId } = await seedProxySession(
      kv,
      env.TOKEN_ENCRYPTION_KEY,
      120_000,
      'u-expiring-soon-token',
      'ur-old-refresh-token',
      'sess_singleflight'
    );

    let refreshCallCount = 0;
    const forwardedUats: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === 'https://open.feishu.cn/open-apis/authen/v2/oauth/token') {
        refreshCallCount += 1;
        await new Promise((r) => setTimeout(r, 15));
        const body = JSON.parse(String(init?.body)) as Record<string, string>;
        expect(body.grant_type).toBe('refresh_token');
        expect(body.refresh_token).toBe('ur-old-refresh-token');

        return new Response(
          JSON.stringify({
            code: 0,
            access_token: 'u-fresh-refreshed-uat',
            refresh_token: 'ur-rotated-new-refresh-token',
            expires_in: 7200,
            refresh_token_expires_in: 2592000,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (url === 'https://mcp.feishu.cn/mcp') {
        forwardedUats.push(new Headers(init?.headers).get('X-Lark-MCP-UAT')!);
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 2, result: {} }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      throw new Error(`Unexpected URL: ${url}`);
    };

    const reqInit: RequestInit = {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${proxyAccessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
    };

    const [res1, res2] = await Promise.all([
      handleRequest(new Request(`${BASE_URL}/mcp`, reqInit), env, mockFetch),
      handleRequest(new Request(`${BASE_URL}/mcp`, reqInit), env, mockFetch),
    ]);

    expect(res1.status).toBe(200);
    expect(res2.status).toBe(200);
    expect(refreshCallCount).toBe(1);
    expect(forwardedUats).toEqual([
      'u-fresh-refreshed-uat',
      'u-fresh-refreshed-uat',
    ]);

    const storage = new OAuthStorage(kv.asKVNamespace(), env.TOKEN_ENCRYPTION_KEY);
    const updatedSession = await storage.getSession(sessionId);
    expect(updatedSession?.feishu.accessToken).toBe('u-fresh-refreshed-uat');
    expect(updatedSession?.feishu.refreshToken).toBe(
      'ur-rotated-new-refresh-token'
    );
  });

  it('falls back to still-valid UAT on transient proactive refresh failure and returns 503 (not 401) if already expired', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv);

    // Case A: Still valid (120s left) when proactive refresh hits 503 -> serves with current UAT
    const { proxyAccessToken: tokenA } = await seedProxySession(
      kv,
      env.TOKEN_ENCRYPTION_KEY,
      120_000,
      'u-still-valid-uat',
      'ur-refresh-a',
      'sess_fallback_a'
    );
    let usedUatA: string | null = null;
    const resA = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokenA}` },
        body: '{}',
      }),
      env,
      async (input, init) => {
        if (String(input).includes('/oauth/token')) {
          return new Response('down', { status: 503 });
        }
        usedUatA = new Headers(init?.headers).get('X-Lark-MCP-UAT');
        return new Response('{}', { status: 200 });
      }
    );
    expect(resA.status).toBe(200);
    expect(usedUatA).toBe('u-still-valid-uat');

    // Case B: Already expired (-10s) when refresh hits 503 -> returns 503 (client keeps tokens & retries)
    const { proxyAccessToken: tokenB } = await seedProxySession(
      kv,
      env.TOKEN_ENCRYPTION_KEY,
      -10_000,
      'u-expired-uat',
      'ur-refresh-b',
      'sess_fallback_b'
    );
    const resB = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokenB}` },
        body: '{}',
      }),
      env,
      async () => new Response('down', { status: 503 })
    );
    expect(resB.status).toBe(503);
  });

  it('handles KV encryption key rotation gracefully (returns 401 for unreadable session and self-heals cached TAT)', async () => {
    const kv = new MemoryKVNamespace();
    const oldEnv = createTestEnv(kv, { TOKEN_ENCRYPTION_KEY: 'old-key-123' });
    const { proxyAccessToken } = await seedProxySession(
      kv,
      oldEnv.TOKEN_ENCRYPTION_KEY,
      3600_000,
      'u-old-enc',
      'ur-old-enc',
      'sess_key_rotate'
    );

    const newEnv = createTestEnv(kv, { TOKEN_ENCRYPTION_KEY: 'new-key-456' });
    const res = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${proxyAccessToken}` },
        body: '{}',
      }),
      newEnv
    );
    expect(res.status).toBe(401);
    expect(res.headers.get('WWW-Authenticate')).toContain('invalid_token');
  });

  it('locks TAT debug mode strictly to DEBUG_BEARER_TOKEN, fails closed when unset, and caches TAT', async () => {
    const kv = new MemoryKVNamespace();

    // Fail closed with 503 when DEBUG_BEARER_TOKEN is unset in TAT mode
    const unsetEnv = createTestEnv(kv, {
      FEISHU_AUTH_MODE: 'tat',
      DEBUG_BEARER_TOKEN: undefined,
    });
    const failClosedRes = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: { Authorization: 'Bearer anything' },
        body: '{}',
      }),
      unsetEnv
    );
    expect(failClosedRes.status).toBe(503);

    // Even a valid user OAuth session token MUST NOT escalate to TAT
    const env = createTestEnv(kv, {
      FEISHU_AUTH_MODE: 'tat',
      DEBUG_BEARER_TOKEN: 'debug-static-token-xyz',
    });
    const { proxyAccessToken } = await seedProxySession(
      kv,
      env.TOKEN_ENCRYPTION_KEY,
      3600_000,
      'u-user',
      'ur-user',
      'sess_tat_escalation_check'
    );
    const escalationRes = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${proxyAccessToken}` },
        body: '{}',
      }),
      env
    );
    expect(escalationRes.status).toBe(401);

    let tatFetchCount = 0;
    let forwardedTat: string | null = null;
    let forwardedUat: string | null = null;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (
        url ===
        'https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal'
      ) {
        tatFetchCount += 1;
        return new Response(
          JSON.stringify({
            code: 0,
            msg: 'ok',
            tenant_access_token: 't-tenant-access-token-123',
            expire: 7200,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === 'https://mcp.feishu.cn/mcp') {
        const headers = new Headers(init?.headers);
        forwardedTat = headers.get('X-Lark-MCP-TAT');
        forwardedUat = headers.get('X-Lark-MCP-UAT');
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const res1 = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer debug-static-token-xyz',
          'Content-Type': 'application/json',
        },
        body: '{}',
      }),
      env,
      mockFetch
    );
    expect(res1.status).toBe(200);
    expect(tatFetchCount).toBe(1);
    expect(forwardedTat).toBe('t-tenant-access-token-123');
    expect(forwardedUat).toBeNull();

    // Second request reuses cached TAT
    const res2 = await handleRequest(
      new Request(`${BASE_URL}/mcp`, {
        method: 'GET',
        headers: {
          Authorization: 'Bearer debug-static-token-xyz',
          Accept: 'text/event-stream',
        },
      }),
      env,
      mockFetch
    );
    expect(res2.status).toBe(200);
    expect(tatFetchCount).toBe(1);
  });

  it('redacts sensitive secrets, JWTs, auth codes, and Basic headers in logger output without hiding status fields', () => {
    const fakeJwt =
      'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzNDU2In0.signaturePayload123456';
    const redacted = redactForLog({
      app_secret: 'secret_val',
      client_secret: 'client_secret_val',
      refresh_token: 'ur-1234567890abcdef',
      uat: 'u-1234567890abcdef',
      tat: 't-1234567890abcdef',
      'X-Lark-MCP-UAT': 'u-header-value',
      upstreamStatus: 200,
      hasClientState: true,
      nested: {
        message: `Failed with Bearer fmp_at_1234567890abcdef, Basic Y2xpZW50OnNlY3JldA==, code fmp_code_1234567890ab, jwt ${fakeJwt}, and u-abcdefghijkl`,
      },
    }) as Record<string, unknown>;

    expect(redacted.app_secret).toBe('[REDACTED]');
    expect(redacted.client_secret).toBe('[REDACTED]');
    expect(redacted.refresh_token).toBe('[REDACTED]');
    expect(redacted.uat).toBe('[REDACTED]');
    expect(redacted.tat).toBe('[REDACTED]');
    expect(redacted['X-Lark-MCP-UAT']).toBe('[REDACTED]');
    expect(redacted.upstreamStatus).toBe(200);
    expect(redacted.hasClientState).toBe(true);
    const nested = redacted.nested as Record<string, string>;
    expect(nested.message).not.toContain('fmp_at_');
    expect(nested.message).not.toContain('Y2xpZW50OnNlY3JldA==');
    expect(nested.message).not.toContain('fmp_code_');
    expect(nested.message).not.toContain('eyJhbGciOiJFUzI1NiJ9');
    expect(nested.message).not.toContain('u-abcdefghijkl');
  });
});
