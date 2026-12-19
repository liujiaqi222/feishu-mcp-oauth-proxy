import { describe, expect, it } from 'vitest';
import { handleRequest } from '../src/index';
import {
  isValidRedirectUriFormat,
  matchesAllowedRedirectPattern,
} from '../src/oauth';
import { createPkcePair, createTestEnv, MemoryKVNamespace } from './helpers';

const BASE_URL = 'https://feishu-mcp.example.workers.dev';
const CLIENT_REDIRECT_URI = 'https://gemini.google.com/oauth/callback';

describe('MCP OAuth 2.0 Endpoints', () => {
  it('returns minimal health check without leaking secrets or auth mode', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv);

    const res = await handleRequest(new Request(`${BASE_URL}/health`), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.status).toBe('ok');
    expect(body.auth_mode).toBeUndefined();
    expect(JSON.stringify(body)).not.toContain('test_feishu_app_secret');
  });

  it('serves RFC 9728 protected resource metadata and RFC 8414 authorization server metadata', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv, { ENABLE_DYNAMIC_REGISTRATION: 'true' });

    const prmRes = await handleRequest(
      new Request(`${BASE_URL}/.well-known/oauth-protected-resource`),
      env
    );
    expect(prmRes.status).toBe(200);
    const prm = (await prmRes.json()) as Record<string, unknown>;
    expect(prm.resource).toBe(`${BASE_URL}/mcp`);
    expect(prm.authorization_servers).toEqual([BASE_URL]);
    expect(prm.bearer_methods_supported).toEqual(['header']);

    const prmSubRes = await handleRequest(
      new Request(`${BASE_URL}/.well-known/oauth-protected-resource/mcp`),
      env
    );
    expect(prmSubRes.status).toBe(200);

    const asmRes = await handleRequest(
      new Request(`${BASE_URL}/.well-known/oauth-authorization-server`),
      env
    );
    expect(asmRes.status).toBe(200);
    const asm = (await asmRes.json()) as Record<string, unknown>;
    expect(asm.issuer).toBe(BASE_URL);
    expect(asm.authorization_endpoint).toBe(`${BASE_URL}/authorize`);
    expect(asm.token_endpoint).toBe(`${BASE_URL}/token`);
    expect(asm.registration_endpoint).toBe(`${BASE_URL}/register`);
    expect(asm.code_challenge_methods_supported).toEqual(['S256']);
    expect(asm.grant_types_supported).toEqual([
      'authorization_code',
      'refresh_token',
    ]);
  });

  it('validates redirect_uri strictly against userinfo, empty fragments, and domain suffix bypasses', () => {
    expect(isValidRedirectUriFormat('https://gemini.google.com/cb')).toBe(true);
    expect(isValidRedirectUriFormat('http://localhost:8788/callback')).toBe(
      true
    );
    expect(isValidRedirectUriFormat('https://gemini.google.com/cb#')).toBe(
      false
    );
    expect(isValidRedirectUriFormat('https://trusted.com@evil.com/cb')).toBe(
      false
    );
    expect(isValidRedirectUriFormat('http://evil.com/cb')).toBe(false);

    expect(
      matchesAllowedRedirectPattern(
        'https://gemini.google.com/oauth/cb',
        'https://gemini.google.com/*'
      )
    ).toBe(true);
    expect(
      matchesAllowedRedirectPattern(
        'https://gemini.google.com.evil.com/oauth/cb',
        'https://gemini.google.com*'
      )
    ).toBe(false);
    expect(
      matchesAllowedRedirectPattern(
        'https://gemini.google.com/other',
        'https://gemini.google.com/oauth/*'
      )
    ).toBe(false);
  });

  it('completes full static-client OAuth 2.0 + PKCE S256 flow, handles Basic + secrets, encrypts KV tokens, and rotates refresh tokens', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv, {
      OAUTH_ALLOWED_REDIRECT_URIS: 'https://gemini.google.com/oauth/*',
    });
    const pkce = await createPkcePair();

    // Disallowed redirect_uri returns 400 (never 302 open redirect)
    const badRedirectUrl = new URL(`${BASE_URL}/authorize`);
    badRedirectUrl.searchParams.set('response_type', 'code');
    badRedirectUrl.searchParams.set('client_id', 'gemini-static-client');
    badRedirectUrl.searchParams.set('redirect_uri', 'https://evil.example/cb');
    badRedirectUrl.searchParams.set('code_challenge', pkce.challenge);
    badRedirectUrl.searchParams.set('code_challenge_method', 'S256');
    const badRedirectRes = await handleRequest(
      new Request(badRedirectUrl.toString()),
      env
    );
    expect(badRedirectRes.status).toBe(400);

    // 1. /authorize redirects to Feishu with configured scopes, RFC 8707 resource, and server-generated state
    const authorizeUrl = new URL(`${BASE_URL}/authorize`);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('client_id', 'gemini-static-client');
    authorizeUrl.searchParams.set('redirect_uri', CLIENT_REDIRECT_URI);
    authorizeUrl.searchParams.set('state', 'client-csrf-state-xyz');
    authorizeUrl.searchParams.set('code_challenge', pkce.challenge);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    authorizeUrl.searchParams.set('resource', `${BASE_URL}/mcp`);

    const authRes = await handleRequest(
      new Request(authorizeUrl.toString()),
      env
    );
    expect(authRes.status).toBe(302);

    const feishuRedirect = new URL(authRes.headers.get('Location')!);
    expect(feishuRedirect.origin).toBe('https://accounts.feishu.cn');
    expect(feishuRedirect.pathname).toBe('/open-apis/authen/v1/authorize');
    expect(feishuRedirect.searchParams.get('client_id')).toBe(
      'cli_test_app_id'
    );
    expect(feishuRedirect.searchParams.get('redirect_uri')).toBe(
      `${BASE_URL}/callback`
    );
    expect(feishuRedirect.searchParams.get('scope')).toContain(
      'offline_access'
    );
    expect(feishuRedirect.searchParams.get('scope')).toContain('docx:document');

    const feishuState = feishuRedirect.searchParams.get('state')!;
    expect(feishuState).toBeTruthy();
    expect(feishuState).not.toBe('client-csrf-state-xyz');

    // 2. Forged state on /callback is rejected (CSRF protection)
    const csrfRes = await handleRequest(
      new Request(`${BASE_URL}/callback?code=fake&state=forged-state`),
      env
    );
    expect(csrfRes.status).toBe(400);

    // 3. Valid /callback exchanges Feishu code and issues one-time proxy code
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      expect(url).toBe('https://open.feishu.cn/open-apis/authen/v2/oauth/token');
      const body = JSON.parse(String(init?.body)) as Record<string, string>;

      if (body.grant_type === 'authorization_code') {
        expect(body.code).toBe('feishu_auth_code_123');
        expect(body.redirect_uri).toBe(`${BASE_URL}/callback`);
        return new Response(
          JSON.stringify({
            code: 0,
            access_token: 'u-feishu-uat-initial-secret',
            refresh_token: 'ur-feishu-refresh-initial-secret',
            expires_in: 7200,
            refresh_token_expires_in: 2592000,
            scope: 'offline_access docx:document wiki:wiki drive:drive',
            token_type: 'Bearer',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      throw new Error(`Unexpected grant_type: ${body.grant_type}`);
    };

    const callbackRes = await handleRequest(
      new Request(
        `${BASE_URL}/callback?code=feishu_auth_code_123&state=${encodeURIComponent(feishuState)}`
      ),
      env,
      mockFetch
    );
    expect(callbackRes.status).toBe(302);

    const clientCallback = new URL(callbackRes.headers.get('Location')!);
    expect(clientCallback.origin + clientCallback.pathname).toBe(
      CLIENT_REDIRECT_URI
    );
    expect(clientCallback.searchParams.get('state')).toBe(
      'client-csrf-state-xyz'
    );
    const proxyCode = clientCallback.searchParams.get('code')!;
    expect(proxyCode).toMatch(/^fmp_code_/);

    // State cannot be replayed
    const replayStateRes = await handleRequest(
      new Request(
        `${BASE_URL}/callback?code=feishu_auth_code_123&state=${encodeURIComponent(feishuState)}`
      ),
      env,
      mockFetch
    );
    expect(replayStateRes.status).toBe(400);

    // 4. Verify raw KV values are encrypted (plaintext Feishu UAT never stored raw)
    const rawKvDump = Array.from(kv.store.values())
      .map((v) => v.value)
      .join('\n');
    expect(rawKvDump).not.toContain('u-feishu-uat-initial-secret');
    expect(rawKvDump).not.toContain('ur-feishu-refresh-initial-secret');

    // 5. Wrong Basic auth secret fails with 401 + WWW-Authenticate: Basic
    const badBasicRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: 'Basic ' + btoa('gemini-static-client:wrong-secret'),
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: proxyCode,
          redirect_uri: CLIENT_REDIRECT_URI,
          code_verifier: pkce.verifier,
        }),
      }),
      env
    );
    expect(badBasicRes.status).toBe(401);
    expect(badBasicRes.headers.get('WWW-Authenticate')).toContain('Basic');

    // Dual auth (Basic header + body client_secret) is rejected per RFC 6749 §2.3
    const validBasicHeader =
      'Basic ' +
      btoa('gemini-static-client:gemini-static-secret+with+plus/chars=');
    const dualAuthRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: validBasicHeader,
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_secret: 'gemini-static-secret+with+plus/chars=',
          code: proxyCode,
          redirect_uri: CLIENT_REDIRECT_URI,
          code_verifier: pkce.verifier,
        }),
      }),
      env
    );
    expect(dualAuthRes.status).toBe(400);

    // 6. Exchange code with raw Basic Auth (secret containing `+`) + valid PKCE verifier
    const tokenRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: validBasicHeader,
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: proxyCode,
          redirect_uri: CLIENT_REDIRECT_URI,
          code_verifier: pkce.verifier,
        }),
      }),
      env
    );
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as Record<string, unknown>;
    expect(tokenJson.token_type).toBe('Bearer');
    expect(tokenJson.access_token).toMatch(/^fmp_at_/);
    expect(tokenJson.refresh_token).toMatch(/^fmp_rt_/);
    expect(tokenJson.expires_in).toBe(3600);

    // 7. Proxy auth code is single-use
    const replayCodeRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: validBasicHeader,
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: proxyCode,
          redirect_uri: CLIENT_REDIRECT_URI,
          code_verifier: pkce.verifier,
        }),
      }),
      env
    );
    expect(replayCodeRes.status).toBe(400);

    // 8. Refresh token rotates proxy tokens and invalidates old refresh token
    const refreshRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'gemini-static-client',
          client_secret: 'gemini-static-secret+with+plus/chars=',
          refresh_token: String(tokenJson.refresh_token),
        }),
      }),
      env
    );
    expect(refreshRes.status).toBe(200);
    const refreshedJson = (await refreshRes.json()) as Record<string, unknown>;
    expect(refreshedJson.access_token).not.toBe(tokenJson.access_token);
    expect(refreshedJson.refresh_token).not.toBe(tokenJson.refresh_token);

    // Old refresh token is rejected after rotation
    const oldRefreshRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'gemini-static-client',
          client_secret: 'gemini-static-secret+with+plus/chars=',
          refresh_token: String(tokenJson.refresh_token),
        }),
      }),
      env
    );
    expect(oldRefreshRes.status).toBe(400);
  });

  it('rejects PKCE S256 mismatch on /token, rejects plain PKCE and invalid resource on /authorize, and forwards Feishu access_denied', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv);
    const pkce = await createPkcePair();

    // Reject plain PKCE
    const plainUrl = new URL(`${BASE_URL}/authorize`);
    plainUrl.searchParams.set('response_type', 'code');
    plainUrl.searchParams.set('client_id', 'gemini-static-client');
    plainUrl.searchParams.set('redirect_uri', CLIENT_REDIRECT_URI);
    plainUrl.searchParams.set('code_challenge', 'a'.repeat(43));
    plainUrl.searchParams.set('code_challenge_method', 'plain');
    const plainRes = await handleRequest(new Request(plainUrl.toString()), env);
    expect(plainRes.status).toBe(302);
    expect(new URL(plainRes.headers.get('Location')!).searchParams.get('error')).toBe('invalid_request');

    // Reject mismatched RFC 8707 resource
    const badResUrl = new URL(`${BASE_URL}/authorize`);
    badResUrl.searchParams.set('response_type', 'code');
    badResUrl.searchParams.set('client_id', 'gemini-static-client');
    badResUrl.searchParams.set('redirect_uri', CLIENT_REDIRECT_URI);
    badResUrl.searchParams.set('code_challenge', pkce.challenge);
    badResUrl.searchParams.set('code_challenge_method', 'S256');
    badResUrl.searchParams.set('resource', 'https://other-server.example/mcp');
    const badResRes = await handleRequest(new Request(badResUrl.toString()), env);
    expect(badResRes.status).toBe(302);
    expect(new URL(badResRes.headers.get('Location')!).searchParams.get('error')).toBe('invalid_target');

    // Run valid authorize + callback to get a code, then test wrong code_verifier on /token
    const authUrl = new URL(`${BASE_URL}/authorize`);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', 'gemini-static-client');
    authUrl.searchParams.set('redirect_uri', CLIENT_REDIRECT_URI);
    authUrl.searchParams.set('state', 's1');
    authUrl.searchParams.set('code_challenge', pkce.challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');

    const authRes = await handleRequest(new Request(authUrl.toString()), env);
    const feishuState = new URL(authRes.headers.get('Location')!).searchParams.get('state')!;

    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          code: 0,
          access_token: 'u-pkce-test-token',
          refresh_token: 'ur-pkce-test-refresh',
          expires_in: 7200,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );

    const cbRes = await handleRequest(
      new Request(`${BASE_URL}/callback?code=feishu_c&state=${feishuState}`),
      env,
      mockFetch
    );
    const proxyCode = new URL(cbRes.headers.get('Location')!).searchParams.get('code')!;

    const wrongVerifierRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'gemini-static-client',
          client_secret: 'gemini-static-secret+with+plus/chars=',
          code: proxyCode,
          redirect_uri: CLIENT_REDIRECT_URI,
          code_verifier: 'wrong_verifier_that_is_at_least_43_chars_long_12345',
        }),
      }),
      env
    );
    expect(wrongVerifierRes.status).toBe(400);
    const wrongJson = (await wrongVerifierRes.json()) as Record<string, string>;
    expect(wrongJson.error).toBe('invalid_grant');

    // Feishu access_denied on /callback forwards error & client state
    const authRes2 = await handleRequest(new Request(authUrl.toString()), env);
    const feishuState2 = new URL(authRes2.headers.get('Location')!).searchParams.get('state')!;
    const deniedRes = await handleRequest(
      new Request(`${BASE_URL}/callback?error=access_denied&state=${feishuState2}`),
      env
    );
    expect(deniedRes.status).toBe(302);
    const deniedLoc = new URL(deniedRes.headers.get('Location')!);
    expect(deniedLoc.searchParams.get('error')).toBe('access_denied');
    expect(deniedLoc.searchParams.get('state')).toBe('s1');
  });

  it('preserves proxy refresh_token on transient Feishu 503 during /token refresh and revokes on permanent invalid_grant', async () => {
    const kv = new MemoryKVNamespace();
    const env = createTestEnv(kv);
    const pkce = await createPkcePair();

    // Issue token with Feishu UAT expiring in 60s (< 5 min buffer)
    const authUrl = new URL(`${BASE_URL}/authorize`);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', 'gemini-static-client');
    authUrl.searchParams.set('redirect_uri', CLIENT_REDIRECT_URI);
    authUrl.searchParams.set('code_challenge', pkce.challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    const authRes = await handleRequest(new Request(authUrl.toString()), env);
    const feishuState = new URL(authRes.headers.get('Location')!).searchParams.get('state')!;

    const cbRes = await handleRequest(
      new Request(`${BASE_URL}/callback?code=c1&state=${feishuState}`),
      env,
      async () =>
        new Response(
          JSON.stringify({
            code: 0,
            access_token: 'u-short-lived',
            refresh_token: 'ur-valid',
            expires_in: 60,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
    );
    const proxyCode = new URL(cbRes.headers.get('Location')!).searchParams.get('code')!;

    const tokRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'gemini-static-client',
          client_secret: 'gemini-static-secret+with+plus/chars=',
          code: proxyCode,
          redirect_uri: CLIENT_REDIRECT_URI,
          code_verifier: pkce.verifier,
        }),
      }),
      env
    );
    const { refresh_token } = (await tokRes.json()) as { refresh_token: string };

    // 1. Transient Feishu 503 returns 503 and does NOT delete proxy refresh_token
    const transientRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'gemini-static-client',
          client_secret: 'gemini-static-secret+with+plus/chars=',
          refresh_token,
        }),
      }),
      env,
      async () => new Response('upstream unavailable', { status: 503 })
    );
    expect(transientRes.status).toBe(503);

    // 2. Subsequent retry when Feishu returns permanent 400 invalid_grant revokes token
    const permRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'gemini-static-client',
          client_secret: 'gemini-static-secret+with+plus/chars=',
          refresh_token,
        }),
      }),
      env,
      async () =>
        new Response(
          JSON.stringify({
            error: 'invalid_grant',
            error_description: 'refresh token revoked',
          }),
          { status: 400, headers: { 'Content-Type': 'application/json' } }
        )
    );
    expect(permRes.status).toBe(400);
    expect(((await permRes.json()) as Record<string, string>).error).toBe(
      'invalid_grant'
    );
  });

  it('disables dynamic client registration by default, rejects invalid DCR metadata & JSON null, and supports DCR when enabled', async () => {
    const kv = new MemoryKVNamespace();
    const defaultEnv = createTestEnv(kv);

    // Disabled by default
    const disabledRegRes = await handleRequest(
      new Request(`${BASE_URL}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['https://example.com/cb'] }),
      }),
      defaultEnv
    );
    expect(disabledRegRes.status).toBe(403);

    const asmDisabledRes = await handleRequest(
      new Request(`${BASE_URL}/.well-known/oauth-authorization-server`),
      defaultEnv
    );
    expect(
      ((await asmDisabledRes.json()) as Record<string, unknown>)
        .registration_endpoint
    ).toBeUndefined();

    // Enabled DCR checks
    const enabledEnv = createTestEnv(kv, {
      ENABLE_DYNAMIC_REGISTRATION: 'true',
    });

    // JSON null returns 400 (not 500) on /register and /token
    const nullRegRes = await handleRequest(
      new Request(`${BASE_URL}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: 'null',
      }),
      enabledEnv
    );
    expect(nullRegRes.status).toBe(400);

    const nullTokRes = await handleRequest(
      new Request(`${BASE_URL}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: 'null',
      }),
      enabledEnv
    );
    expect(nullTokRes.status).toBe(400);

    // Unsupported token_endpoint_auth_method returns 400
    const badMethodRes = await handleRequest(
      new Request(`${BASE_URL}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: ['http://localhost:6274/oauth/callback'],
          token_endpoint_auth_method: 'private_key_jwt',
        }),
      }),
      enabledEnv
    );
    expect(badMethodRes.status).toBe(400);

    // Valid public client registration
    const regRes = await handleRequest(
      new Request(`${BASE_URL}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_name: 'MCP Inspector',
          redirect_uris: ['http://localhost:6274/oauth/callback'],
          token_endpoint_auth_method: 'none',
        }),
      }),
      enabledEnv
    );
    expect(regRes.status).toBe(201);
    const regJson = (await regRes.json()) as Record<string, unknown>;
    expect(regJson.client_id).toMatch(/^fmp_cid_/);
    expect(regJson.token_endpoint_auth_method).toBe('none');
  });
});
