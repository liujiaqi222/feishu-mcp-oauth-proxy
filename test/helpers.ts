import { sha256Base64Url } from '../src/crypto';
import type { Env } from '../src/types';

interface StoredEntry {
  value: string;
  expiresAt?: number;
}

export class MemoryKVNamespace {
  public readonly store = new Map<string, StoredEntry>();

  async get(
    key: string,
    typeOrOptions?: 'text' | 'json' | 'arrayBuffer' | 'stream' | { type?: string }
  ): Promise<unknown> {
    const entry = this.store.get(key);
    if (!entry) {
      return null;
    }
    if (entry.expiresAt !== undefined && entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      return null;
    }
    const mode =
      typeof typeOrOptions === 'string' ? typeOrOptions : typeOrOptions?.type;
    if (mode === 'json') {
      return JSON.parse(entry.value);
    }
    return entry.value;
  }

  async put(
    key: string,
    value: string,
    options?: { expirationTtl?: number; expiration?: number }
  ): Promise<void> {
    let expiresAt: number | undefined;
    if (options?.expirationTtl !== undefined) {
      // Enforce Cloudflare Workers KV runtime minimum TTL of 60 seconds
      if (
        !Number.isFinite(options.expirationTtl) ||
        options.expirationTtl < 60
      ) {
        throw new Error(
          `KV PUT failed: expirationTtl must be >= 60 (got ${options.expirationTtl})`
        );
      }
      expiresAt = Date.now() + options.expirationTtl * 1000;
    } else if (options?.expiration !== undefined) {
      expiresAt = options.expiration * 1000;
    }
    this.store.set(key, { value, expiresAt });
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  asKVNamespace(): KVNamespace {
    return this as unknown as KVNamespace;
  }
}

export function createTestEnv(
  kv: MemoryKVNamespace,
  overrides: Partial<Env> = {}
): Env {
  return {
    OAUTH_KV: kv.asKVNamespace(),
    FEISHU_APP_ID: 'cli_test_app_id',
    FEISHU_APP_SECRET: 'test_feishu_app_secret_super_sensitive',
    OAUTH_CLIENT_ID: 'gemini-static-client',
    OAUTH_CLIENT_SECRET: 'gemini-static-secret+with+plus/chars=',
    TOKEN_ENCRYPTION_KEY: 'test-kv-encryption-key-32-bytes!!',
    FEISHU_AUTH_MODE: 'uat',
    FEISHU_SCOPES: 'offline_access docx:document wiki:wiki drive:drive',
    FEISHU_ALLOWED_TOOLS: 'search-doc,fetch-doc,create-doc,update-doc',
    ENABLE_DYNAMIC_REGISTRATION: 'false',
    REQUIRE_PKCE: 'true',
    PROXY_ACCESS_TOKEN_TTL_SECONDS: '3600',
    PROXY_REFRESH_TOKEN_TTL_SECONDS: '2592000',
    DYNAMIC_CLIENT_TTL_SECONDS: '2592000',
    FEISHU_REFRESH_BUFFER_SECONDS: '300',
    ...overrides,
  };
}

export async function createPkcePair(
  verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_valid_verifier_1234'
): Promise<{ verifier: string; challenge: string }> {
  return {
    verifier,
    challenge: await sha256Base64Url(verifier),
  };
}
