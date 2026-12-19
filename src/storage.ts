import { decryptSecret, encryptSecret, sha256Hex } from './crypto';
import { logger } from './logger';
import type {
  AuthCodeRecord,
  CachedTatRecord,
  FeishuTokenBundle,
  OAuthClientRecord,
  PendingAuthRecord,
  SessionRecord,
  TokenIndexRecord,
} from './types';

const PENDING_AUTH_TTL_SECONDS = 600; // 10 minutes
const AUTH_CODE_TTL_SECONDS = 300; // 5 minutes
const MIN_KV_TTL_SECONDS = 60;

function clampKvTtl(seconds: number): number {
  if (!Number.isFinite(seconds)) {
    return MIN_KV_TTL_SECONDS;
  }
  return Math.max(MIN_KV_TTL_SECONDS, Math.ceil(seconds));
}

export class OAuthStorage {
  constructor(
    private readonly kv: KVNamespace,
    private readonly encryptionKey?: string
  ) {}

  private async encryptBundle(
    bundle: FeishuTokenBundle
  ): Promise<FeishuTokenBundle> {
    return {
      ...bundle,
      accessToken: await encryptSecret(bundle.accessToken, this.encryptionKey),
      refreshToken: bundle.refreshToken
        ? await encryptSecret(bundle.refreshToken, this.encryptionKey)
        : undefined,
    };
  }

  private async decryptBundle(
    bundle: FeishuTokenBundle
  ): Promise<FeishuTokenBundle> {
    return {
      ...bundle,
      accessToken: await decryptSecret(bundle.accessToken, this.encryptionKey),
      refreshToken: bundle.refreshToken
        ? await decryptSecret(bundle.refreshToken, this.encryptionKey)
        : undefined,
    };
  }

  // ---- Dynamic OAuth Clients ----

  async saveClient(
    client: OAuthClientRecord,
    ttlSeconds: number
  ): Promise<void> {
    await this.kv.put(`client:${client.clientId}`, JSON.stringify(client), {
      expirationTtl: clampKvTtl(ttlSeconds),
    });
  }

  async getClient(clientId: string): Promise<OAuthClientRecord | null> {
    return this.kv.get<OAuthClientRecord>(`client:${clientId}`, 'json');
  }

  // ---- Pending Authorization State (CSRF protection for /callback) ----

  async savePendingAuth(record: PendingAuthRecord): Promise<void> {
    await this.kv.put(
      `pending:${record.feishuState}`,
      JSON.stringify(record),
      { expirationTtl: PENDING_AUTH_TTL_SECONDS }
    );
  }

  async consumePendingAuth(
    feishuState: string
  ): Promise<PendingAuthRecord | null> {
    const key = `pending:${feishuState}`;
    const record = await this.kv.get<PendingAuthRecord>(key, 'json');
    if (!record) {
      return null;
    }
    await this.kv.delete(key);
    if (Date.now() - record.createdAt > PENDING_AUTH_TTL_SECONDS * 1000) {
      return null;
    }
    return record;
  }

  // ---- One-Time Proxy Authorization Codes ----

  async saveAuthCode(
    rawCode: string,
    record: AuthCodeRecord
  ): Promise<void> {
    const hash = await sha256Hex(rawCode);
    const stored: AuthCodeRecord = {
      ...record,
      feishu: await this.encryptBundle(record.feishu),
    };
    await this.kv.put(`authcode:${hash}`, JSON.stringify(stored), {
      expirationTtl: AUTH_CODE_TTL_SECONDS,
    });
  }

  async consumeAuthCode(rawCode: string): Promise<AuthCodeRecord | null> {
    const hash = await sha256Hex(rawCode);
    const key = `authcode:${hash}`;
    const record = await this.kv.get<AuthCodeRecord>(key, 'json');
    if (!record) {
      return null;
    }
    await this.kv.delete(key);
    if (Date.now() - record.createdAt > AUTH_CODE_TTL_SECONDS * 1000) {
      return null;
    }
    try {
      return {
        ...record,
        feishu: await this.decryptBundle(record.feishu),
      };
    } catch (err) {
      logger.warn('kv_authcode_decrypt_failed', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      return null;
    }
  }

  // ---- Persistent Sessions & Proxy Access/Refresh Token Indexes ----

  async saveSession(
    session: SessionRecord,
    ttlSeconds: number
  ): Promise<void> {
    const stored: SessionRecord = {
      ...session,
      feishu: await this.encryptBundle(session.feishu),
    };
    await this.kv.put(`session:${session.sessionId}`, JSON.stringify(stored), {
      expirationTtl: clampKvTtl(ttlSeconds),
    });
  }

  async getSession(sessionId: string): Promise<SessionRecord | null> {
    const record = await this.kv.get<SessionRecord>(
      `session:${sessionId}`,
      'json'
    );
    if (!record) {
      return null;
    }
    try {
      return {
        ...record,
        feishu: await this.decryptBundle(record.feishu),
      };
    } catch (err) {
      logger.warn('kv_session_decrypt_failed', {
        sessionId,
        error: err instanceof Error ? err.message : 'unknown',
      });
      return null;
    }
  }

  async saveAccessTokenIndex(
    rawAccessToken: string,
    index: TokenIndexRecord,
    ttlSeconds: number
  ): Promise<string> {
    const hash = await sha256Hex(rawAccessToken);
    await this.kv.put(`at:${hash}`, JSON.stringify(index), {
      expirationTtl: clampKvTtl(ttlSeconds),
    });
    return hash;
  }

  async getAccessTokenIndex(
    rawAccessToken: string
  ): Promise<TokenIndexRecord | null> {
    const hash = await sha256Hex(rawAccessToken);
    const record = await this.kv.get<TokenIndexRecord>(`at:${hash}`, 'json');
    if (!record || record.expiresAt <= Date.now()) {
      return null;
    }
    return record;
  }

  async deleteAccessTokenByHash(hash: string): Promise<void> {
    await this.kv.delete(`at:${hash}`);
  }

  async saveRefreshTokenIndex(
    rawRefreshToken: string,
    index: TokenIndexRecord,
    ttlSeconds: number
  ): Promise<string> {
    const hash = await sha256Hex(rawRefreshToken);
    await this.kv.put(`rt:${hash}`, JSON.stringify(index), {
      expirationTtl: clampKvTtl(ttlSeconds),
    });
    return hash;
  }

  async getRefreshTokenIndex(
    rawRefreshToken: string
  ): Promise<{ hash: string; record: TokenIndexRecord } | null> {
    const hash = await sha256Hex(rawRefreshToken);
    const record = await this.kv.get<TokenIndexRecord>(`rt:${hash}`, 'json');
    if (!record || record.expiresAt <= Date.now()) {
      return null;
    }
    return { hash, record };
  }

  async deleteRefreshTokenByHash(hash: string): Promise<void> {
    await this.kv.delete(`rt:${hash}`);
  }

  // ---- Cached Tenant Access Token (TAT debug mode) ----

  async saveCachedTat(
    record: CachedTatRecord,
    ttlSeconds: number
  ): Promise<void> {
    const stored: CachedTatRecord = {
      ...record,
      tenantAccessToken: await encryptSecret(
        record.tenantAccessToken,
        this.encryptionKey
      ),
    };
    await this.kv.put('tat:internal', JSON.stringify(stored), {
      expirationTtl: clampKvTtl(ttlSeconds),
    });
  }

  async getCachedTat(): Promise<CachedTatRecord | null> {
    const record = await this.kv.get<CachedTatRecord>('tat:internal', 'json');
    if (!record) {
      return null;
    }
    try {
      return {
        ...record,
        tenantAccessToken: await decryptSecret(
          record.tenantAccessToken,
          this.encryptionKey
        ),
      };
    } catch (err) {
      logger.warn('kv_tat_decrypt_failed', {
        error: err instanceof Error ? err.message : 'unknown',
      });
      await this.kv.delete('tat:internal');
      return null;
    }
  }
}
