const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const ENC_PREFIX = 'enc:v1:';
const PKCE_VERIFIER_REGEX = /^[A-Za-z0-9\-._~]{43,128}$/;

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLength = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLength));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function generateRandomToken(byteLength = 32, prefix = ''): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return `${prefix}${base64UrlEncode(bytes)}`;
}

async function sha256Bytes(input: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return new Uint8Array(digest);
}

export async function sha256Base64Url(input: string): Promise<string> {
  return base64UrlEncode(await sha256Bytes(input));
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = await sha256Bytes(input);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Constant-time string equality check using SHA-256 digests so comparison time
 * does not leak string length or prefix similarity.
 */
export async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  let diff = 0;
  for (let i = 0; i < hashA.length; i++) {
    diff |= hashA[i]! ^ hashB[i]!;
  }
  return diff === 0 && a.length === b.length;
}

export async function verifyPkceS256(
  codeVerifier: string,
  codeChallenge: string
): Promise<boolean> {
  if (!PKCE_VERIFIER_REGEX.test(codeVerifier)) {
    return false;
  }
  const computed = await sha256Base64Url(codeVerifier);
  return timingSafeEqual(computed, codeChallenge);
}

async function deriveAesKey(keyMaterial: string): Promise<CryptoKey> {
  const rawKey = await sha256Bytes(keyMaterial);
  return crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptSecret(
  plaintext: string,
  keyMaterial?: string
): Promise<string> {
  if (!keyMaterial) {
    return plaintext;
  }
  const key = await deriveAesKey(keyMaterial);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      textEncoder.encode(plaintext)
    )
  );
  const combined = new Uint8Array(iv.length + encrypted.length);
  combined.set(iv, 0);
  combined.set(encrypted, iv.length);
  return `${ENC_PREFIX}${base64UrlEncode(combined)}`;
}

export async function decryptSecret(
  stored: string,
  keyMaterial?: string
): Promise<string> {
  if (!stored.startsWith(ENC_PREFIX)) {
    return stored;
  }
  if (!keyMaterial) {
    throw new Error(
      'Encrypted token found in KV, but TOKEN_ENCRYPTION_KEY is not configured'
    );
  }
  const combined = base64UrlDecode(stored.slice(ENC_PREFIX.length));
  // 12-byte IV + 16-byte GCM auth tag = 28 bytes minimum
  if (combined.length < 28) {
    throw new Error('Malformed encrypted token payload');
  }
  const iv = combined.subarray(0, 12);
  const ciphertext = combined.subarray(12);
  const key = await deriveAesKey(keyMaterial);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ciphertext
  );
  return textDecoder.decode(plaintext);
}
