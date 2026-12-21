import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

export type KeyLabel = 'encryption' | 'cookie-signing' | 'csrf' | 'token-pepper';

const HKDF_SALT = Buffer.from('sso-idp', 'utf8');
const DERIVED_KEY_LENGTH = 32;

const SECRET_VERSION = 0x01;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const HEADER_LENGTH = 1 + NONCE_LENGTH + TAG_LENGTH;

/**
 * Derives a purpose-specific 32-byte key from APP_MASTER_KEY using HKDF-SHA256.
 */
export function deriveKey(masterKey: Buffer, label: KeyLabel): Buffer {
  if (!Buffer.isBuffer(masterKey) || masterKey.length === 0) {
    throw new Error('master key must be a non-empty Buffer');
  }
  const derived = hkdfSync(
    'sha256',
    masterKey,
    HKDF_SALT,
    Buffer.from(label, 'utf8'),
    DERIVED_KEY_LENGTH,
  );
  return Buffer.from(derived);
}

function assertKey(key: Buffer): void {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error('encryption key must be a 32-byte Buffer');
  }
}

/**
 * Encrypts a UTF-8 secret with AES-256-GCM.
 * Format: [0x01][12B nonce][16B auth tag][ciphertext].
 */
export function encryptSecret(key: Buffer, plaintext: string): Buffer {
  assertKey(key);
  const nonce = randomBytes(NONCE_LENGTH);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_LENGTH });
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from([SECRET_VERSION]), nonce, tag, ciphertext]);
}

/**
 * Decrypts a blob produced by encryptSecret. Throws on tampering, wrong key, or malformed input.
 */
export function decryptSecret(key: Buffer, blob: Buffer): string {
  assertKey(key);
  if (!Buffer.isBuffer(blob) || blob.length < HEADER_LENGTH) {
    throw new Error('invalid secret ciphertext');
  }
  if (blob[0] !== SECRET_VERSION) {
    throw new Error('unsupported secret ciphertext version');
  }
  const nonce = blob.subarray(1, 1 + NONCE_LENGTH);
  const tag = blob.subarray(1 + NONCE_LENGTH, HEADER_LENGTH);
  const ciphertext = blob.subarray(HEADER_LENGTH);

  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: TAG_LENGTH });
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw new Error('failed to decrypt secret');
  }
}
