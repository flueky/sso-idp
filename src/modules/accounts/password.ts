import { hash, verify } from '@node-rs/argon2';

export interface PasswordPolicy {
  passwordMinLength: number;
  passwordMaxLength: number;
}

const ARGON2_OPTIONS = {
  algorithm: 2, // Argon2id
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
} as const;

// A valid Argon2id hash (m=19456,t=2,p=1) used only to equalize timing for unknown accounts.
const DUMMY_PASSWORD_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$mkzRH5Jwb9TZKoBMm3FRlQ$lHdUOFxjdj0TBzL87RsfdvoZRt3TtpD2cUSce6Cf3v4';

export function validatePassword(password: string, policy: PasswordPolicy): string[] {
  const errors: string[] = [];
  const length = [...password].length;
  if (length < policy.passwordMinLength) {
    errors.push(`密码长度不能少于 ${policy.passwordMinLength} 个字符`);
  }
  if (length > policy.passwordMaxLength) {
    errors.push(`密码长度不能超过 ${policy.passwordMaxLength} 个字符`);
  }
  if (/\s/.test(password)) {
    errors.push('密码不能包含空白字符');
  }
  return errors;
}

export async function hashPassword(password: string): Promise<string> {
  return hash(password, ARGON2_OPTIONS);
}

export async function verifyPassword(hashValue: string, password: string): Promise<boolean> {
  try {
    return await verify(hashValue, password);
  } catch {
    return false;
  }
}

export async function dummyVerifyPassword(password: string): Promise<void> {
  try {
    await verify(DUMMY_PASSWORD_HASH, password);
  } catch {
    // Never surface errors from the dummy verification path.
  }
}
