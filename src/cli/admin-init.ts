import { existsSync } from 'node:fs';
import { loadConfig } from '../config.js';
import { migrate } from '../db/migrate.js';
import { createPool } from '../db/pool.js';
import { bootstrapFirstAdmin } from '../modules/admins/service.js';
import { deriveKey } from '../modules/keys/keyring.js';
import { ensureInitialSigningKey } from '../modules/keys/service.js';

async function main(): Promise<void> {
  if (existsSync('.env')) {
    process.loadEnvFile('.env');
  }

  const config = loadConfig(process.env);
  const email =
    (process.argv[2] ?? '').trim() || (process.env.ADMIN_EMAIL ?? '').trim();
  if (email.length === 0) {
    throw new Error('请提供管理员邮箱：npm run admin:init -- <email> 或设置 ADMIN_EMAIL');
  }

  const pool = createPool(config.databaseUrl);
  try {
    await migrate(pool);
    const encryptionKey = deriveKey(config.appMasterKey, 'encryption');
    await ensureInitialSigningKey(pool, encryptionKey);
    const { admin, token, expiresAt } = await bootstrapFirstAdmin(pool, email);
    const activationUrl = `${config.issuer}/admin/activate/${token}`;
    console.log(`已创建待激活超级管理员：${admin.email}`);
    console.log(`激活链接（仅显示一次，请立即保存）：${activationUrl}`);
    console.log(`过期时间：${expiresAt.toISOString()}`);
  } finally {
    await pool.end().catch(() => undefined);
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'Unknown error';
  console.error(`管理员初始化失败：${message}`);
  process.exitCode = 1;
});
