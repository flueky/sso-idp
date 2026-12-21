import { existsSync } from 'node:fs';
import { loadConfig } from '../config.js';
import { migrate } from '../db/migrate.js';
import { createPool } from '../db/pool.js';

async function main(): Promise<void> {
  if (existsSync('.env')) {
    process.loadEnvFile('.env');
  }

  const config = loadConfig(process.env);
  const pool = createPool(config.databaseUrl);
  try {
    await migrate(pool);
    console.log('数据库迁移已完成。');
  } finally {
    await pool.end().catch(() => undefined);
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'Unknown error';
  console.error(`数据库迁移失败：${message}`);
  process.exitCode = 1;
});
