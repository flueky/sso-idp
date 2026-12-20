import { createHash } from 'node:crypto';
import type { Db } from '../../db/pool.js';

export function identifierHash(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export interface CountRecentFailuresInput {
  ip: string | null;
  identifierHash: string;
  windowMinutes: number;
  now?: Date;
}

export interface RecentFailureCounts {
  byIp: number;
  byIdentifier: number;
}

export async function countRecentFailures(
  db: Db,
  input: CountRecentFailuresInput,
): Promise<RecentFailureCounts> {
  const now = input.now ?? new Date();
  const windowStart = new Date(now.getTime() - input.windowMinutes * 60_000);
  const result = await db.query<{ by_ip: number | string; by_identifier: number | string }>(
    `SELECT
       count(*) FILTER (WHERE ip = $1)::int AS by_ip,
       count(*) FILTER (WHERE identifier_hash = $2)::int AS by_identifier
     FROM login_failures
     WHERE created_at >= $3 AND created_at <= $4`,
    [input.ip, input.identifierHash, windowStart, now],
  );
  const row = result.rows[0];
  return {
    byIp: Number(row?.by_ip ?? 0),
    byIdentifier: Number(row?.by_identifier ?? 0),
  };
}

export interface RecordLoginFailureInput {
  ip: string | null;
  identifierHash: string;
  now?: Date;
}

export async function recordLoginFailure(
  db: Db,
  input: RecordLoginFailureInput,
): Promise<void> {
  const now = input.now ?? new Date();
  await db.query(
    `INSERT INTO login_failures (identifier_hash, ip, created_at)
     VALUES ($1, $2, $3)`,
    [input.identifierHash, input.ip, now],
  );
}
