import './load-env';
import { readFile } from 'node:fs/promises';
import { db, env, transaction } from '../lib/core';
async function main() {
  env('DATABASE_URL');
  await transaction(async c => {
    await c.query('SELECT pg_advisory_xact_lock(120408146)');
    await c.query('CREATE TABLE IF NOT EXISTS schema_migrations(version integer PRIMARY KEY)');
    for (const [version, file] of [[1, '001.sql'], [2, '002.sql'], [3, '003.sql'], [4, '004.sql'], [5, '005.sql'], [6, '006.sql'], [7, '007.sql'], [8, '008.sql'], [9, '009.sql'], [10, '010.sql'], [11, '011.sql'], [12, '012.sql'], [13, '013.sql']] as const) {
      if ((await c.query('SELECT 1 FROM schema_migrations WHERE version=$1', [version])).rowCount) continue;
      await c.query(await readFile(new URL(`../db/${file}`, import.meta.url), 'utf8'));
      await c.query('INSERT INTO schema_migrations VALUES ($1)', [version]);
    }
  });
  console.log('Database migrations applied.');
}
void main().catch(e => { console.error(e.message); process.exitCode = 1; }).finally(() => db.end());
