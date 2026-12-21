import { defineConfig } from '@playwright/test';
import { randomBytes } from 'node:crypto';
const database = process.env.TEST_DATABASE_URL;
if (!database || !new URL(database).pathname.endsWith('_test')) throw new Error('Set TEST_DATABASE_URL to a disposable database ending in _test');
process.env.DATABASE_URL = database;
process.env.APP_ORIGIN = 'http://127.0.0.1:3417';
process.env.ALLOW_LOCAL_HTTP = '1';
process.env.TRUST_PROXY = '0';
process.env.ENABLE_LOCAL_ADMIN = '1';
process.env.MS_CLIENT_ID = '';
process.env.MS_CLIENT_SECRET = '';
process.env.MS_TEST_BROKEN_SECRET = '';
process.env.MS_OAUTH_APPS = JSON.stringify([
  {client_id:'c05a6caa-2783-4bad-8ad8-1a433a16fcac',type:'public'},
  {client_id:'5c883bd6-d361-4be1-aaf2-c6a28f824bc5',type:'confidential',secret_env:'MS_TEST_BROKEN_SECRET'}
]);
for (const k of ['KEY_PEPPER','TOKEN_KEY']) {
  const shared = `SIGNAL_E2E_${k}`;
  process.env[shared] ??= randomBytes(32).toString('base64url');
  process.env[k] = process.env[shared];
}
export default defineConfig({ testDir:'./tests', testMatch:'*.spec.ts', workers:1, use:{baseURL:process.env.APP_ORIGIN, viewport:{width:390,height:844}}, webServer:{ command:'npm run migrate && npm run start -- --hostname 127.0.0.1 --port 3417',url:process.env.APP_ORIGIN,timeout:30000 }, timeout:25000 });
