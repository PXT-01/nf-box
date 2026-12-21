import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { audit, cookie, db, HttpError, input, issue, json, opaque, sha, transaction } from './core';

const options = { N: 2 ** 17, r: 8, p: 1, maxmem: 160 * 1024 * 1024 };
let inProgress = 0;
export const usernameOf = (value: unknown) => typeof value === 'string' && /^[a-z0-9][a-z0-9_.-]{2,31}$/.test(value) ? value : '';
const acceptedInput = (value: unknown): value is string => typeof value === 'string' && value.length > 0 && Buffer.byteLength(value, 'utf8') <= 256;
function derive(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => scrypt(password, salt, 64, options, (err, key) => err ? reject(err) : resolve(key)));
}
export async function setLocalAdmin(username: string, password: string) {
  if (!usernameOf(username) || !acceptedInput(password) || /[\r\n]/.test(password)) throw new Error('Invalid username or password');
  const salt = randomBytes(16);
  const hash = `scrypt-v1:${salt.toString('base64url')}:${(await derive(password, salt)).toString('base64url')}`;
  await transaction(async c => {
    await c.query('SELECT pg_advisory_xact_lock(120408147)');
    await c.query(`INSERT INTO local_admins(username,password_hash) VALUES($1,$2)
      ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash,updated_at=now()`, [username, hash]);
    await c.query("DELETE FROM sessions WHERE role='admin'");
    await c.query("INSERT INTO audit(event,actor,target) VALUES('admin.password_changed','local_cli',$1)", [username]);
  });
}
export async function localLogin(req: Request, throttle: (subject: string, max: number, name: string) => Promise<void>, ip: string) {
  if (process.env.ENABLE_LOCAL_ADMIN !== '1') throw new HttpError(404, 'not_found');
  await throttle(`admin-login:ip:${ip}`, 15, 'admin.login');
  // Restrict CPU/memory use across IPs and perform the same KDF for unknown users.
  await throttle('admin-login:global', 40, 'admin.login');
  const body = await input(req);
  const username = usernameOf(body.username);
  const password = body.password;
  if (!username || !acceptedInput(password)) throw new HttpError(401, 'admin_credentials');
  if (inProgress >= 2) throw new HttpError(429, 'limited');
  inProgress++;
  try {
    const record = (await db.query<{ password_hash: string }>('SELECT password_hash FROM local_admins WHERE username=$1', [username])).rows[0];
    const parsed = record?.password_hash.match(/^scrypt-v1:([A-Za-z0-9_-]{22}):([A-Za-z0-9_-]{86})$/);
    const actual = await derive(password, parsed ? Buffer.from(parsed[1], 'base64url') : Buffer.alloc(16));
    const matches = timingSafeEqual(actual, parsed ? Buffer.from(parsed[2], 'base64url') : Buffer.alloc(64));
    if (!parsed || !matches) {
      await audit('admin.login_rejected');
      throw new HttpError(401, 'admin_credentials');
    }
    const res = json({ ok: true });
    await transaction(async c => {
      await c.query('SELECT pg_advisory_xact_lock(120408147)');
      const current = await c.query('SELECT 1 FROM local_admins WHERE username=$1 AND password_hash=$2', [username, record.password_hash]);
      if (!current.rowCount) throw new HttpError(401, 'admin_credentials');
      const prior = cookie(req, 'sig_admin');
      if (opaque(prior)) await c.query("DELETE FROM sessions WHERE digest=$1 AND role='admin'", [sha(prior)]);
      await issue(res, 'admin', 1800, null, null, c, true);
      await c.query("INSERT INTO audit(event,actor) VALUES('admin.local_login',$1)", [username]);
    });
    return res;
  } finally { inProgress--; }
}
