import { createHash, createHmac, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';

const g = globalThis as typeof globalThis & { signalPool?: Pool };
export const db = g.signalPool ??= new Pool({ connectionString: process.env.DATABASE_URL, max: 10, statement_timeout: 5000 });
export const random = () => randomBytes(32).toString('base64url');
export const sha = (s: string) => createHash('sha256').update(s).digest('base64url');
export const email = (s: unknown) => typeof s === 'string' && s.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s.trim()) ? s.trim().toLowerCase() : '';
export const uuid = (s: unknown): s is string => typeof s === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s);
export const opaque = (s: unknown): s is string => typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s);
export function env(name: string) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}
export function origin() {
  const u = new URL(env('APP_ORIGIN'));
  if (u.protocol !== 'https:' && !(process.env.ALLOW_LOCAL_HTTP === '1' && u.protocol === 'http:' && ['localhost','127.0.0.1'].includes(u.hostname))) throw new Error('HTTPS required');
  return u.origin;
}
function secret(name: string) {
  const b = Buffer.from(env(name), 'base64url');
  if (b.length !== 32) throw new Error(`Invalid ${name}`);
  return b;
}
export const fingerprint = (s: string) => createHmac('sha256', secret('KEY_PEPPER')).update(s).digest('base64url');
export function seal(value: unknown, context: string) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', secret('TOKEN_KEY'), iv);
  cipher.setAAD(Buffer.from(context));
  const data = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map(x => x.toString('base64url')).join('.');
}
export function unseal<T>(value: string, context: string): T {
  const [iv, tag, data] = value.split('.').map(x => Buffer.from(x, 'base64url'));
  const cipher = createDecipheriv('aes-256-gcm', secret('TOKEN_KEY'), iv);
  cipher.setAAD(Buffer.from(context));
  cipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([cipher.update(data), cipher.final()]).toString());
}
export async function transaction<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
  const c = await db.connect();
  try { await c.query('BEGIN'); const result = await fn(c); await c.query('COMMIT'); return result; }
  catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
}
export const audit = (event: string, actor: string | null = null, target: string | null = null) => db.query('INSERT INTO audit(event,actor,target) VALUES ($1,$2,$3)', [event, actor, target]);
export async function limit(subject: string, max: number) {
  const { rows } = await db.query(`INSERT INTO rate_limits(subject,bucket,hits) VALUES ($1,floor(extract(epoch FROM now())/300),1)
    ON CONFLICT(subject,bucket) DO UPDATE SET hits=rate_limits.hits+1 RETURNING hits`, [fingerprint(subject)]);
  return rows[0].hits <= max;
}
export class HttpError extends Error {
  constructor(public status: number, public code: string) { super(code); }
}
export const invalid = () => new HttpError(400, 'invalid');
export const denied = () => new HttpError(403, 'denied');
export async function input(req: Request, maxBytes = 16384) {
  if (!req.headers.get('content-type')?.match(/^application\/json(?:;|$)/i) || !req.body) throw invalid();
  let size = 0;
  const chunks: Buffer[] = [];
  const reader = req.body.getReader();
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > maxBytes) { await reader.cancel(); throw invalid(); }
      chunks.push(Buffer.from(chunk.value));
    }
    const data = JSON.parse(Buffer.concat(chunks).toString());
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw invalid();
    return data as Record<string, unknown>;
  } catch { throw invalid(); } finally { reader.releaseLock(); }
}
export function cookie(req: Request, key: string) {
  return req.headers.get('cookie')?.split(';').map(x => x.trim()).find(x => x.startsWith(`${key}=`))?.slice(key.length + 1) ?? '';
}
export function setCookie(res: Response, key: string, value: string, seconds: number) {
  res.headers.append('Set-Cookie', `${key}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${seconds}${origin().startsWith('https:') ? '; Secure' : ''}`);
}
export function json(data: unknown, status = 200) {
  return Response.json(data, { status, headers: { 'Cache-Control': 'no-store' } });
}
export function redirect(path: string) {
  return new Response(null, { status: 303, headers: { Location: path, 'Cache-Control': 'no-store' } });
}
export async function session(req: Request, role: string) {
  const token = cookie(req, `sig_${role}`);
  if (!opaque(token)) return undefined;
  const { rows } = await db.query("SELECT * FROM sessions WHERE digest=$1 AND role=$2 AND expires_at>now() AND (role<>'admin' OR (local_admin AND $3))", [sha(token), role, process.env.ENABLE_LOCAL_ADMIN === '1']);
  return rows[0];
}
export async function issue(res: Response, role: string, seconds: number, customer: string | null = null, key: string | null = null, executor: Pool | PoolClient = db, localAdmin = false) {
  const token = random();
  await executor.query("INSERT INTO sessions(digest,role,customer_id,key_id,expires_at,local_admin) VALUES ($1,$2,$3,$4, now()+$5*interval '1 second',$6)", [sha(token), role, customer, key, seconds, localAdmin]);
  setCookie(res, `sig_${role}`, token, seconds);
}
