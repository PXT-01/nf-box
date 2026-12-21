import { audit, cookie, db, denied, email, HttpError, input, invalid, json, limit, opaque, origin, redirect, session, setCookie, sha } from '../../../lib/core';
import { adminRead } from '../../../lib/mail-reader';
import { oauthFinish, oauthStart } from '../../../lib/microsoft';
import { dashboard, mutateAdmin } from '../../../lib/admin';
import { activatePortal, mutatePortal, portalCode, portalLogout, portalSession } from '../../../lib/portal';
import { localLogin } from '../../../lib/local-admin';
import { importBytes, queueImport } from '../../../lib/mail-import';
import { importMailboxList } from '../../../lib/admin-mailbox-list';
import { OAuthFailure } from '../../../lib/oauth-clients';
import { listOAuthApps, mutateOAuthApp } from '../../../lib/admin-oauth-apps';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
type Context = { params: Promise<{ route: string[] }> };
const roles = ['admin','identity','customer'];
function client(req: Request) {
  // The edge must overwrite this header; fallback buckets are shared, never client-selected.
  const v = process.env.TRUST_PROXY === '1' ? req.headers.get('x-real-ip') ?? '' : '';
  return /^[a-f\d.:]{1,45}$/i.test(v) ? v : 'shared';
}
async function throttle(subject: string, max: number, name: string) {
  if (await limit(subject, max)) return;
  if (await limit(`alert:${subject}`, 1)) await audit('security.rate_limit', null, name);
  throw new HttpError(429, 'limited');
}
function error(e: unknown) {
  if (e instanceof HttpError) return json({ error: e.code }, e.status);
  if (e instanceof OAuthFailure) {
    const response=json({error:e.reason},e.reason==='microsoft_throttled' ? 429 : e.state==='permission_denied' ? 403 : 503);
    if (e.retryAfterMs) response.headers.set('Retry-After',String(Math.ceil(e.retryAfterMs/1000)));
    return response;
  }
  if (typeof e === 'object' && e && 'code' in e && ['23505','23503'].includes(String(e.code))) return json({ error: 'conflict' }, 409);
  console.error('Request failed; check service configuration and dependencies.');
  return json({ error: 'unavailable' }, 503);
}
export async function GET(req: Request, ctx: Context) {
  const path = (await ctx.params).route.join('/');
  try {
    if (path === 'oauth/callback') {
      await throttle(`oauth:callback:${client(req)}`, 120, 'oauth');
      return await oauthFinish(req);
    }
    if (path === 'session') {
      return json({ admin: Boolean(await session(req, 'admin')), localAdmin: process.env.ENABLE_LOCAL_ADMIN === '1' });
    }
    if (path === 'portal') return await portalSession(req);
    if (path === 'admin') {
      if (!await session(req, 'admin')) throw denied();
      const [data,oauth] = await Promise.all([dashboard(),listOAuthApps()]);
      return json({...data,oauth});
    }
    return json({ error: 'not_found' }, 404);
  } catch (e) { return path === 'oauth/callback' ? redirect('/connect?error=1') : error(e); }
}
export async function POST(req: Request, ctx: Context) {
  const path = (await ctx.params).route.join('/');
  try {
    if (req.headers.get('origin') !== origin()) {
      if (path === 'activate') throw new HttpError(403, 'portal_origin');
      throw denied();
    }
    if (path === 'activate') {
      const ip = client(req);
      await throttle(`activate:ip:${ip}`, 80, 'activation');
      const body = await input(req);
      const address = email(body.email);
      if (address) await throttle(`activate:mailbox:${address}`, 12, 'activation');
      return await activatePortal(req,address,body.key);
    }
    if (path === 'portal/read') return await portalSession(req);
    if (path === 'portal/code') return await portalCode(req, throttle);
    if (path === 'portal/logout') return await portalLogout(req);
    if (path === 'admin/login') return await localLogin(req, throttle, client(req));
    if (path === 'logout') {
      const tokens = roles.map(role => cookie(req, `sig_${role}`)).filter(opaque).map(sha);
      if (tokens.length) await db.query('DELETE FROM sessions WHERE digest=ANY($1::text[])', [tokens]);
      const res = json({ ok: true });
      for (const key of [...roles, 'enroll','oauth']) setCookie(res, `sig_${key}`, '', 0);
      return res;
    }
    if (path === 'oauth/graph' || path === 'oauth/imap') {
      await throttle(`oauth:start:${client(req)}`, 120, 'oauth');
      const purpose = path.slice(6) as 'graph' | 'imap';
      const body = await input(req);
      const consent = await oauthStart(req, purpose, body.invite);
      const res = json({ url: consent.headers.get('Location') });
      for (const key of consent.headers.getSetCookie()) res.headers.append('Set-Cookie', key);
      return res;
    }
    if (path.startsWith('admin/')) {
      const admin=await session(req,'admin');
      if (!admin) throw denied();
      if (path==='admin/mailbox.read') {
        await throttle(`admin:mail:read:${admin.digest}`,180,'mailbox.read');
        return json(await adminRead(await input(req,24576),admin.digest));
      }
      await throttle('admin:write', 100, 'admin');
      if (path === 'admin/mailbox.import') {
        await throttle('admin:mailbox.import', 8, 'mailbox.import');
        return json(await queueImport(await input(req, importBytes * 2)),202);
      }
      if (path === 'admin/mailbox.list-import') {
        await throttle('admin:mailbox.import',8,'mailbox.import');
        return json(await importMailboxList(await input(req,32768)),201);
      }
      if (path.startsWith('admin/portal.')) return json(await mutatePortal(path.slice(6), await input(req)));
      if (path.startsWith('admin/oauth-app.')) return json(await mutateOAuthApp(path.slice(6),await input(req)));
      return json(await mutateAdmin(path.slice(6), await input(req)));
    }
    throw invalid();
  } catch (e) { return error(e); }
}

