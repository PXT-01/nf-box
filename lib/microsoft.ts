import { createRemoteJWKSet, jwtVerify } from 'jose';
import { audit, cookie, db, denied, email, invalid, opaque, origin, random, redirect, seal, setCookie, sha, unseal, uuid } from './core';

type Purpose = 'graph' | 'imap';
export type Token = { access_token: string; refresh_token?: string; id_token?: string; expires_in: number; scope?: string };
import { OAuthFailure, retryAfter, tenantId, tokenParameters, type Client } from './oauth-clients';
import { graphReadScope, imapReadScope } from './mailbox-credentials';
import { imapReader } from './imap-reader';
import { configuredOAuthClient } from './admin-oauth-apps';
export { OAuthFailure } from './oauth-clients';
const base = 'https://login.microsoftonline.com';
const jwks = createRemoteJWKSet(new URL(`${base}/common/discovery/v2.0/keys`));
const scope = { graph: `openid profile offline_access ${graphReadScope}`, imap: `openid profile email offline_access ${imapReadScope}` };
export async function msFetch(url: string, init?: RequestInit) {
  try { return await fetch(url, { ...init, redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(12000) }); }
  catch { throw new OAuthFailure('sync_error','microsoft_unreachable'); }
}
export async function exchange(fields: Record<string,string>, client:Client, request: typeof msFetch = msFetch, tenant = 'common'): Promise<Token> {
  const directory = tenantId(tenant);
  if (!directory) throw new OAuthFailure('sync_error','invalid_tenant');
  let r: Response;
  try { r = await request(`${base}/${directory}/oauth2/v2.0/token`, {method:'POST',body:tokenParameters(client,fields)}); }
  catch (err) { if (err instanceof OAuthFailure) throw err; throw new OAuthFailure('sync_error','microsoft_unreachable'); }
  if (!r.ok) {
    const detail = await r.json().catch(() => ({}));
    const codes = Array.isArray(detail?.error_codes) ? detail.error_codes : [];
    if (r.status === 429 || (r.status === 503 && r.headers.has('retry-after'))) throw new OAuthFailure('sync_error','microsoft_throttled',retryAfter(r));
    if (codes.some((x: number) => [70008,700082,700084,70043,50173].includes(x))) throw new OAuthFailure('expired','grant_expired');
    if (codes.includes(90002)) throw new OAuthFailure('config_error','tenant_not_found');
    if (['invalid_client','unauthorized_client'].includes(detail?.error) || codes.includes(7000218)) throw new OAuthFailure('config_error','client_auth_rejected');
    if (codes.includes(65001) || ['consent_required','invalid_scope'].includes(detail?.error)) throw new OAuthFailure('permission_denied','consent_required');
    if (detail?.error === 'interaction_required') throw new OAuthFailure('reauth','interaction_required');
    if (detail?.error === 'invalid_grant') throw new OAuthFailure('reauth','grant_rejected');
    throw new OAuthFailure('sync_error','microsoft_token_error');
  }
  const t = await r.json().catch(()=>null);
  if (typeof t?.access_token !== 'string' || !/^[\x21-\x7e]+$/.test(t.access_token) || !Number.isFinite(t.expires_in) || t.expires_in <= 0 ||
    (t.refresh_token !== undefined && (typeof t.refresh_token !== 'string' || !t.refresh_token.trim() || /[\x00-\x1f\x7f]/.test(t.refresh_token)))) throw new OAuthFailure('sync_error','microsoft_token_invalid');
  return t;
}
const callback = () => `${origin()}/api/oauth/callback`;
export async function oauthStart(req: Request, purpose: Purpose, invite: unknown) {
  if (!opaque(invite)) throw denied();
  const result = await db.query(`DELETE FROM oauth_flows f USING mailboxes m
    WHERE f.mailbox_id=m.id AND f.purpose=$2 AND f.digest=$1 AND f.binding IS NULL AND f.expires_at>now()
    AND m.enabled AND f.consent_version=m.consent_version AND f.purpose=m.transport
    RETURNING m.id,m.consent_version,m.oauth_client_id`, [sha(invite), purpose]);
  const box = result.rows[0];
  if (!box) throw denied();
  const client = await configuredOAuthClient(box.oauth_client_id);
  const state = random(), binding = random(), verifier = random(), nonce = random();
  const directory=client.tenant ?? 'common';
  await db.query("INSERT INTO oauth_flows(digest,binding,mailbox_id,purpose,verifier,nonce,expires_at,consent_version,oauth_client_id,tenant_id) VALUES($1,$2,$3,$4,$5,$6,now()+interval '10 minutes',$7,$8,$9)", [sha(state), sha(binding), box.id, purpose, seal(verifier, state), nonce, box.consent_version,client.id,directory]);
  const url = `${base}/${directory}/oauth2/v2.0/authorize?${new URLSearchParams({ client_id: client.id, response_type: 'code', redirect_uri: callback(), scope: scope[purpose], state, nonce, code_challenge: sha(verifier), code_challenge_method: 'S256', prompt: 'select_account' })}`;
  const res = new Response(null, { status: 303, headers: { Location: url, 'Cache-Control': 'no-store' } });
  setCookie(res, 'sig_oauth', binding, 600);
  return res;
}
export async function oauthFinish(req: Request) {
  const p = new URL(req.url).searchParams;
  const state = p.get('state'), code = p.get('code'), bind = cookie(req, 'sig_oauth');
  if (!opaque(state) || !opaque(bind)) throw invalid();
  const { rows } = await db.query('DELETE FROM oauth_flows WHERE digest=$1 AND binding=$2 AND expires_at>now() RETURNING *', [sha(state), sha(bind)]);
  const flow = rows[0];
  if (!flow || (flow.purpose !== 'graph' && flow.purpose !== 'imap') || !code || code.length > 8192) throw denied();
  if (!flow.oauth_client_id) throw denied();
  const client = await configuredOAuthClient(flow.oauth_client_id);
  const directory=flow.tenant_id ?? 'common';
  if (directory !== (client.tenant ?? 'common')) throw denied();
  const t = await exchange({ grant_type: 'authorization_code', redirect_uri: callback(), code, code_verifier: unseal(flow.verifier, state) },client,msFetch,directory);
  if (!t.id_token) throw denied();
  const { payload } = await jwtVerify(t.id_token, jwks, { audience: client.id, algorithms: ['RS256'], requiredClaims: ['exp','iat','sub','iss'] });
  if (!uuid(payload.tid) || payload.iss !== `${base}/${payload.tid}/v2.0` || payload.nonce !== flow.nonce) throw denied();
  const identity = `${payload.tid}:${payload.sub}`;
  const { rows: boxes } = await db.query('SELECT * FROM mailboxes WHERE id=$1 AND enabled', [flow.mailbox_id]);
  const box = boxes[0];
  if (!box || box.transport !== flow.purpose || (box.owner && box.owner !== identity) || !t.refresh_token) throw denied();
  let subject: string | null = box.graph_subject;
  if (flow.purpose === 'graph') {
    const me = await msFetch('https://graph.microsoft.com/v1.0/me?$select=id,mail,userPrincipalName', { headers: { Authorization: `Bearer ${t.access_token}` } });
    if (!me.ok) throw denied();
    const claims = await me.json();
    if (typeof claims.id !== 'string' || !claims.id || (subject && subject !== claims.id) || box.email !== (email(claims.mail) || email(claims.userPrincipalName))) throw denied();
    subject = claims.id;
  } else {
    // Bind owners only after Exchange has authenticated this token for the mailbox username.
    await imapReader(box.email,t).verify();
  }
  const column = flow.purpose === 'graph' ? 'graph_token' : 'imap_token';
  const stored={access_token:t.access_token,refresh_token:t.refresh_token,scope:t.scope,expiresAt:Date.now()+t.expires_in*1000,tenantId:directory};
  const r = await db.query(`UPDATE mailboxes SET owner=$2,graph_subject=$6,oauth_client_id=$7,check_reason=NULL,${column}=$3,status='checking',check_requested=true,retry_at=NULL,import_token=NULL,consent_version=gen_random_uuid() WHERE id=$1 AND enabled AND transport=$4 AND consent_version=$5 AND (owner IS NULL OR owner=$2) RETURNING id`, [box.id,identity,seal(stored,`${box.id}:${flow.purpose}`),flow.purpose,flow.consent_version,subject,client.id]);
  if (!r.rowCount) throw denied();
  await audit(`mailbox.consent.${flow.purpose}`, box.id);
  return redirect('/connect?success=1');
}
