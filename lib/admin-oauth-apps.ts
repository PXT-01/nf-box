import type { Pool, PoolClient } from 'pg';
import { db, invalid, seal, transaction, unseal } from './core';
import { appId, environmentOAuthApps, OAuthFailure, oauthClient, tenantId, type Client } from './oauth-clients';
import { hasToken } from './mailbox-credentials';

type App = {client_id:string; mode:Client['mode']; secret_ciphertext:string|null; enabled:boolean; is_default:boolean; tenant_id:string|null};
const context = (id:string) => `oauth-client:${id}`;
const usable = `(import_token IS NOT NULL OR ${hasToken()})`;

export async function configuredOAuthClient(clientId?:string|null, executor:Pool|PoolClient=db):Promise<Client> {
  const id = appId(clientId);
  if (clientId != null && !id) throw new OAuthFailure('config_error','missing_application');
  const idOrDefault = id || (await executor.query<{client_id:string}>('SELECT client_id FROM microsoft_oauth_apps WHERE is_default')).rows[0]?.client_id || appId(process.env.MS_CLIENT_ID);
  if (!idOrDefault) throw new OAuthFailure('config_error','missing_application');
  const {rows:[app]} = await executor.query<App>('SELECT * FROM microsoft_oauth_apps WHERE client_id=$1',[idOrDefault]);
  if (!app) return oauthClient(idOrDefault);
  if (!app.enabled) throw new OAuthFailure('config_error','application_disabled');
  const directory=app.tenant_id ? {tenant:app.tenant_id} : {};
  if (app.mode === 'public') return {id:app.client_id,mode:'public',...directory};
  try {
    const secret = app.secret_ciphertext && unseal<string>(app.secret_ciphertext,context(app.client_id));
    if (secret) return {id:app.client_id,mode:'confidential',secret,...directory};
  } catch { throw new OAuthFailure('config_error','invalid_application'); }
  throw new OAuthFailure('config_error','missing_client_secret');
}

export async function listOAuthApps() {
  const {rows} = await db.query<Omit<App,'secret_ciphertext'>>('SELECT client_id,mode,enabled,is_default,tenant_id FROM microsoft_oauth_apps ORDER BY client_id');
  const ids = new Set(rows.map(r=>r.client_id));
  const apps = rows.map(r=>({id:r.client_id,mode:r.mode,enabled:r.enabled,is_default:r.is_default,tenant:r.tenant_id,managed:true}));
  let warning:string|undefined;
  try {
    for (const [id,entry] of environmentOAuthApps()) if (!ids.has(id)) {
      let enabled = false;
      try { oauthClient(id); enabled = true; } catch { /* Report configuration without exposing credentials. */ }
      apps.push({id,mode:entry?.mode ?? 'confidential',enabled,is_default:!rows.some(r=>r.is_default) && id===appId(process.env.MS_CLIENT_ID),tenant:null,managed:false});
    }
  } catch { warning='invalid_registry'; }
  return {apps,warning};
}

export async function mutateOAuthApp(action:string, data:Record<string,unknown>) {
  const id = appId(data.id);
  if (!id || !['oauth-app.save','oauth-app.approve','oauth-app.disable','oauth-app.enable'].includes(action)) throw invalid();
  const secret = typeof data.clientSecret === 'string' ? data.clientSecret.trim() : '';
  if (secret && /[\r\n\0]/.test(secret)) throw invalid();
  return transaction(async c=>{
    await c.query('SELECT pg_advisory_xact_lock(120408147)');
    const existing = (await c.query<App>('SELECT * FROM microsoft_oauth_apps WHERE client_id=$1 FOR UPDATE',[id])).rows[0];
    const approve = action === 'oauth-app.approve';
    if (approve || action === 'oauth-app.save') {
      // Inline import approval is creation-only; it cannot change or re-enable existing apps.
      if (approve) {
        if (data.confirmed !== true) throw invalid();
        if (existing) throw new OAuthFailure('config_error','application_already_configured');
        try {
          if (environmentOAuthApps().has(id)) throw new OAuthFailure('config_error','application_already_configured');
        } catch (e) {
          if (!(e instanceof OAuthFailure) || e.reason !== 'invalid_registry') throw e;
        }
      }
      const {mode} = data;
      const makeDefault = approve ? false : data.makeDefault;
      if ((mode !== 'public' && mode !== 'confidential') || typeof makeDefault !== 'boolean' || (mode === 'public' && secret)) throw invalid();
      const ciphertext = mode === 'public' ? null : secret ? seal(secret,context(id)) : existing?.secret_ciphertext;
      if (mode === 'confidential' && !ciphertext) throw new OAuthFailure('config_error','missing_client_secret');
      if (makeDefault) await c.query('UPDATE microsoft_oauth_apps SET is_default=false WHERE is_default AND client_id<>$1',[id]);
      const tenant=typeof data.tenant==='string' ? tenantId(data.tenant) : null;
      if (data.tenant && !tenant) throw invalid();
      await c.query(`INSERT INTO microsoft_oauth_apps(client_id,mode,secret_ciphertext,is_default,tenant_id) VALUES($1,$2,$3,$4,$5)
        ON CONFLICT(client_id) DO UPDATE SET mode=EXCLUDED.mode,secret_ciphertext=EXCLUDED.secret_ciphertext,is_default=EXCLUDED.is_default,tenant_id=EXCLUDED.tenant_id,enabled=true`,[id,mode,ciphertext,makeDefault,data.tenant===undefined ? existing?.tenant_id ?? null : tenant || null]);
      // A corrected app registration can be rechecked without asking its users to consent again.
      await c.query(`UPDATE mailboxes SET status='checking',check_reason=NULL,check_requested=true,retry_at=NULL,consent_version=gen_random_uuid()
        WHERE oauth_client_id=$1 AND enabled AND ${usable} AND check_reason IN ('client_auth_rejected','tenant_not_found')`,[id]);
    } else {
      if (action === 'oauth-app.disable') {
        if (existing) await c.query('UPDATE microsoft_oauth_apps SET enabled=false,is_default=false WHERE client_id=$1',[id]);
        else {
          const app = oauthClient(id);
          await c.query('INSERT INTO microsoft_oauth_apps(client_id,mode,secret_ciphertext,enabled) VALUES($1,$2,$3,false)',[id,app.mode,app.secret ? seal(app.secret,context(id)) : null]);
        }
        await c.query(`UPDATE mailboxes SET status='config_error',check_reason='application_disabled',check_requested=false,consent_version=gen_random_uuid()
          WHERE oauth_client_id=$1 AND enabled AND (status='connected' OR ${usable} AND status IN ('checking','sync_error','config_error'))`,[id]);
      } else {
        if (!existing) throw invalid();
        await c.query('UPDATE microsoft_oauth_apps SET enabled=true WHERE client_id=$1',[id]);
      }
    }
    if (action !== 'oauth-app.disable') await c.query(`UPDATE mailboxes SET status='checking',check_reason=NULL,check_requested=true,retry_at=NULL,consent_version=gen_random_uuid()
      WHERE oauth_client_id=$1 AND enabled AND ${usable} AND status='config_error'`,[id]);
    await c.query('INSERT INTO audit(event,actor,target) VALUES($1,\'admin\',$2)',[action,id]);
    return {id};
  });
}