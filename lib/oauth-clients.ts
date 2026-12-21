export type FailureState = 'expired' | 'reauth' | 'permission_denied' | 'sync_error' | 'config_error' | 'internal_error';
export class OAuthFailure extends Error {
  constructor(readonly state: FailureState, readonly reason = 'connection_failed', readonly retryAfterMs?:number) { super('Mailbox operation failed'); }
}
export function retryAfter(response:Response, now = Date.now()) {
  const header = response.headers.get('retry-after');
  if (!header) return 60_000;
  const ms = /^\d+$/.test(header) ? Number(header)*1000 : Date.parse(header)-now;
  return Number.isFinite(ms) ? Math.max(1000,Math.min(ms,2_147_000_000)) : 60_000;
}
export type Client = { id:string; mode:'public'|'confidential'; secret?:string; tenant?:string };
type Entry = { mode:'public'|'confidential'; secretEnv?:string };
export const appId = (v: unknown) => typeof v === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(v.trim()) ? v.trim().toLowerCase() : '';
export function tenantId(v: unknown) {
  const s = typeof v === 'string' ? v.trim().toLowerCase() : '';
  return s.length <= 253 && (appId(s) || /^(?:common|organizations|consumers|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9])$/.test(s)) ? s : '';
}
export function environmentOAuthApps() {
  const entries = new Map<string, Entry | null>();
  const fallback = appId(process.env.MS_CLIENT_ID);
  const defaultMode = process.env.MS_CLIENT_TYPE || 'confidential';
  if (fallback) entries.set(fallback,defaultMode==='public' || defaultMode==='confidential' ? {mode:defaultMode,secretEnv:'MS_CLIENT_SECRET'} : null);
  const raw = process.env.MS_OAUTH_APPS;
  if (!raw) return entries;
  let list: unknown;
  try { list = JSON.parse(raw); } catch { throw new OAuthFailure('config_error','invalid_registry'); }
  if (!Array.isArray(list) || list.length > 100) throw new OAuthFailure('config_error','invalid_registry');
  const seen = new Set<string>();
  for (const entry of list) {
    if (!entry || typeof entry !== 'object') continue;
    const id = appId(entry.client_id);
    if (!id) continue;
    const mode = entry.type;
    if (seen.has(id) || !['public','confidential'].includes(mode) || (entry.secret_env !== undefined && (typeof entry.secret_env !== 'string' || !/^MS_[A-Z0-9_]+_SECRET$/.test(entry.secret_env)))) entries.set(id,null);
    else entries.set(id,{mode,secretEnv:entry.secret_env});
    seen.add(id);
  }
  return entries;
}
export function oauthClient(clientId?: string | null): Client {
  const id = appId(clientId ?? process.env.MS_CLIENT_ID);
  if (!id) throw new OAuthFailure('config_error','missing_application');
  const entry = environmentOAuthApps().get(id);
  if (entry === undefined) throw new OAuthFailure('config_error','application_not_allowed');
  if (!entry) throw new OAuthFailure('config_error','invalid_application');
  if (entry.mode === 'public') return {id,mode:'public'};
  const secret = entry.secretEnv && process.env[entry.secretEnv];
  if (!secret) throw new OAuthFailure('config_error','missing_client_secret');
  return {id,mode:'confidential',secret};
}
export function tokenParameters(client: Client, fields: Record<string,string>) {
  const params = new URLSearchParams(fields);
  params.set('client_id', client.id);
  params.delete('client_secret');
  if (client.mode === 'confidential') {
    if (!client.secret) throw new OAuthFailure('config_error','missing_client_secret');
    params.set('client_secret',client.secret);
  }
  return params;
}
