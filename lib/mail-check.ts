import type { PoolClient } from 'pg';
import { seal, unseal } from './core';
import { exchange, msFetch } from './microsoft';
import { OAuthFailure, type Client } from './oauth-clients';
import { configuredOAuthClient } from './admin-oauth-apps';
import { graphReader, mailboxResponse } from './graph-reader';
import { imapReader } from './imap-reader';
import { graphReadScope, imapReadScope, mailboxLease, tokenColumn, type Mailbox, type Stored, type Transport } from './mailbox-credentials';
import type { ImportGrant } from './oauth-import-format';
export { mailboxResponse };
export type { Mailbox, Stored };

type Renewable = Stored & {refresh_token:string; expiresAt:number};
export async function refresh(current:string, kind:Mailbox['transport'], client:Client, tenant?:string, request=msFetch):Promise<Renewable> {
  const directory=tenant ?? client.tenant ?? 'common';
  const t=await exchange({grant_type:'refresh_token',refresh_token:current,scope:`offline_access ${kind==='graph' ? graphReadScope : imapReadScope}`},client,request,directory);
  return {access_token:t.access_token,refresh_token:t.refresh_token ?? current,expires_in:t.expires_in,expiresAt:Date.now()+t.expires_in*1000,tenantId:directory,...(typeof t.scope==='string' ? {scope:t.scope} : {})};
}
export function tokenNeedsRefresh(token:Stored, now=Date.now()) {
  return typeof token.expiresAt==='number' && token.expiresAt<=now+90_000;
}
export const clientIdOf=(box:Mailbox)=>box.oauth_client_id ?? process.env.MS_LEGACY_CLIENT_ID ?? null;
export async function readWithToken<T>(box:Mailbox, kind:Mailbox['transport'], initial:Stored, read:(token:Stored)=>Promise<T>, persist:(token:Stored)=>Promise<boolean>, renew=refresh, resolveClient=configuredOAuthClient) {
  let token=initial, refreshed=false;
  const renewToken=async()=>{
    if (!token.refresh_token) throw new OAuthFailure('expired','access_expired');
    const id=clientIdOf(box);
    if (!id) throw new OAuthFailure('config_error','legacy_client_unknown');
    token=await renew(token.refresh_token,kind,await resolveClient(id),token.tenantId);
    refreshed=true;
    return persist(token);
  };
  if (tokenNeedsRefresh(token) && !await renewToken()) return;
  try { return await read(token); }
  catch(e) {
    if (refreshed || !token.refresh_token || !(e instanceof OAuthFailure) || !['read_unauthorized','imap_auth_rejected','graph_body_unavailable','graph_empty_unverified','read_forbidden'].includes(e.reason)) throw e;
    if (await renewToken()) return read(token);
  }
}
export const mailboxError=(e:unknown)=>e instanceof OAuthFailure ? e.state : 'internal_error';
export const mailboxReason=(e:unknown)=>e instanceof OAuthFailure ? e.reason : 'internal_mail_error';
export function readerFor(box:Mailbox, token:Stored) { return box.transport==='graph' ? graphReader(box.email,token,box.graph_subject) : imapReader(box.email,token); }
export async function inspectGraph(address:string, token:Stored, subject:string|null, request=msFetch) {
  const id=await graphReader(address,token,subject,request).verify();
  if (!id) throw new OAuthFailure('sync_error','graph_response_invalid');
  return id;
}
const inspectImap=async(address:string, token:Stored)=>{await imapReader(address,token).verify();};
export type CheckDeps={renew:typeof refresh; graph:typeof inspectGraph; imap:typeof inspectImap};
const liveDeps:CheckDeps={renew:refresh,graph:inspectGraph,imap:inspectImap};

const transportRejections = new Set([
  'grant_rejected', 'consent_required', 'graph_body_unavailable', 'graph_empty_unverified',
  'read_forbidden', 'read_unauthorized', 'imap_auth_rejected',
]);

export async function checkAutomaticTransport(
  box: Mailbox,
  grant: {refreshToken:string; tenant?:string},
  client: Client,
  deps: CheckDeps = liveDeps,
) {
  const alternate = box.transport === 'graph' ? 'imap' : 'graph';
  let refreshToken = grant.refreshToken;

  async function check(transport: Transport) {
    const token = await deps.renew(refreshToken, transport, client, grant.tenant);
    refreshToken = token.refresh_token;
    const subject = transport === 'graph' ? await deps.graph(box.email, token, box.graph_subject) : null;
    if (transport === 'imap') await deps.imap(box.email, token);
    return {transport, token, subject};
  }

  try {
    return await check(box.transport);
  } catch (err) {
    if (!(err instanceof OAuthFailure) || !transportRejections.has(err.reason)) throw err;
    return check(alternate);
  }
}

export async function storeToken(c:PoolClient,box:Mailbox,t:Stored,bound=box.oauth_client_id) {
  return Boolean((await c.query(`UPDATE mailboxes SET ${tokenColumn(box.transport)}=$3,oauth_client_id=$4,import_token=NULL WHERE id=$1 AND consent_version=$2 AND enabled`,[box.id,box.consent_version,seal(t,`${box.id}:${box.transport}`),bound])).rowCount);
}
export async function recordFailure(c:PoolClient,box:Mailbox,e:unknown,checking:boolean) {
  const state=mailboxError(e), reason=mailboxReason(e);
  const recoverTransport = !checking && box.auto_transport && transportRejections.has(reason);
  const delay=recoverTransport ? 0 : e instanceof OAuthFailure ? e.retryAfterMs ?? (['microsoft_unreachable','microsoft_token_error','imap_read_failed','mailbox_read_failed'].includes(reason) ? 60_000 : null) : null;
  await c.query(`UPDATE mailboxes SET status=$3,checked_at=CASE WHEN $6 THEN clock_timestamp() ELSE checked_at END,check_reason=$4,
    retry_at=CASE WHEN $5::integer IS NULL THEN NULL ELSE clock_timestamp()+$5*interval '1 millisecond' END,check_requested=$5 IS NOT NULL,
    import_token=CASE WHEN $3='expired' THEN NULL ELSE import_token END,
    ${tokenColumn(box.transport)}=CASE WHEN $3='expired' THEN NULL ELSE ${tokenColumn(box.transport)} END,
    last_sync=CASE WHEN $3='expired' THEN NULL ELSE last_sync END
    WHERE id=$1 AND consent_version=$2 AND enabled`,[box.id,box.consent_version,recoverTransport ? 'checking' : state,reason,delay,checking]);
}

export async function checkMailbox(requested:Mailbox, deps:CheckDeps=liveDeps) {
  await mailboxLease(requested.id,async c=>{
    const box=(await c.query<Mailbox>(`SELECT * FROM mailboxes WHERE id=$1 AND consent_version=$2 AND enabled AND check_requested AND (retry_at IS NULL OR retry_at<=clock_timestamp())`,[requested.id,requested.consent_version])).rows[0];
    if (!box) return;
    const column=tokenColumn(box.transport), context=`${box.id}:${box.transport}`, importContext=`import:${box.email}:${box.transport}`;
    let bound=box.oauth_client_id, current:Stored|undefined;
    try {
      const pending=box.import_token ? unseal<ImportGrant>(box.import_token,importContext) : undefined;
      if (pending && (pending.email!==box.email || pending.transport!==box.transport || (pending.client_id ?? null)!==bound)) throw new OAuthFailure('internal_error','application_binding_mismatch');
      current=box[column] ? unseal<Stored>(box[column],context) : undefined;
      let client:Client|undefined;
      if (pending?.refresh_token || current?.refresh_token || bound) {
        const id=clientIdOf(box);
        if (!id) throw new OAuthFailure('config_error','legacy_client_unknown');
        client=await configuredOAuthClient(id,c);
        bound=client.id;
      }
      const refreshToken = pending?.refresh_token ?? current?.refresh_token;
      if (box.auto_transport && refreshToken && client) {
        const tenant = pending?.tenant_id ?? current?.tenantId;
        const {transport, token, subject} = await checkAutomaticTransport(box,{refreshToken,tenant},client,deps);
        const ciphertext = seal(token,`${box.id}:${transport}`);
        await c.query(`UPDATE mailboxes SET transport=$3,graph_token=CASE WHEN $3='graph' THEN $4 END,
          imap_token=CASE WHEN $3='imap' THEN $4 END,graph_subject=COALESCE($5,graph_subject),
          oauth_client_id=$6,import_token=NULL,status='connected',checked_at=clock_timestamp(),last_sync=clock_timestamp(),
          check_requested=false,check_reason=NULL,retry_at=NULL,
          consent_version=CASE WHEN transport=$3 THEN consent_version ELSE gen_random_uuid() END
          WHERE id=$1 AND consent_version=$2 AND enabled AND check_requested`,[box.id,box.consent_version,transport,ciphertext,subject,bound]);
        return;
      }
      const persist=(t:Stored)=>storeToken(c,box,t,bound);
      let newlyRedeemed=false;
      if (pending?.refresh_token && client) {
        current=await deps.renew(pending.refresh_token,box.transport,client,pending.tenant_id);
        newlyRedeemed=true;
        if (!await persist(current)) return;
      } else if (pending?.access_token) {
        current={access_token:pending.access_token};
        if (!await persist(current)) return;
      }
      if (!current) throw new OAuthFailure('reauth','missing_refresh_grant');
      const inspect=async(token:Stored)=>{
        if (box.transport==='graph') return deps.graph(box.email,token,box.graph_subject);
        await deps.imap(box.email,token);
        return null;
      };
      const subject=newlyRedeemed ? await inspect(current) : await readWithToken({...box,oauth_client_id:bound},box.transport,current,inspect,persist,deps.renew,id=>configuredOAuthClient(id,c));
      if (subject===undefined) return;
      await c.query(`UPDATE mailboxes SET graph_subject=COALESCE($3,graph_subject),oauth_client_id=$4,import_token=NULL,status='connected',checked_at=clock_timestamp(),last_sync=clock_timestamp(),check_requested=false,check_reason=NULL,retry_at=NULL WHERE id=$1 AND consent_version=$2 AND enabled`,[box.id,box.consent_version,subject,bound]);
    } catch(e) {
      if (box.transport==='imap' && current?.refresh_token && mailboxReason(e)==='imap_auth_rejected') e=new OAuthFailure('permission_denied','imap_auth_rejected');
      await recordFailure(c,box,e,true);
    }
  });
}
