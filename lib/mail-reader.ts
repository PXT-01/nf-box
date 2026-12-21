import type { PoolClient } from 'pg';
import { denied, HttpError, invalid, seal, unseal, uuid } from './core';
import { configuredOAuthClient } from './admin-oauth-apps';
import { clientIdOf, readWithToken, readerFor, recordFailure, storeToken } from './mail-check';
import { mailboxLease, tokenColumn, type Mailbox, type MailFolder, type MailReader, type Stored } from './mailbox-credentials';
import { OAuthFailure } from './oauth-clients';

export async function useReader<T>(c:PoolClient,box:Mailbox,task:(reader:MailReader)=>Promise<T>) {
  const ciphertext=box[tokenColumn(box.transport)];
  if (!ciphertext) throw new OAuthFailure('reauth','missing_refresh_grant');
  const token=unseal<Stored>(ciphertext,`${box.id}:${box.transport}`);
  const clientId=clientIdOf(box);
  if (token.refresh_token && !clientId) throw new OAuthFailure('config_error','legacy_client_unknown');
  const client=box.oauth_client_id || token.refresh_token ? await configuredOAuthClient(clientId,c) : undefined;
  let renewed=false;
  try {
    return await readWithToken(box,box.transport,token,async current=>{
      const reader=readerFor(box,current);
      if (renewed && box.transport==='graph') await reader.verify();
      return task(reader);
    },async current=>{
      renewed=true;
      return storeToken(c,box,current,client?.id ?? null);
    },undefined,async()=>client!);
  } catch(e) {
    if (e instanceof OAuthFailure && e.reason==='imap_auth_rejected' && token.refresh_token) throw new OAuthFailure('permission_denied','imap_auth_rejected');
    throw e;
  }
}

type Cursor={next:string; query:string; until:number; admin:string};
export async function adminRead(body:Record<string,unknown>,admin:string) {
  const {id,folder,query='',cursor,message}=body;
  if (!uuid(id) || (folder!=='inbox' && folder!=='junk') || typeof query!=='string' || query.length>150 || /[\x00-\x1f\x7f]/.test(query) ||
    (cursor!==undefined && (typeof cursor!=='string' || cursor.length>20000 || message!==undefined)) ||
    (message!==undefined && (typeof message!=='string' || !/^[A-Za-z0-9_+=/:.-]{1,1024}$/.test(message) || message==='.' || message==='..'))) throw invalid();
  const result=await mailboxLease(id,async c=>{
    const box=(await c.query<Mailbox & {status:string; check_reason:string|null; retry_at:Date|null}>('SELECT * FROM mailboxes WHERE id=$1 AND enabled',[id])).rows[0];
    if (!box) throw denied();
    if (box.retry_at && +box.retry_at>Date.now()) throw new OAuthFailure('sync_error',box.check_reason ?? 'microsoft_throttled',+box.retry_at-Date.now());
    if (box.status!=='connected') throw new HttpError(409,'mailbox_not_live');
    const context=`mail-cursor:${id}:${box.consent_version}:${folder}`;
    const next=typeof cursor==='string' ? decode(cursor,context,admin,query) : undefined;
    let view;
    try {
      view=await useReader(c,box,async reader=>{
        if (typeof message==='string') return {message:await reader.detail(folder as MailFolder,message)};
        const page=await reader.list(folder as MailFolder,query,next);
        return {messages:page.messages,next:page.next ? seal({next:page.next,admin,query,until:Date.now()+600_000},context) : null};
      });
    } catch(e) {
      const nonFatal=e instanceof OAuthFailure && ['mailbox_not_found','imap_junk_unavailable','imap_folder_changed'].includes(e.reason);
      if (!nonFatal) await recordFailure(c,box,e,false);
      throw e;
    }
    const authorized=await c.query(`SELECT 1 FROM mailboxes m JOIN sessions s ON s.digest=$3 AND s.role='admin' AND s.local_admin AND s.expires_at>now() WHERE m.id=$1 AND m.enabled AND m.consent_version=$2 AND m.status='connected'`,[id,box.consent_version,admin]);
    if (!view || !authorized.rowCount) throw denied();
    return view;
  });
  if (!result) throw new HttpError(409,'mailbox_busy');
  return result;
}
function decode(cursor:string,context:string,admin:string,query:string) {
  try {
    const data=unseal<Cursor>(cursor,context);
    if (data.admin===admin && data.query===query && data.until>Date.now() && typeof data.next==='string') return data.next;
  } catch { /* Do not return decrypted state or parsing errors. */ }
  throw new HttpError(400,'mail_cursor_invalid');
}
