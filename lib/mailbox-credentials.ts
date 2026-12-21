import type { PoolClient } from 'pg';
import { db } from './core';

export type Transport = 'graph'|'imap';
export type Stored = {access_token:string; refresh_token?:string; expires_in?:number; expiresAt?:number; tenantId?:string; scope?:string};
export type MailFolder = 'inbox'|'junk';
export type MailSummary = {id:string; subject:string; from:string; receivedAt:string|null; isRead:boolean};
export type MailDetail = MailSummary & {body:string; truncated:boolean; bodyType:'text'|'html'|'unsupported'};
export type MailPage = {messages:MailSummary[]; next:string|null};
export type EventCandidate = {id:string; from:string; received:Date; headers:{name:string; value:string}[]};
export type MailReader = {
  verify():Promise<string|null>;
  probe():Promise<void>;
  list(folder:MailFolder, query:string, cursor?:string):Promise<MailPage>;
  detail(folder:MailFolder, id:string):Promise<MailDetail>;
  events(since:Date, senders:Set<string>, seen:(id:string)=>boolean, receive:(candidate:EventCandidate)=>Promise<void>):Promise<void>;
};
export const bodyLimit = 256 * 1024;
export const tokenColumn = (transport:Transport) => transport === 'graph' ? 'graph_token' : 'imap_token';
// A mailbox is authorized by its selected transport, never by both transports together.
export const hasToken = (alias = '') => {
  const m = alias ? `${alias}.` : '';
  return `(CASE ${m}transport WHEN 'graph' THEN ${m}graph_token ELSE ${m}imap_token END IS NOT NULL)`;
};
export type Mailbox = {id:string; email:string; transport:Transport; graph_subject:string|null; oauth_client_id:string|null;
  graph_token:string|null; imap_token:string|null; import_token:string|null; consent_version:string; auto_transport?:boolean};

// Serialize checks, Admin reads and notification scans so one refresh grant isn't redeemed concurrently.
// Revocation does not wait for a network operation: all writes/reads are fenced by consent_version.
export async function mailboxLease<T>(id:string, task:(c:PoolClient)=>Promise<T>) {
  const c=await db.connect();
  let acquired=false, discard=false;
  const failed=()=>{discard=true;};
  c.on('error',failed);
  try {
    acquired=(await c.query('SELECT pg_try_advisory_lock(120408148,hashtext($1)) AS acquired',[id])).rows[0].acquired;
    if (acquired) return await task(c);
  } finally {
    if (acquired && !discard) try { await c.query('SELECT pg_advisory_unlock(120408148,hashtext($1))',[id]); } catch { discard=true; }
    c.off('error',failed);
    c.release(discard);
  }
}

export const graphReadScope = 'https://graph.microsoft.com/User.Read https://graph.microsoft.com/Mail.Read';
export const imapReadScope = 'https://outlook.office.com/IMAP.AccessAsUser.All';
export const hasGraphBodyScope = (scope:string) => scope.split(/\s+/).some(s=>/^(?:https:\/\/graph\.microsoft\.com\/)?Mail\.(?:Read|ReadWrite)$/i.test(s));

