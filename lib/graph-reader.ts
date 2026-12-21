import { email } from './core';
import { bodyLimit, hasGraphBodyScope, type MailFolder, type MailReader, type MailSummary, type Stored } from './mailbox-credentials';
import { msFetch } from './microsoft';
import { OAuthFailure, retryAfter } from './oauth-clients';

const graph = 'https://graph.microsoft.com';
const inbox = '/v1.0/me/mailFolders/inbox/messages';
const pathFor = (folder:MailFolder) => folder === 'inbox' ? inbox : '/v1.0/me/mailFolders/junkemail/messages';
const select = 'id,subject,from,receivedDateTime,isRead';
const badResponse = () => new OAuthFailure('sync_error','graph_response_invalid');
const missingBody = () => new OAuthFailure('permission_denied','graph_body_unavailable');
export function mailboxResponse(r:Response) {
  if (r.status === 401) throw new OAuthFailure('expired','read_unauthorized');
  if (r.status === 403) throw new OAuthFailure('permission_denied','read_forbidden');
  if (r.status === 404) throw new OAuthFailure('sync_error','mailbox_not_found');
  if (r.status === 429 || (r.status === 503 && r.headers.has('retry-after'))) throw new OAuthFailure('sync_error','microsoft_throttled',retryAfter(r));
  if (!r.ok) throw new OAuthFailure('sync_error','mailbox_read_failed');
}
export const receivedAt = (v:unknown) => (typeof v === 'string' || v instanceof Date) && Number.isFinite(+new Date(v)) ? new Date(v).toISOString() : null;
function summary(item:any):MailSummary {
  if (typeof item?.id !== 'string' || !item.id) throw badResponse();
  return {id:item.id,subject:typeof item.subject==='string' ? item.subject.slice(0,2048) : '',
    from:email(item.from?.emailAddress?.address),receivedAt:receivedAt(item.receivedDateTime),isRead:item.isRead===true};
}
function safeLink(link:unknown) {
  if (typeof link !== 'string' || link.length > 12000) throw badResponse();
  let url:URL;
  try { url = new URL(link); } catch { throw badResponse(); }
  if (url.origin !== graph || url.username || url.password || url.hash || !/^\/v1\.0\/me\/mailFolders\/[a-z0-9_=%+.-]+\/messages$/i.test(url.pathname)) throw badResponse();
  return url.href;
}

export function graphReader(address:string, token:Stored, expectedSubject:string|null, request = msFetch):MailReader {
  const headers = {Authorization:`Bearer ${token.access_token}`,Prefer:'IdType="ImmutableId", outlook.body-content-type="text"'};
  async function get(path:string, missingOk = false) {
    const r = await request(path.startsWith('/') ? graph+path : safeLink(path),{headers});
    if (missingOk && r.status === 404) return null;
    mailboxResponse(r);
    const data = await r.json().catch(()=>null);
    if (!data || typeof data !== 'object') throw badResponse();
    return data;
  }
  async function page(folder:MailFolder, params:URLSearchParams, cursor?:string) {
    const data = await get(cursor ? safeLink(cursor) : `${pathFor(folder)}?${params}`);
    if (!Array.isArray(data.value)) throw badResponse();
    return {items:data.value,next:data['@odata.nextLink'] == null ? null : safeLink(data['@odata.nextLink'])};
  }
  async function detail(folder:MailFolder, id:string) {
    const item = await get(`${pathFor(folder)}/${encodeURIComponent(id)}?$select=${select},body`);
    if (item.id !== id) throw badResponse();
    const type = typeof item.body?.contentType === 'string' && item.body.contentType.toLowerCase();
    if (typeof item.body?.content !== 'string' || (type !== 'text' && type !== 'html')) throw missingBody();
    return {...summary(item),bodyType:type,body:item.body.content.slice(0,bodyLimit),truncated:item.body.content.length>bodyLimit};
  }
  return {
    async verify() {
      const info = await get('/v1.0/me?$select=id,mail,userPrincipalName');
      if (typeof info.id !== 'string' || !info.id) throw badResponse();
      if ((expectedSubject && expectedSubject !== info.id) || (email(info.mail) || email(info.userPrincipalName)) !== address) throw new OAuthFailure('permission_denied','mailbox_mismatch');
      if (token.scope && !hasGraphBodyScope(token.scope)) throw missingBody();
      let probed = false;
      for (const folder of ['inbox','junk'] as const) {
        const {items} = await page(folder,new URLSearchParams({$top:'1',$select:'id'}));
        if (items.length) { await detail(folder,summary(items[0]).id); probed = true; }
      }
      // Empty folders cannot prove body access for a bare opaque token with unknown scope.
      if (!probed && !token.scope) throw new OAuthFailure('permission_denied','graph_empty_unverified');
      return info.id;
    },
    async probe() { await page('inbox',new URLSearchParams({$top:'1',$select:'id'})); },
    async list(folder, query, cursor) {
      const params = new URLSearchParams({$select:select,$top:'25'});
      if (query) params.set('$search',`"${query.replace(/["\\]/g,' ')}"`);
      else params.set('$orderby','receivedDateTime desc');
      const {items,next} = await page(folder,params,cursor);
      return {messages:items.map(summary),next};
    },
    detail,
    async events(since, senders, seen, receive) {
      const params = new URLSearchParams({$select:'id,from,receivedDateTime',$top:'100',$filter:`receivedDateTime ge ${since.toISOString()}`,$orderby:'receivedDateTime desc'});
      let cursor:string|undefined;
      for(let i=0;i<10;i++) {
        const {items,next} = await page('inbox',params,cursor);
        for (const item of items) {
          const m = summary(item);
          if (!senders.has(m.from) || seen(m.id)) continue;
          const d = await get(`${inbox}/${encodeURIComponent(m.id)}?$select=id,from,receivedDateTime,internetMessageHeaders`,true);
          if (!d || d.id !== m.id) continue;
          const headers = Array.isArray(d.internetMessageHeaders) ? d.internetMessageHeaders.filter((h:any)=>typeof h?.name==='string' && typeof h?.value==='string') : [];
          const meta = summary(d);
          if (meta.receivedAt) await receive({id:m.id,from:meta.from,received:new Date(meta.receivedAt),headers});
        }
        if (!next || next === cursor) break;
        cursor=next;
      }
    }
  };
}
