import { ImapFlow, type FetchMessageObject, type MessageStructureObject } from 'imapflow';
import { email } from './core';
import { bodyLimit, type MailFolder, type MailReader, type Stored } from './mailbox-credentials';
import { OAuthFailure } from './oauth-clients';
import { readHeaders } from './mail-headers';

export function imapClient(address:string, access:string) {
  const client=new ImapFlow({host:'outlook.office365.com',port:993,secure:true,logger:false,disableAutoIdle:true,auth:{user:address,accessToken:access},connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000});
  client.on('error',()=>{});
  return client;
}
const missing=()=>new OAuthFailure('sync_error','mailbox_not_found');
class NotificationCallbackError extends Error { constructor(readonly failure:unknown) { super('Notification callback failed'); } }
const metadata={uid:true,envelope:true,internalDate:true,flags:true} as const;
const summary=(m:FetchMessageObject, validity:bigint)=>({id:`${validity}:${m.uid}`,subject:m.envelope?.subject?.slice(0,2048) ?? '',
  from:m.envelope?.from?.length===1 ? email(m.envelope.from[0].address) : '',receivedAt:m.internalDate && Number.isFinite(+new Date(m.internalDate)) ? new Date(m.internalDate).toISOString() : null,isRead:m.flags?.has('\\Seen') ?? false});
function textParts(node?:MessageStructureObject):MessageStructureObject[] {
  if (!node || node.disposition?.toLowerCase()==='attachment') return [];
  if (node.type==='text/plain' || node.type==='text/html') return [node];
  return node.type?.startsWith('multipart/') ? (node.childNodes ?? []).flatMap(textParts) : [];
}
export function imapReader(address:string, token:Stored, connect=imapClient):MailReader {
  async function withClient<T>(task:(client:ImapFlow)=>Promise<T>) {
    const client=connect(address,token.access_token);
    const deadline=setTimeout(()=>client.close(),25_000);
    try { await client.connect(); return await task(client); }
    catch(e) {
      if (e instanceof NotificationCallbackError) throw e.failure;
      if (e instanceof OAuthFailure) throw e;
      if (e && typeof e==='object' && 'authenticationFailed' in e && e.authenticationFailed) throw new OAuthFailure('expired','imap_auth_rejected');
      throw new OAuthFailure('sync_error','imap_read_failed');
    } finally { clearTimeout(deadline); client.close(); }
  }
  async function inFolder<T>(client:ImapFlow, folder:MailFolder, task:(initial:Exclude<ImapFlow['mailbox'],false>)=>Promise<T>) {
    const path=folder==='inbox' ? 'INBOX' : (await client.list({listOnly:true})).find(f=>f.specialUse==='\\Junk' && !f.flags.has('\\Noselect'))?.path;
    if (!path) throw new OAuthFailure('sync_error','imap_junk_unavailable');
    const lock=await client.getMailboxLock(path,{readOnly:true});
    try { if (!client.mailbox) throw missing(); return await task(client.mailbox); } finally { lock.release(); }
  }
  async function content(client:ImapFlow, message:FetchMessageObject) {
    if (!message.bodyStructure) throw new OAuthFailure('sync_error','imap_read_failed');
    const parts=textParts(message.bodyStructure);
    const part=parts.find(p=>p.type==='text/plain') ?? parts[0];
    if (!part) return {body:'',truncated:false,bodyType:'unsupported'} as const;
    const {content}=await client.download(String(message.uid),part.part || '1',{uid:true,maxBytes:bodyLimit+1});
    if (!content) throw missing();
    const chunks:Buffer[]=[];
    for await(const chunk of content) chunks.push(Buffer.from(chunk));
    const buffer=Buffer.concat(chunks);
    return {body:buffer.subarray(0,bodyLimit).toString('utf8'),truncated:buffer.length>bodyLimit,bodyType:part.type==='text/plain' ? 'text' : 'html'} as const;
  }
  return {
    verify:()=>withClient(async client=>{
      await inFolder(client,'inbox',async mailbox=>{
        if (!mailbox.exists) return;
        const m=await client.fetchOne('*',{uid:true,bodyStructure:true});
        if (!m) throw missing();
        await content(client,m);
      });
      return null;
    }),
    probe:()=>withClient(client=>inFolder(client,'inbox',async()=>{})),
    list:(folder,query,cursor)=>withClient(client=>inFolder(client,folder,async mailbox=>{
      const [validity,before]=cursor?.split(':') ?? [];
      if (cursor && validity!==String(mailbox.uidValidity)) throw new OAuthFailure('sync_error','imap_folder_changed');
      const range=before ? `1:${Math.max(1,Number(before)-1)}` : '1:*';
      const found=mailbox.exists && before!=='1' ? await client.search({uid:range,...(query ? {text:query} : {})},{uid:true}) : [];
      if (!Array.isArray(found)) throw new OAuthFailure('sync_error','imap_read_failed');
      const ids=found.sort((a,b)=>b-a).slice(0,26), page=ids.slice(0,25);
      const items=page.length ? await client.fetchAll(page,metadata,{uid:true}) : [];
      return {messages:items.sort((a,b)=>b.uid-a.uid).map(m=>summary(m,mailbox.uidValidity)),next:ids.length>25 ? `${mailbox.uidValidity}:${page.at(-1)}` : null};
    })),
    detail:(folder,id)=>withClient(client=>inFolder(client,folder,async mailbox=>{
      const [validity,uid]=id.split(':');
      if (validity!==String(mailbox.uidValidity) || !/^[1-9]\d{0,9}$/.test(uid ?? '')) throw missing();
      const m=await client.fetchOne(uid,{...metadata,bodyStructure:true},{uid:true});
      if (!m) throw missing();
      return {...summary(m,mailbox.uidValidity),...await content(client,m)};
    })),
    events:(since,senders,seen,receive)=>withClient(client=>inFolder(client,'inbox',async mailbox=>{
      if (!mailbox.exists) return;
      const items=await client.fetchAll(`${Math.max(1,mailbox.exists-999)}:*`,{...metadata,headers:true});
      for (const item of items.reverse()) {
        const m=summary(item,mailbox.uidValidity);
        if (!m.receivedAt || Date.parse(m.receivedAt)<+since || !senders.has(m.from) || seen(m.id)) continue;
        try { await receive({id:m.id,from:m.from,received:new Date(m.receivedAt),headers:readHeaders(item.headers?.toString('utf8') ?? '')}); }
        catch(e) { throw new NotificationCallbackError(e); }
      }
    }))
  };
}
