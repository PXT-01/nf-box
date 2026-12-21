import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import type { ImapFlow } from 'imapflow';
import { graphReader } from '../lib/graph-reader';
import { imapReader } from '../lib/imap-reader';
import { OAuthFailure } from '../lib/oauth-clients';
const address='fixture@example.org';
const token={access_token:'fixture'};
const reason=(v:string)=>(e:unknown)=>e instanceof OAuthFailure && e.reason===v;

test('Graph reader lists and searches Junk, follows Microsoft pagination, and honors Retry-After',async()=>{
  const calls:URL[]=[];
  const next='https://graph.microsoft.com/v1.0/me/mailFolders/junkemail/messages?$skip=25';
  const m={id:'a/b',subject:'Normal mail',from:{emailAddress:{address}},receivedDateTime:'2026-01-01T00:00:00Z',isRead:false};
  const reader=graphReader(address,token,null,async(url,init)=>{
    assert.equal(new Headers(init?.headers).get('authorization'),'Bearer fixture');
    const parsed=new URL(url);calls.push(parsed);
    if (parsed.pathname.endsWith('a%2Fb')) return Response.json({...m,body:{contentType:'text',content:'Ordinary body'}});
    if (parsed.searchParams.has('$skip')) return Response.json({value:[]});
    if (parsed.searchParams.get('$search')==='"busy"') return new Response(null,{status:429,headers:{'Retry-After':'12'}});
    return Response.json({value:[m],'@odata.nextLink':next});
  });
  const page=await reader.list('junk','Normal mail');
  assert.equal(calls[0].pathname,'/v1.0/me/mailFolders/junkemail/messages');
  assert.equal(calls[0].searchParams.get('$search'),'"Normal mail"');
  assert.equal(page.messages[0].from,address);
  assert.equal(page.next,next);
  assert.deepEqual(await reader.list('junk','Normal mail',page.next!),{messages:[],next:null});
  assert.equal((await reader.detail('junk','a/b')).body,'Ordinary body');
  await assert.rejects(reader.list('junk','busy'),e=>e instanceof OAuthFailure && e.reason==='microsoft_throttled' && e.retryAfterMs===12000);
  const count=calls.length;
  await assert.rejects(reader.list('junk','', 'https://bad.example/v1.0/me/mailFolders/junkemail/messages'),reason('graph_response_invalid'));
  assert.equal(calls.length,count);
});

test('IMAP connects directly with XOAUTH2 and reads ordinary text via BODYSTRUCTURE; uses UIDVALIDITY and Junk special-use',async()=>{
  const calls:string[]=[];
  const msg={uid:27,envelope:{subject:'Normal mail',from:[{address}]},internalDate:new Date('2026-01-01T00:00:00Z'),flags:new Set(),bodyStructure:{type:'multipart/alternative',childNodes:[{part:'1',type:'text/html'},{part:'2',type:'text/plain'}]}};
  const Fake={mailbox:{exists:27,uidValidity:123n},connect:async()=>{calls.push('connect');},close:()=>{calls.push('close');},
    list:async()=>[{path:'Courrier indésirable',specialUse:'\\Junk',flags:new Set()}],getMailboxLock:async(path:string,opts:{readOnly:boolean})=>{assert.equal(opts.readOnly,true);calls.push(path);return {release:()=>calls.push('release')};},
    search:async(query:object,opts:{uid:boolean})=>{assert.equal(opts.uid,true);assert.deepEqual(query,{uid:'1:*',text:'normal'});return Array.from({length:27},(_,i)=>i+1);},fetchAll:async()=>[msg],
    fetchOne:async()=>msg,download:async(uid:string,part:string,opts:{uid:boolean})=>{assert.equal(uid,'27');assert.equal(part,'2');assert.equal(opts.uid,true);return {content:Readable.from([Buffer.from('Thư thông thường')])};}};
  const reader=imapReader(address,token,(user,access)=>{assert.equal(user,address);assert.equal(access,token.access_token);return Fake as unknown as ImapFlow;});
  await reader.verify();
  assert.deepEqual(calls.slice(0,4),['connect','INBOX','release','close']);
  assert.equal((await reader.list('junk','normal')).next,'123:3');
  assert.ok(calls.includes('Courrier indésirable'));
  assert.equal((await reader.detail('junk','123:27')).body,'Thư thông thường');
  await assert.rejects(reader.detail('junk','456:27'),reason('mailbox_not_found'));
});
