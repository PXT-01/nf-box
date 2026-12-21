import { test } from 'node:test';
import assert from 'node:assert/strict';
import { browserImportItems, parseImport, validateImportRows } from '../lib/oauth-import-format';
import { checkAutomaticTransport, inspectGraph, mailboxResponse, mailboxError, readWithToken, type CheckDeps, type Mailbox, type Stored } from '../lib/mail-check';
import { OAuthFailure } from '../lib/oauth-clients';
const app = 'c05a6caa-2783-4bad-8ad8-1a433a16fcac';
const token = 'not-an-operational-refresh-token';
const grant = {email:'BOX@Outlook.com',transport:'GRAPH',client_id:app,refresh_token:token};
test('import parses CSV, TXT, JSON and NDJSON, and rejects duplicates, wrong client and extraneous credentials', () => {
  for (const text of [JSON.stringify(grant), JSON.stringify([grant]), `EMAIL,transport,client_id,refresh_token\r\n"BOX@Outlook.com",graph,${app},"${token}"`, `BOX@Outlook.com|graph|${app}|${token}`,`BOX@Outlook.com\tgraph\t${app}\t${token}`]) {
    assert.deepEqual(parseImport(text)[0].grant,{...grant,email:'box@outlook.com',transport:'graph'});
  }
  const rows = parseImport(`${JSON.stringify(grant)}\n${JSON.stringify(grant)}`);
  assert.equal(rows[1].error,'duplicate');
  assert.equal(parseImport(JSON.stringify({...grant,client_id:'wrong'}))[0].error,'missing_application');
  assert.equal(parseImport(JSON.stringify({...grant,client_secret:'do not accept'}))[0].error,'invalid_record');
  assert.equal(parseImport('email,refresh_token,recovery_email\nfoo@example.org,a,b')[0].error,'missing_application');
  assert.equal(parseImport(`bad"csv\nBOX@Outlook.com,graph,${app},${token}`)[1].grant?.client_id,app);
});
test('read probe maps denied and expired access without exposing remote details', () => {
  for (const [status,want] of [[401,'expired'],[403,'permission_denied'],[429,'sync_error'],[503,'sync_error']] as const) {
    assert.throws(()=>mailboxResponse(new Response('secret remote detail',{status})), e=>e instanceof Error && !e.message.includes('secret') && mailboxError(e)===want);
  }
  assert.doesNotThrow(()=>mailboxResponse(new Response('ok')));
});

const address = 'box@outlook.com', password = 'unused-password-marker', recovery = 'do-not-send@example.org';
const access = 'opaque-graph-access-fixture', tenant = 'tenant-example.onmicrosoft.com';
const refreshGrant = {email:address,client_id:app,transport:'graph',refresh_token:token};
const reason = (code:string) => (e:unknown) => e instanceof OAuthFailure && e.reason===code;

test('browser imports every OAuth layout and discards unrelated credentials before sending', () => {
  for (const line of [
    `${address}|${password}|${token}|${app}`,
    `${address}|${password}|${token}|${app}|${recovery}`,
    `${address}|${token}|${app}`,
    `${address}|${app}|${token}`,
    `email,password,refresh_token,client_id,recovery_email\r\n${address},"${password}, with\ncomma and newline",${token},${app},${recovery}`,
    JSON.stringify({email:address,client_id:app,refresh_token:token,access_token:access,password,recovery_email:recovery,token_type:'Bearer',expires_in:3600,id_token:'ignored'}),
  ]) assert.deepEqual(browserImportItems(line),[{...refreshGrant,transport:'auto'}]);
  const scoped = {...refreshGrant,tenant_id:tenant};
  assert.deepEqual(browserImportItems(`${address}|${tenant.toUpperCase()}|${app}|${token}`),[{...scoped,transport:'auto'}]);
  assert.deepEqual(browserImportItems(JSON.stringify(scoped)),[scoped]);
  const bearer = {email:address,transport:'graph',access_token:access};
  assert.deepEqual(browserImportItems(`${address}|${access}`),[bearer]);
  assert.deepEqual(browserImportItems(JSON.stringify({email:address,client_id:app,tenant_id:tenant,access_token:access,expires_at:1})),[bearer]);
  const items=browserImportItems(`${address}|invalid/tenant|${app}|${token}\n${address}|${access}\n${address}|${token}|${app}`);
  assert.deepEqual(validateImportRows(items,true),[{row:1,email:address,error:'invalid_tenant'},{row:2,grant:bearer},{row:3,error:'duplicate'}]);
  assert.equal(parseImport(`${address}|${tenant}|${app}|${app}`)[0].error,'invalid_record');
});

test('opaque tokens have no minimum length or pattern and malformed records do not discard a batch', () => {
  const long = 'opaque'.repeat(2500);
  assert.equal(parseImport(`${address}|x`)[0].grant?.access_token,'x');
  assert.equal(parseImport(JSON.stringify({...refreshGrant,refresh_token:long}))[0].grant?.refresh_token,long);
  assert.equal(parseImport(JSON.stringify({...refreshGrant,access_token:'ignored\nmetadata',refresh_token:'r'}))[0].grant?.refresh_token,'r');
  assert.equal(parseImport(JSON.stringify({email:address,access_token:'one\ntwo'}))[0].error,'invalid_record');
  const rows=parseImport(`malformed line\n${address}|x\nthird@example.org|r|${app}`);
  assert.deepEqual(rows.map(r=>r.error ?? r.grant?.email),['invalid_record',address,'third@example.org']);
  const csv=parseImport(`email,refresh_token,client_id,ignored\nbad@example.org,"unterminated\n${address},r,${app},skip\nlast@example.org,"next",${app},skip`);
  assert.deepEqual(csv.map(r=>r.error ?? r.grant?.refresh_token),['invalid_record','r','next']);
});

test('Graph probes both folders and reads ordinary message content without a Signal header', async () => {
  const calls:string[]=[];
  const shape={id:'subject',mail:address,userPrincipalName:'alias@example.org'};
  const stored={access_token:access};
  const request=(...fixtures:Response[])=>async (url:string,init?:RequestInit)=>{
    assert.equal(new Headers(init?.headers).get('Authorization'),`Bearer ${access}`);
    assert.equal(new URL(url).origin,'https://graph.microsoft.com');
    calls.push(url.split('v1.0')[1]);
    const next=fixtures.shift();assert.ok(next);return next;
  };
  const inbox=()=>Response.json({value:[{id:'message/id'}]});
  const empty=()=>Response.json({value:[]});
  assert.equal(await inspectGraph(address,stored,null,request(Response.json(shape),inbox(),Response.json({id:'message/id',body:{contentType:'text',content:'Ordinary mail'}}),empty())),'subject');
  assert.deepEqual(calls,['/me?$select=id,mail,userPrincipalName','/me/mailFolders/inbox/messages?%24top=1&%24select=id','/me/mailFolders/inbox/messages/message%2Fid?$select=id,subject,from,receivedDateTime,isRead,body','/me/mailFolders/junkemail/messages?%24top=1&%24select=id']);
  assert.equal(await inspectGraph(address,{...stored,scope:'User.Read Mail.Read'},'subject',request(Response.json(shape),empty(),empty())),'subject');
  await assert.rejects(inspectGraph(address,stored,'subject',request(Response.json(shape),empty(),empty())),reason('graph_empty_unverified'));
  await assert.rejects(inspectGraph(address,{...stored,scope:'User.Read Mail.ReadBasic'},'subject',request(Response.json(shape))),reason('graph_body_unavailable'));
  await assert.rejects(inspectGraph('alias@example.org',stored,null,request(Response.json(shape))),reason('mailbox_mismatch'));
  await assert.rejects(inspectGraph(address,stored,'other-subject',request(Response.json(shape))),reason('mailbox_mismatch'));
  await assert.rejects(inspectGraph(address,stored,null,request(Response.json(shape),new Response(null,{status:403}))),reason('read_forbidden'));
  await assert.rejects(inspectGraph(address,stored,null,request(Response.json(shape),inbox(),Response.json({id:'message/id'}))),reason('graph_body_unavailable'));
});

test('special characters are preserved for all separators and the selected default transport',()=>{
  const value=' +%&=,|:\\"ß '; 
  for (const sep of ['|',':','\t',',']) {
    const escape=(s:string)=>`"${s.replaceAll('"','""')}"`;
    for (const fields of [[address,value,app],[address,app,value],[address,password,value,app],[address,password,value,app,recovery],[address,tenant,app,value]]) {
      const input=fields.map(escape).join(sep);
      assert.equal(parseImport(`bad row\n${input}`,'imap')[1].grant?.refresh_token,value);
      assert.equal(parseImport(input,'imap')[0].grant?.transport,'imap');
    }
  }
  assert.equal(parseImport(`${address}|opaque:with,other=delimiters`)[0].grant?.access_token,'opaque:with,other=delimiters');
  assert.equal(parseImport(`email:access_token\n${address}:"a:b"`)[0].grant?.access_token,'a:b');
  assert.equal(parseImport(JSON.stringify({...refreshGrant,refresh_token:value}))[0].grant?.refresh_token,value);
});

test('Graph reads valid tokens as-is, refreshes a rejected renewable token once and never refreshes a bare bearer', async () => {
  const resolve = async (id?:string|null)=>{assert.equal(id,app);return {id:app,mode:'public' as const};};
  const box:Mailbox={id:'box',email:address,transport:'graph',oauth_client_id:app,graph_subject:'subject',graph_token:null,imap_token:null,import_token:null,consent_version:'generation'};
  const calls:string[]=[];
  const bare:Stored={access_token:access};
  const current={access_token:access,expires_in:3600,expiresAt:Date.now()+3600000,refresh_token:token,tenantId:tenant};
  const renewed={...current,access_token:'renewed-access',refresh_token:'rotated-refresh'};
  const renew=async(grant:string,kind:string,client:{id:string},authority?:string)=>{
    calls.push('renew');assert.equal(grant,token);assert.equal(kind,'graph');assert.equal(client.id,app);assert.equal(authority,tenant);return renewed;
  };
  const rejected=()=>{throw new OAuthFailure('expired','read_unauthorized');};
  const persist=async(value:Stored)=>{calls.push('persist');assert.equal(value,renewed);return true;};
  await readWithToken(box,'graph',current,async value=>{calls.push(value.access_token);},persist,renew,resolve);
  assert.deepEqual(calls,[access]);calls.length=0;
  await readWithToken(box,'graph',current,async value=>{calls.push(value.access_token);if(value===current) rejected();},persist,renew,resolve);
  assert.deepEqual(calls,[access,'renew','persist','renewed-access']);calls.length=0;
  await readWithToken(box,'graph',{...current,expiresAt:0},async value=>{calls.push(value.access_token);},async()=>false,renew,resolve);
  assert.deepEqual(calls,['renew']);calls.length=0;
  await assert.rejects(readWithToken({...box,oauth_client_id:null},'graph',bare,async()=>rejected(),persist,renew,resolve),reason('read_unauthorized'));
  assert.deepEqual(calls,[]);
});

test('automatic transport verifies the first supported resource with the original app and tenant', async () => {
  const box:Mailbox={id:'fixture',email:address,transport:'graph',oauth_client_id:app,graph_subject:null,graph_token:null,imap_token:null,import_token:null,consent_version:'generation'};
  const client={id:app,mode:'public' as const};
  const grant={refreshToken:token,tenant};
  const stored={access_token:access,refresh_token:token,expires_in:3600,expiresAt:Date.now()+3600000};
  const calls:string[]=[];
  const deps:CheckDeps={
    renew:async (value,kind,configured,directory)=>{
      calls.push(kind);assert.equal(value,token);assert.equal(configured,client);assert.equal(directory,tenant);
      return stored;
    },
    graph:async()=> 'verified-graph-subject',
    imap:async()=> {},
  };
  assert.equal((await checkAutomaticTransport(box,grant,client,deps)).transport,'graph');
  assert.deepEqual(calls.splice(0),['graph']);
  for (const rejection of [new OAuthFailure('reauth','grant_rejected'),new OAuthFailure('permission_denied','consent_required')]) {
    const result=await checkAutomaticTransport(box,grant,client,{...deps,renew:async(...args)=>{
      const value=await deps.renew(...args);
      if(args[1]==='graph') throw rejection;
      return value;
    }});
    assert.deepEqual(result,{transport:'imap',token:stored,subject:null});
    assert.deepEqual(calls.splice(0),['graph','imap']);
  }
  await assert.rejects(checkAutomaticTransport(box,grant,client,{...deps,graph:async()=>{
    throw new OAuthFailure('permission_denied','mailbox_mismatch');
  }}),reason('mailbox_mismatch'));
  assert.deepEqual(calls.splice(0),['graph']);
  await assert.rejects(checkAutomaticTransport(box,grant,client,{...deps,graph:async()=>{
    throw new OAuthFailure('sync_error','microsoft_throttled',1000);
  }}),reason('microsoft_throttled'));
  assert.deepEqual(calls,['graph']);
});
