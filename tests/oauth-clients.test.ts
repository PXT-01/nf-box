import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { exchange } from '../lib/microsoft';
import { oauthClient, OAuthFailure } from '../lib/oauth-clients';
import { refresh } from '../lib/mail-check';
const pub = '48678965-4928-4f68-bacd-decb29b2841b';
const conf = '83998fd2-a0be-4202-809e-c938f3e08aa2';
const unknown = '5c883bd6-d361-4be1-aaf2-c6a28f824bc5';

test('HTTP token exchange sends only configured app ID and no secret for public client', async () => {
  delete process.env.MS_CLIENT_ID;
  delete process.env.MS_CLIENT_SECRET;
  process.env.MS_OAUTH_APPS=JSON.stringify([{client_id:pub,type:'public'},{client_id:conf,type:'confidential',secret_env:'MS_FIXTURE_SECRET'}]);
  process.env.MS_FIXTURE_SECRET='local-http-fixture';
  const payloads: URLSearchParams[]=[];
  const server = createServer(async (req,res) => {
    const chunks:Buffer[]=[];
    for await(const chunk of req) chunks.push(chunk);
    const params=new URLSearchParams(Buffer.concat(chunks).toString());
    payloads.push(params);
    res.setHeader('Content-Type','application/json');
    if (params.get('refresh_token')==='wrong-app') {res.statusCode=400;res.end(JSON.stringify({error:'invalid_grant',error_description:'not returned to the user'}));return;}
    res.end(JSON.stringify({access_token:'fixture',expires_in:3600}));
  });
  await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
  try {
    const address=server.address();
    assert(address && typeof address !== 'string');
    const request=(url:string, init?:RequestInit)=>{
      assert.equal(url,'https://login.microsoftonline.com/common/oauth2/v2.0/token');
      return fetch(`http://127.0.0.1:${address.port}/token`,init);
    };
    for (const id of [pub,conf]) await exchange({grant_type:'refresh_token',refresh_token:'fixture',client_id:unknown,client_secret:'untrusted'},oauthClient(id),request);
    assert.equal(payloads[0].get('client_id'),pub);
    assert.equal(payloads[0].has('client_secret'),false);
    assert.equal(payloads[1].get('client_id'),conf);
    assert.equal(payloads[1].get('client_secret'),'local-http-fixture');
    await assert.rejects(exchange({grant_type:'refresh_token',refresh_token:'wrong-app'},oauthClient(pub),request), e=>e instanceof OAuthFailure && e.reason==='grant_rejected' && !e.message.includes('not returned'));
    assert.equal(payloads.length,3);
    assert.throws(()=>oauthClient(unknown), e=>e instanceof OAuthFailure && e.reason==='application_not_allowed');
    delete process.env.MS_FIXTURE_SECRET;
    assert.throws(()=>oauthClient(conf), e=>e instanceof OAuthFailure && e.reason==='missing_client_secret');
    assert.equal(oauthClient(pub).mode,'public');
  } finally { await new Promise<void>((resolve,reject)=>server.close(e=>e?reject(e):resolve())); }
});

test('tenant-scoped refresh preserves authority and rotation without fallback to weaker or unrelated scopes', async () => {
  const client={id:pub,mode:'public'} as const;
  const tenant='test.onmicrosoft.com';
  const requests:URLSearchParams[]=[];
  const request=async (url:string, init?:RequestInit)=>{
    assert.equal(url,`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`);
    assert.ok(init?.body instanceof URLSearchParams);
    requests.push(init.body);

    return Response.json({access_token:'new-access',refresh_token:'rotated',expires_in:3600});
  };
  const t=await refresh('test-grant','graph',client,tenant,request);
  assert.equal(t.refresh_token,'rotated');assert.equal(t.tenantId,tenant);
  await refresh('test-grant','imap',client,tenant,request);
  assert.deepEqual(requests.map(p=>p.get('scope')),['offline_access https://graph.microsoft.com/User.Read https://graph.microsoft.com/Mail.Read','offline_access https://outlook.office.com/IMAP.AccessAsUser.All']);
  assert.ok(requests.every(p=>p.get('client_id')===pub && !p.has('client_secret') && p.get('refresh_token')==='test-grant'));
  await assert.rejects(refresh('test-grant','graph',client,'../different',request),e=>e instanceof OAuthFailure && e.reason==='invalid_tenant');
  assert.equal(requests.length,2);
  for (const [payload,state,reason] of [
    [{error:'invalid_grant',error_codes:[70008]},'expired','grant_expired'],
    [{error:'interaction_required'},'reauth','interaction_required'],
    [{error:'invalid_request',error_codes:[90002]},'config_error','tenant_not_found'],
    [{error:'consent_required'},'permission_denied','consent_required'],
  ] as const) {
    let calls=0;
    await assert.rejects(refresh('test-grant','graph',client,tenant,async()=>{calls++;return Response.json(payload,{status:400});}),
      e=>e instanceof OAuthFailure && e.reason===reason && e.state===state);
    assert.equal(calls,1);
  }
});
