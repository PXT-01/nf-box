import { expect, test } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { db, fingerprint, random, sha, unseal } from '../lib/core';
import { setLocalAdmin } from '../lib/local-admin';
import { checkMailbox, recordFailure, type CheckDeps, type Mailbox } from '../lib/mail-check';
import { OAuthFailure } from '../lib/microsoft';
import { configuredOAuthClient } from '../lib/admin-oauth-apps';

const host = 'http://127.0.0.1:3417';
const headers = { origin: host };
const adminSession = "INSERT INTO sessions(digest,role,expires_at,local_admin) VALUES($1,'admin',now()+interval '1 hour',true)";
const mailboxEmail = 'test-inbox@example.org';

async function mailbox(email = mailboxEmail) {
  return (await db.query('INSERT INTO mailboxes(email,transport) VALUES($1,$2) RETURNING id',[email,'graph'])).rows[0].id as string;
}
async function adminHeaders() {
  const token = random();
  await db.query(adminSession, [sha(token)]);
  return {...headers, cookie:`sig_admin=${token}`};
}
async function reset() {
  await db.query('TRUNCATE portal_sessions,portal_keys,audit,rate_limits,sessions,oauth_flows,notifications,access_keys,profiles,sources,customers,mailboxes,local_admins,microsoft_oauth_apps RESTART IDENTITY');
  await db.query('UPDATE settings SET window_seconds=300');
}
test.beforeEach(reset);
test.afterAll(async () => { await reset(); await db.end(); });

test('Customer opens a status page with email and KEY, sees updates and loses access when revoked', async ({ page, context, request }) => {
  const id = await mailbox();
  const admin = await adminHeaders();
  const issue = await request.post('/api/admin/portal.issue',{headers:admin,data:{id}});
  expect(issue.ok()).toBe(true);
  const {secret,key_id,expires_at} = await issue.json();
  expect(secret).toMatch(/^NF[0-9]{8}$/);

  await page.goto('/');
  await expect(page.locator('a[href="/admin"], a[href="/xt"]')).toHaveCount(0);
  expect((await request.get('/admin')).status()).toBe(404);
  await page.getByRole('button',{name:'EN',exact:true}).click();
  const keyField = page.getByLabel('KEY',{exact:true});
  await keyField.evaluate((field, details) => {
    const clipboardData = new DataTransfer();
    clipboardData.setData('text/plain', details);
    field.dispatchEvent(new ClipboardEvent('paste', {bubbles:true,cancelable:true,clipboardData}));
  }, `Customer portal: ${host}/\r\nEmail: ${mailboxEmail}\r\nKEY: ${secret}\r\nExpires: ${expires_at}`);
  await expect(page.getByLabel('Email address')).toHaveValue(mailboxEmail);
  await expect(keyField).toHaveValue(secret);
  const activation = page.waitForResponse(response => response.url().endsWith('/api/activate'));
  await page.getByRole('button',{name:'Open profile'}).click();
  expect(await (await activation).json()).toMatchObject({status:'pending',remaining_logins:2});
  await expect(page.getByRole('status')).toHaveText('In progress');
  const cookie = (await context.cookies()).find(c=>c.name==='sig_portal');
  expect(cookie?.httpOnly).toBe(true);
  const state = await context.request.get('/api/portal');
  expect(state.headers()['cache-control']).toBe('no-store');
  expect(Object.keys(await state.json()).sort()).toEqual(['access_expires_at','remaining_logins','resets_at','status']);
  expect((await context.request.post('/api/admin/mailbox.read',{headers,data:{id,folder:'inbox'}})).status()).toBe(403);
  expect((await context.request.get('/api/notifications')).status()).toBe(404);
  expect((await context.request.get('/api/stream')).status()).toBe(404);

  expect((await request.post('/api/admin/portal.status',{headers:admin,data:{id,status:'ready'}})).ok()).toBe(true);
  await page.getByRole('button',{name:'Refresh status'}).click();
  await expect(page.getByRole('status')).toHaveText('Ready');
  await expect(page.getByText('2 sign-ins remaining')).toBeVisible();
  await page.reload();
  await expect(page.getByRole('status')).toHaveText('Ready');
  await expect(page.getByText('2 sign-ins remaining')).toBeVisible();
  expect((await request.post('/api/admin/portal.revoke',{headers:admin,data:{id,keyId:key_id}})).ok()).toBe(true);
  expect((await context.request.get('/api/portal')).status()).toBe(403);
  await expect(page.getByText('Your access expired or was revoked.')).toBeVisible({timeout:8000});
  expect((await db.query('SELECT count(*)::int AS count FROM portal_sessions')).rows[0].count).toBe(0);
});

test('Portal rejects mismatches and expired keys and limits failed attempts', async ({ request, context }) => {
  const id = await mailbox(), other = await mailbox('other@example.org');
  const admin = await adminHeaders();
  const issue = async (mailboxId: string) => {
    const response = await request.post('/api/admin/portal.issue',{headers:admin,data:{id:mailboxId}});
    expect(response.ok()).toBe(true);
    return (await response.json()).secret as string;
  };
  const key = await issue(id);
  const otherKey = await issue(other);
  const post = (email: string, key: string) => context.request.post('/api/activate',{headers,data:{email,key}});
  expect((await request.get('/api/portal')).status()).toBe(403);
  expect((await request.post('/api/admin/portal.issue',{headers,data:{id}})).status()).toBe(403);
  expect((await request.post('/api/activate',{headers:{origin:'https://unrelated.example'},data:{email:mailboxEmail,key}})).status()).toBe(403);
  expect((await post(mailboxEmail,otherKey)).status()).toBe(403);
  expect((await post('other@example.org',key)).status()).toBe(403);
  expect((await post(mailboxEmail,key)).ok()).toBe(true);
  expect((await context.request.get('/api/portal')).ok()).toBe(true);

  const separateKey = await issue(id);
  expect((await context.request.get('/api/portal')).ok()).toBe(true);
  expect((await post(mailboxEmail,key)).ok()).toBe(true);
  expect((await post(mailboxEmail,separateKey)).ok()).toBe(true);
  expect((await context.request.post('/api/portal/logout',{headers,data:{}})).ok()).toBe(true);
  expect((await context.request.get('/api/portal')).status()).toBe(403);
  expect((await post(mailboxEmail,separateKey)).ok()).toBe(true);
  await db.query("UPDATE portal_keys SET expires_at=now()-interval '1 second' WHERE mailbox_id=$1",[id]);
  expect((await context.request.get('/api/portal')).status()).toBe(403);
  expect((await post(mailboxEmail,separateKey)).status()).toBe(403);

  for (let i = 0; i < 12; i++) expect((await post('limited@example.org',random())).status()).toBe(403);
  expect((await post('limited@example.org',random())).status()).toBe(429);
  expect((await db.query("SELECT 1 FROM audit WHERE event='security.rate_limit'")).rowCount).toBe(1);
});

test('five keys per mailbox with three shared sign-ins per period, independent of status refreshes', async ({request, context, browser}) => {
  const id = await mailbox();
  const admin = await adminHeaders();
  const issue = () => request.post('/api/admin/portal.issue',{headers:admin,data:{id}});
  const outcomes = await Promise.all(Array.from({length:6},issue));
  expect(outcomes.map(r=>r.status()).sort()).toEqual([200,200,200,200,200,409]);
  const keys = await Promise.all(outcomes.filter(r=>r.ok()).map(r=>r.json()));
  expect(new Set(keys.map(row=>row.secret)).size).toBe(5);
  for (const key of keys) {
    expect(key.secret).toMatch(/^NF[0-9]{8}$/);
    const remaining = Date.parse(key.expires_at)-Date.now();
    expect(remaining).toBeGreaterThan(30*86400000-10000);
    expect(remaining).toBeLessThanOrEqual(30*86400000+1000);
  }

  const key = keys[0], second = keys[1];
  const otherContext = await browser.newContext();
  try {
    const activate = () => context.request.post('/api/activate',{headers,data:{email:mailboxEmail,key:key.secret.toLowerCase()}});
    expect(await (await activate()).json()).toMatchObject({status:'pending',remaining_logins:2});
    expect(await (await context.request.get('/api/portal')).json()).toMatchObject({remaining_logins:2});

    const anotherLogin = () => otherContext.request.post(`${host}/api/activate`,{headers,data:{email:mailboxEmail,key:key.secret}});
    const attempts = await Promise.all(Array.from({length:3},anotherLogin));
    expect(attempts.map(r=>r.status()).sort()).toEqual([200,200,429]);
    expect(await (await activate()).json()).toEqual({error:'portal_logins_exhausted'});

    for (let i = 0; i < 4; i++) {
      expect(await (await context.request.get('/api/portal')).json()).toMatchObject({status:'pending',remaining_logins:0});
      expect(await (await context.request.post('/api/portal/read',{headers,data:{}})).json()).toMatchObject({status:'pending',remaining_logins:0});
    }
    expect((await db.query("SELECT count(*)::int AS count FROM audit WHERE event='portal.key.accepted' AND target=$1",[id])).rows[0].count).toBe(3);

    await db.query("UPDATE portal_keys SET window_started_at=clock_timestamp()-interval '31 minutes' WHERE id=$1",[key.key_id]);
    const refilled = await (await context.request.get('/api/portal')).json();
    expect(refilled).toMatchObject({status:'pending',remaining_logins:3,resets_at:null});
    expect(await (await activate()).json()).toMatchObject({status:'pending',remaining_logins:2});

    expect((await request.post('/api/admin/portal.revoke',{headers:admin,data:{id,keyId:key.key_id}})).ok()).toBe(true);
    expect((await context.request.get('/api/portal')).status()).toBe(403);
    const untouched = await otherContext.request.post(`${host}/api/activate`,{headers,data:{email:mailboxEmail,key:second.secret}});
    expect(await untouched.json()).toMatchObject({remaining_logins:2});
    expect((await issue()).ok()).toBe(true);
  } finally {
    await otherContext.close();
  }
});

test('Admin can create 5 KEYs at once, keep viewing them after reload/reopen, revoke and refill', async ({ page, context }) => {
  const id = await mailbox();
  const token = random();
  await db.query(adminSession,[sha(token)]);
  await context.addCookies([{name:'sig_admin',value:token,url:host,httpOnly:true}]);
  await page.goto('/xt');
  await page.getByRole('button',{name:'EN',exact:true}).click();
  const rowView = page.getByRole('row').filter({hasText:mailboxEmail});
  await expect(rowView.getByRole('button')).toHaveCount(1);
  expect((await rowView.boundingBox())?.height).toBeLessThanOrEqual(42);
  await rowView.getByRole('button',{name:'Open',exact:true}).click();
  const controls = page.getByRole('region',{name:'Customer KEY management'});

  await controls.getByRole('button',{name:'Create 5 KEYs'}).click();
  const keyItems = controls.getByTestId('admin-portal-key');
  await expect(keyItems).toHaveCount(5);
  const createdKeys = await keyItems.allTextContents();
  expect(new Set(createdKeys).size).toBe(5);
  for (const raw of createdKeys) expect(raw).toMatch(/^NF[0-9]{8}$/);

  const dbRows = (await db.query('SELECT digest, key_ciphertext FROM portal_keys WHERE mailbox_id=$1',[id])).rows;
  expect(dbRows).toHaveLength(5);
  const digests = new Set(dbRows.map(r => r.digest));
  for (const raw of createdKeys) {
    expect(digests.has(fingerprint(raw))).toBe(true);
    expect(dbRows.every(r => r.key_ciphertext && !r.key_ciphertext.includes(raw))).toBe(true);
  }
  // Admin API returns decrypted keys without exposing key_ciphertext.
  const adminPayload = await (await context.request.get('/api/admin')).text();
  expect(adminPayload).not.toContain('key_ciphertext');
  for (const raw of createdKeys) expect(adminPayload).toContain(raw);

  // Close, reload page, reopen mailbox: all 5 full keys remain visible.
  await page.getByRole('button',{name:'Close',exact:true}).click();
  await page.reload();
  await page.getByRole('row').filter({hasText:mailboxEmail}).getByRole('button',{name:'Open',exact:true}).click();
  await expect(controls.getByTestId('admin-portal-key')).toHaveCount(5);
  expect((await controls.getByTestId('admin-portal-key').allTextContents()).sort()).toEqual([...createdKeys].sort());

  await controls.getByRole('button',{name:'Mark ready'}).click();
  await expect(controls.getByText('Ready',{exact:true})).toBeVisible();

  // Revoke 1 key -> 4 left -> Fill to 5 KEYs adds back 1 key.
  await controls.getByRole('button',{name:'Revoke'}).first().click();
  await expect(controls.getByTestId('admin-portal-key')).toHaveCount(4);
  await controls.getByRole('button',{name:'Fill to 5 KEYs'}).click();
  await expect(controls.getByTestId('admin-portal-key')).toHaveCount(5);
  expect((await db.query('SELECT 1 FROM portal_keys WHERE mailbox_id=$1',[id])).rowCount).toBe(5);
});

test('Local admin: password flow, secure session attributes, rotation and throttling', async ({ page, request, context }) => {
  const name = 'test-admin';
  const first = random().slice(0,10), second = random();
  await setLocalAdmin(name, first);
  const hash = (await db.query('SELECT password_hash FROM local_admins WHERE username=$1', [name])).rows[0].password_hash;
  expect(hash).toMatch(/^scrypt-v1:/);
  expect(hash).not.toContain(first);
  const attempt = (username: string, password: string, at = host) => request.post('/api/admin/login', { headers:{origin:at},data:{username,password} });
  expect((await attempt(name,first,'https://other.example')).status()).toBe(403);
  expect(await (await attempt('unregistered-admin',first)).json()).toEqual(await (await attempt(name,second)).json());
  await page.goto('/xt');
  await page.getByLabel('Tên đăng nhập').waitFor();
  await expect(page.getByRole('button',{name:'Đăng nhập Microsoft'})).toHaveCount(0);
  const legacy = random();
  await db.query("INSERT INTO sessions(digest,role,expires_at) VALUES($1,'admin',now()+interval '1 hour')", [sha(legacy)]);
  expect((await request.get('/api/admin',{headers:{cookie:`sig_admin=${legacy}`}})).status()).toBe(403);
  await page.getByLabel('Tên đăng nhập').fill(name);
  await page.getByLabel('Mật khẩu').fill(first);
  await page.getByRole('button',{name:'Đăng nhập quản trị'}).click();
  await expect(page.getByRole('button',{name:'Làm mới'})).toBeVisible();
  const authCookie = (await context.cookies()).find(c => c.name === 'sig_admin');
  expect(authCookie?.httpOnly).toBe(true);
  expect(authCookie?.sameSite).toBe('Lax');
  expect((await context.request.get('/api/admin')).status()).toBe(200);
  await setLocalAdmin(name, second);
  expect((await context.request.get('/api/admin')).status()).toBe(403);
  expect((await attempt(name,first)).status()).toBe(401);
  expect((await attempt(name,second)).status()).toBe(200);
  for (let i = 0; i < 10; i++) expect((await attempt(name,'')).status()).toBe(401);
  expect((await attempt(name,second)).status()).toBe(429);
  const logs = JSON.stringify((await db.query('SELECT * FROM audit')).rows);
  expect(logs).not.toContain(first);
  expect(logs).not.toContain(second);
});


test('Admin import queues secret safely; worker checks LIVE, FAIL and EXPIRED and UI filters and rechecks', async ({ page, context, request }) => {
  const admin = random(), grant = random();
  await db.query(adminSession,[sha(admin)]);
  await context.addCookies([{name:'sig_admin',value:admin,url:host,httpOnly:true}]);
  const publicId = 'c05a6caa-2783-4bad-8ad8-1a433a16fcac';
  const payload = ['connected','temporary','expired'].map(name=>({email:`${name}@example.org`,transport:'graph',client_id:publicId,refresh_token:grant}));
  payload.push({...payload[0],email:'no-secret@example.org',client_id:'5c883bd6-d361-4be1-aaf2-c6a28f824bc5'}, {...payload[0],email:'unknown@example.org',client_id:randomUUID()});
  expect((await request.post('/api/admin/mailbox.import',{headers,data:{data:JSON.stringify(payload),authorized:true}})).status()).toBe(403);
  await page.goto('/xt');
  await page.getByRole('button',{name:'EN',exact:true}).click();
  await page.getByRole('button',{name:'Import Email',exact:true}).click();
  await page.getByLabel('Paste OAuth2 data').fill(payload.map(p=>JSON.stringify(p)).join('\n'));
  await page.getByRole('checkbox').check();
  await page.getByRole('button',{name:'Import and validate',exact:true}).click();
  await expect(page.getByRole('cell',{name:'CHECKING',exact:true})).toHaveCount(3);
  await expect(page.getByText(/no-secret@example.org — CONFIG.*missing its client secret/)).toBeVisible();
  await expect(page.getByText(/unknown@example.org — CONFIG.*not allowlisted/)).toBeVisible();
  await expect(page.getByLabel('Paste OAuth2 data')).toHaveValue('');
  const boxes = (await db.query<Mailbox>('SELECT * FROM mailboxes ORDER BY email')).rows;
  expect(boxes.every(b=>b.import_token && !b.import_token.includes(grant) && b.graph_token===null)).toBe(true);
  expect(await (await context.request.get('/api/admin')).text()).not.toContain(grant);
  const calls:string[]=[];
  const deps:CheckDeps = {
    renew:async (_token,_transport,client) => {expect(client).toEqual({id:publicId,mode:'public'});calls.push('refresh');return { access_token:random(),refresh_token:random(),expires_in:3600,expiresAt:Date.now()+3600000 };},
    graph:async () => {calls.push('read');return 'microsoft-subject-fixture';},
    imap:async () => {throw new Error('unexpected IMAP call');}
  };
  await checkMailbox(boxes[0],deps);
  await checkMailbox(boxes[1],{...deps,renew:async()=>{throw new OAuthFailure('expired','grant_expired');}});
  await checkMailbox(boxes[2],{...deps,graph:async()=>{throw new Error('read failed');}});
  expect(calls.slice(0,2)).toEqual(['refresh','read']);
  await expect(page.getByRole('cell',{name:'LIVE',exact:true})).toHaveCount(1);
  await expect(page.getByRole('cell').filter({hasText:/^FAIL/})).toHaveCount(1);
  await expect(page.getByRole('row').filter({hasText:'expired@example.org'}).locator('.mail-state'))
    .toHaveAttribute('title','The grant expired or was revoked');
  await page.getByLabel('Filter status').selectOption('FAIL');
  await expect(page.getByRole('cell',{name:'temporary@example.org',exact:true})).toBeVisible();
  await expect(page.getByRole('cell',{name:'connected@example.org',exact:true})).toHaveCount(0);
  await page.getByRole('row').filter({hasText:'temporary@example.org'}).getByRole('button',{name:'Open',exact:true}).click();
  await page.getByText('Mailbox connection',{exact:true}).click();
  await page.getByRole('button',{name:'Recheck',exact:true}).click();
  await expect.poll(async()=> (await db.query('SELECT status FROM mailboxes WHERE id=$1',[boxes[2].id])).rows[0].status).toBe('checking');
  expect(JSON.stringify((await db.query('SELECT * FROM audit')).rows)).not.toContain(grant);
});


test('OAuth import strips legacy fields, rechecks a bare Graph token and replaces it after expiry', async ({page,context})=>{
  const admin=random(), access=random(), refresh=random(), password=random(), backup='recovery@example.org';
  const address='bearer@example.org', clientId='c05a6caa-2783-4bad-8ad8-1a433a16fcac', tenant='test.onmicrosoft.com';
  await db.query(adminSession,[sha(admin)]);
  await context.addCookies([{name:'sig_admin',value:admin,url:host,httpOnly:true}]);
  await page.goto('/xt');
  await page.getByRole('button',{name:'EN',exact:true}).click();
  await page.getByRole('button',{name:'Import Email',exact:true}).click();
  await page.getByLabel('Paste OAuth2 data').fill(`${address}|${access}\nlegacy@example.org|${password}|${refresh}|${clientId}|${backup}\ntenant@example.org|${tenant}|${clientId}|${refresh}`);
  await page.getByRole('checkbox').check();
  const req=page.waitForRequest(r=>r.url().endsWith('/api/admin/mailbox.import')&&r.method()==='POST');
  await page.getByRole('button',{name:'Import and validate'}).click();
  expect((await req).postDataJSON()).toEqual({authorized:true,items:[
    {email:address,transport:'graph',access_token:access},
    {email:'legacy@example.org',transport:'auto',client_id:clientId,refresh_token:refresh},
    {email:'tenant@example.org',transport:'auto',client_id:clientId,tenant_id:tenant,refresh_token:refresh},
  ]});
  await expect(page.getByRole('cell',{name:'CHECKING',exact:true})).toHaveCount(3);
  const row=async(email=address)=>(await db.query<Mailbox>('SELECT * FROM mailboxes WHERE email=$1',[email])).rows[0];
  const starter=await row();
  expect(starter.oauth_client_id).toBeNull();
  expect(starter.import_token).not.toContain(access);
  const never = async()=>{throw new Error('unexpected token exchange or IMAP call');};
  const deps:CheckDeps={renew:never,imap:never,graph:async(email,value,subject)=>{
    expect(email).toBe(address);expect(value).toEqual({access_token:access});expect(subject).toBeNull();return 'bearer-subject';
  }};
  await checkMailbox(starter,deps);
  await expect(page.getByRole('cell',{name:'LIVE',exact:true})).toHaveCount(1);
  expect(unseal((await row()).graph_token!,`${starter.id}:graph`)).toEqual({access_token:access});
  expect((await context.request.post('/api/admin/mailbox.check',{headers,data:{id:starter.id}})).ok()).toBe(true);
  await checkMailbox(await row(),{...deps,graph:async(_email,_token,subject)=>{
    expect(subject).toBe('bearer-subject');throw new OAuthFailure('expired','read_unauthorized');
  }});
  await expect(page.getByRole('cell').filter({hasText:/^EXPIRED/})).toHaveCount(1);
  expect((await row()).graph_token).toBeNull();
  const replacement=random();
  const response=await context.request.post('/api/admin/mailbox.import',{headers,data:{data:`${address}|${replacement}`,authorized:true}});
  expect(await response.json()).toEqual({rows:[{row:1,email:address,status:'CHECKING'}]});
  expect((await row()).id).toBe(starter.id);
  await checkMailbox(await row(),{...deps,graph:async(_email,value,subject)=>{
    expect(value.access_token).toBe(replacement);expect(subject).toBe('bearer-subject');return 'bearer-subject';
  }});
  await expect(page.getByRole('cell',{name:'LIVE',exact:true})).toHaveCount(1);
  await checkMailbox(await row('tenant@example.org'),{...deps,renew:async(value,kind,client,authority)=>{
    expect(value).toBe(refresh);expect(kind).toBe('graph');expect(client.id).toBe(clientId);expect(authority).toBe(tenant);
    return {access_token:'refreshed',refresh_token:'rotated',expires_in:3600,expiresAt:Date.now()+3600000,tenantId:authority};
  },graph:async()=> 'tenant-subject'});
  const tenantBox=await row('tenant@example.org');
  expect(unseal(tenantBox.graph_token!,`${tenantBox.id}:graph`)).toMatchObject({tenantId:tenant,refresh_token:'rotated'});
  const dashboard=await (await context.request.get('/api/admin')).text();
  for (const secret of [access,refresh,replacement,password,backup]) expect(dashboard).not.toContain(secret);
});

test('Admin manages OAuth applications without global credentials; disabling pauses access and re-enabling checks the same grant', async ({page, context, request})=>{
  const admin=random(), publicId=randomUUID(), confidentialId=randomUUID(), secret=random(), address='admin-oauth@example.org';
  const action=(action:string,data:Record<string,unknown>)=>context.request.post(`/api/admin/oauth-app.${action}`,{headers,data});
  await db.query(adminSession,[sha(admin)]);
  await context.addCookies([{name:'sig_admin',value:admin,url:host,httpOnly:true}]);
  expect((await request.post('/api/admin/oauth-app.save',{headers,data:{id:publicId,mode:'public',makeDefault:true}})).status()).toBe(403);
  await page.goto('/xt');
  await page.getByRole('button',{name:'EN',exact:true}).click();
  await page.getByRole('button',{name:'OAuth applications',exact:true}).click();
  await page.getByLabel('Application (client) ID').fill(publicId);
  await expect(page.getByLabel('Client Secret',{exact:true})).toHaveCount(0);
  await page.getByRole('checkbox').check();
  await page.getByRole('button',{name:'Save application'}).click();
  const appRow=page.getByRole('row').filter({hasText:publicId});
  await expect(appRow).toContainText('Default');
  expect(await configuredOAuthClient()).toEqual({id:publicId,mode:'public'});
  const consentMailbox = await mailbox('consent@example.org');
  const invite = await context.request.post('/api/admin/mailbox.invite',{headers,data:{id:consentMailbox,transport:'graph'}});
  expect(invite.ok()).toBe(true);
  const inviteCode = String((await invite.json()).secret).split(':')[1];
  const start=await context.request.post('/api/oauth/graph',{headers,data:{invite:inviteCode}});
  expect(start.ok()).toBe(true);
  expect(new URL((await start.json()).url).searchParams.get('client_id')).toBe(publicId);
  expect(await (await action('save',{id:confidentialId,mode:'confidential',makeDefault:false})).json()).toEqual({error:'missing_client_secret'});
  expect((await action('save',{id:confidentialId,mode:'confidential',makeDefault:false,clientSecret:secret})).ok()).toBe(true);
  expect((await db.query('SELECT secret_ciphertext FROM microsoft_oauth_apps WHERE client_id=$1',[confidentialId])).rows[0].secret_ciphertext).not.toContain(secret);
  expect(await configuredOAuthClient(confidentialId)).toEqual({id:confidentialId,mode:'confidential',secret});
  expect(await (await context.request.get('/api/admin')).text()).not.toContain(secret);
  const importData=(data:string)=>context.request.post('/api/admin/mailbox.import',{headers,data:{data,authorized:true}});
  const unknown=randomUUID();
  const batch=await importData(`malformed line\nnot-enabled@example.org|r|${unknown}\n${address}|r|${publicId}`);
  expect(await batch.json()).toEqual({rows:[{row:1,error:'invalid_record'},{row:2,email:'not-enabled@example.org',status:'CONFIG',error:'application_not_allowed'},{row:3,email:address,status:'CHECKING'}]});
  const stored=async()=>(await db.query<Mailbox & {status:string;check_reason:string}>('SELECT * FROM mailboxes WHERE email=$1',[address])).rows[0];
  const queued=await stored();
  expect(queued.graph_token).toBeNull();
  page.once('dialog', d=>void d.accept());
  await appRow.getByRole('button',{name:'Disable application'}).click();
  await expect(appRow).toContainText('Unavailable');
  expect(await stored()).toMatchObject({status:'config_error',check_reason:'application_disabled',import_token:queued.import_token});
  await expect(configuredOAuthClient(publicId)).rejects.toMatchObject({reason:'application_disabled'});
  expect(await (await importData(`blocked@example.org|r|${publicId}`)).json()).toMatchObject({rows:[{status:'CONFIG',error:'application_disabled'}]});
  await appRow.getByRole('button',{name:'Re-enable'}).click();
  await expect(appRow).toContainText('Enabled');
  expect(await stored()).toMatchObject({status:'checking',import_token:queued.import_token});
  const deps:CheckDeps={renew:async(token,_transport,client)=>{
    expect(token).toBe('r');expect(client).toEqual({id:publicId,mode:'public'});
    return {access_token:'fixture',refresh_token:'r',expires_in:3600,expiresAt:Date.now()+3600000};
  },graph:async()=> 'subject',imap:async()=>{throw Error('unexpected IMAP call');}};
  await checkMailbox(await stored(),{...deps,graph:async()=>{throw new OAuthFailure('sync_error','microsoft_unreachable');}});
  expect(await stored()).toMatchObject({status:'sync_error',check_reason:'microsoft_unreachable'});
  expect((await context.request.post('/api/admin/mailbox.check',{headers,data:{id:queued.id}})).ok()).toBe(true);
  await checkMailbox(await stored(),deps);
  expect(await stored()).toMatchObject({status:'connected',oauth_client_id:publicId});
});

test('Import approves an explicit Client ID and retries only its rows without repasting tokens', async ({page,context,request})=>{
  const admin=random(), clientId=randomUUID(), otherId=randomUUID(), token=random();
  await db.query(adminSession,[sha(admin)]);
  await context.addCookies([{name:'sig_admin',value:admin,url:host,httpOnly:true}]);
  const action='/api/admin/oauth-app.approve';
  const proposed={id:clientId,mode:'public',confirmed:true};
  expect((await request.post(action,{headers,data:proposed})).status()).toBe(403);
  expect((await context.request.post(action,{headers,data:{...proposed,confirmed:false}})).status()).toBe(400);
  await page.goto('/xt');
  await page.getByRole('button',{name:'EN',exact:true}).click();
  await page.getByRole('button',{name:'Import Email',exact:true}).click();
  await page.getByLabel('Paste OAuth2 data').fill(`first@example.org|${token}|${clientId}\nother@example.org|${token}|${otherId}\nthird@example.org|${token}|${clientId}`);
  await page.getByRole('checkbox').check();
  await page.getByRole('button',{name:'Import and validate'}).click();
  await expect(page.getByRole('button',{name:'Approve application and retry'})).toHaveCount(3);
  expect((await db.query('SELECT count(*)::int AS n FROM mailboxes')).rows[0].n).toBe(0);
  await expect(page.getByLabel('Paste OAuth2 data')).toHaveValue('');
  await page.getByRole('button',{name:'Approve application and retry'}).first().click();
  await expect(page.getByText(clientId,{exact:true})).toBeVisible();
  await page.getByLabel('Application type in Microsoft').selectOption('public');
  await page.getByLabel('I confirm I am authorized to use the Microsoft app with the client ID above.').check();
  const approval=page.waitForRequest(r=>r.url().endsWith(action)&&r.method()==='POST');
  const retry=page.waitForRequest(r=>r.url().endsWith('/api/admin/mailbox.import')&&r.method()==='POST');
  await page.getByRole('button',{name:'Save application and check'}).click();
  expect((await approval).postDataJSON()).toEqual(proposed);
  expect((await retry).postDataJSON()).toEqual({authorized:true,items:['first','third'].map(n=>({email:`${n}@example.org`,client_id:clientId,refresh_token:token,transport:'auto'}))});
  await expect(page.getByText(/#3 third@example.org — CHECKING/)).toBeVisible();
  await expect(page.getByText(/#2 other@example.org — CONFIG/)).toBeVisible();
  await expect(page.getByRole('cell',{name:'CHECKING',exact:true})).toHaveCount(2);
  expect(await (await context.request.post(action,{headers,data:{...proposed,mode:'confidential',clientSecret:random()}})).json()).toEqual({error:'application_already_configured'});
  expect(await configuredOAuthClient(clientId)).toEqual({id:clientId,mode:'public'});
  expect(await (await context.request.get('/api/admin')).text()).not.toContain(token);
});

test('IMAP runs without Graph or a Graph invitation, and authorization failures are shown separately',async({request})=>{
  const admin=random(), clientId='c05a6caa-2783-4bad-8ad8-1a433a16fcac';
  const h={...headers,cookie:`sig_admin=${admin}`};
  await db.query(adminSession,[sha(admin)]);
  const address='imap@example.org';
  const action=(name:string,data:object)=>request.post(`/api/admin/${name}`,{headers:h,data});
  const imported=await action('mailbox.import',{authorized:true,items:[{email:address,transport:'imap',client_id:clientId,refresh_token:'imap-grant'}]});
  expect(await imported.json()).toMatchObject({rows:[{status:'CHECKING'}]});
  const row=async()=>(await db.query<Mailbox & {status:string;check_reason:string}>('SELECT * FROM mailboxes WHERE email=$1',[address])).rows[0];
  const pending=await row();
  expect((await action('mailbox.invite',{id:pending.id,transport:'graph'})).status()).toBe(400);
  expect((await action('mailbox.invite',{id:pending.id,transport:'imap'})).status()).toBe(200);
  let renewals=0, reads=0;
  const deps:CheckDeps={renew:async (grant,kind,client)=>{expect(kind).toBe('imap');expect(grant).toBe('imap-grant');expect(client.id).toBe(clientId);renewals++;return {access_token:'imap-fixture',refresh_token:grant,expires_in:3600,expiresAt:Date.now()+3600000};},
    graph:async()=>{throw Error('Graph must not run');},imap:async(email,access)=>{expect(email).toBe(address);expect(access.access_token).toBe('imap-fixture');reads++;}};
  await checkMailbox(pending,deps);
  expect(renewals).toBe(1);expect(reads).toBe(1);
  expect(await row()).toMatchObject({status:'connected',graph_token:null,imap_token:expect.any(String)});
  expect((await action('mailbox.check',{id:pending.id})).status()).toBe(200);
  await checkMailbox(await row(),{...deps,imap:async()=>{throw new OAuthFailure('permission_denied','imap_auth_rejected');}});
  expect(await row()).toMatchObject({status:'permission_denied',graph_token:null});
});

test('Admin Inbox/Junk viewer renders regular mail as text and supports searching and paging (API fixture)',async({page,context})=>{
  const admin=random();
  await db.query(adminSession,[sha(admin)]);
  await context.addCookies([{name:'sig_admin',value:admin,url:host,httpOnly:true}]);
  const id=await db.query("INSERT INTO mailboxes(email,transport,graph_token,status) VALUES($1,'graph','fixture','connected') RETURNING id",['reader@example.org']).then(r=>r.rows[0].id);
  const message={id:'message-a',subject:'Weekly report',from:'sender@example.org',receivedAt:'2026-01-01T00:00:00Z',isRead:false};
  const raw='<img src="https://invalid.example/tracking" onerror="alert(1)">Ordinary text';
  const calls:Record<string,unknown>[]=[];
  await page.route('**/api/admin/mailbox.read',async route=>{
    const body=route.request().postDataJSON();calls.push(body);
    expect(body.id).toBe(id);
    await route.fulfill({json:body.message ? {message:{...message,body:raw,bodyType:'html',truncated:false}} : {messages:body.cursor ? [] : [message],next:body.cursor ? null : 'next-fixture'}});
  });
  await page.goto('/xt');
  await page.getByRole('button',{name:'EN',exact:true}).click();
  await page.getByRole('row').filter({hasText:'reader@example.org'}).getByRole('button',{name:'Open',exact:true}).click();
  await page.getByRole('button',{name:'View Inbox'}).click();
  await page.getByRole('button',{name:'Weekly report'}).click();
  await expect(page.locator('.mail-body')).toHaveText(raw);
  await expect(page.locator('.mail-body img')).toHaveCount(0);
  await page.getByRole('button',{name:'Next page'}).click();
  await expect(page.getByText('No matching mail.')).toBeVisible();
  await page.getByRole('button',{name:'View Junk Mail'}).click();
  await page.getByLabel('Search mail').fill('weekly');
  await expect(page.getByRole('button',{name:'Search',exact:true})).toBeEnabled();
  await page.getByRole('button',{name:'Search',exact:true}).click();
  await expect.poll(()=>calls.at(-1)).toMatchObject({folder:'junk',query:'weekly'});
});

test('Email-only import sends no credentials, reports duplicates and never marks a mailbox live', async ({page,context,request})=>{
  const admin=random(), marker=random(), address='import-list@example.org';
  await db.query(adminSession,[sha(admin)]);
  await context.addCookies([{name:'sig_admin',value:admin,url:host,httpOnly:true}]);
  const rows=[{row:1,email:address}];
  expect((await request.post('/api/admin/mailbox.list-import',{headers,data:{rows,transport:'graph'}})).status()).toBe(403);
  expect((await context.request.post('/api/admin/mailbox.list-import',{headers,data:{transport:'graph',rows:[{...rows[0],refresh_token:marker}]}})).status()).toBe(400);
  await page.goto('/xt');
  await page.getByRole('button',{name:'EN',exact:true}).click();
  await page.getByRole('button',{name:'Import Email',exact:true}).click();
  await page.getByRole('button',{name:'Email addresses only',exact:true}).click();
  await page.getByLabel('Paste mailbox list').fill(`${address}|${marker}|${marker}|ignored|backup@example.org\nnot-an-email\n${address}|${marker}`);
  await page.getByRole('button',{name:'Preview list',exact:true}).click();
  await expect(page.getByText('1 valid · 1 invalid · 1 duplicates (estimated)',{exact:true})).toBeVisible();
  const req=page.waitForRequest(r=>r.url().endsWith('/api/admin/mailbox.list-import')&&r.method()==='POST');
  await page.getByRole('button',{name:'Save email list',exact:true}).click();
  expect((await req).postDataJSON()).toEqual({rows:[...rows,{row:2},{row:3,email:address}],transport:'graph'});
  await expect(page.getByRole('cell',{name:'REAUTH REQUIRED',exact:true})).toBeVisible();
  await expect(page.getByText(/#2.*INVALID FORMAT/)).toBeVisible();
  await expect(page.getByText(/#3.*DUPLICATE/)).toBeVisible();
  const dbRow=(await db.query('SELECT status,graph_token,imap_token,import_token FROM mailboxes WHERE email=$1',[address])).rows[0];
  expect(dbRow).toEqual({status:'pending',graph_token:null,imap_token:null,import_token:null});
  expect(JSON.stringify((await db.query('SELECT * FROM audit')).rows)).not.toContain(marker);
});


test('auto import uses IMAP after Graph rejects the grant and rechecks without overwriting a verified connection', async ({request})=>{
  const admin=random(), refresh=random(), clientId='c05a6caa-2783-4bad-8ad8-1a433a16fcac';
  const dbRow=async()=>(await db.query<Mailbox & {status:string}>('SELECT * FROM mailboxes')).rows[0];
  const address='auto@example.org';
  await db.query(adminSession,[sha(admin)]);
  const options={headers:{...headers,cookie:`sig_admin=${admin}`},data:{data:`${address}|${refresh}|${clientId}`,authorized:true}};
  const imported=await request.post('/api/admin/mailbox.import',options);
  expect(imported.status()).toBe(202);
  const pending=await dbRow();
  expect(pending).toMatchObject({transport:'graph',auto_transport:true,status:'checking'});
  const renew=async()=>({access_token:random(),refresh_token:refresh,expires_in:3600,expiresAt:Date.now()+3600000});
  const calls:string[]=[];
  await checkMailbox(pending,{
    renew:async(value,kind,client)=>{
      expect(value).toBe(refresh);expect(client.id).toBe(clientId);calls.push(kind);
      if(kind==='graph') throw new OAuthFailure('reauth','grant_rejected');
      return renew();
    },
    graph:async()=>{throw new Error('unexpected Graph read');},
    imap:async(email)=>{expect(email).toBe(address);},
  });
  const live=await dbRow();
  expect(calls).toEqual(['graph','imap']);
  expect(live).toMatchObject({id:pending.id,transport:'imap',status:'connected',graph_token:null,import_token:null});
  expect(live.consent_version).not.toBe(pending.consent_version);
  expect(unseal(live.imap_token!,`${live.id}:imap`)).toMatchObject({refresh_token:refresh});
  expect((await (await request.post('/api/admin/mailbox.import',options)).json()).rows[0].error).toBe('duplicate');
  const dbClient=await db.connect();
  try {
    await recordFailure(dbClient,live,new OAuthFailure('expired','read_unauthorized'),false);
  } finally {dbClient.release();}
  const queued=await dbRow();
  expect(queued).toMatchObject({transport:'imap',status:'checking',imap_token:live.imap_token});
  await checkMailbox(queued,{renew,imap:async()=>{throw new OAuthFailure('expired','imap_auth_rejected');},graph:async()=> 'subject'});
  expect(await dbRow()).toMatchObject({transport:'graph',status:'connected',imap_token:null,graph_subject:'subject'});
});

test('Portal code endpoint enforces auth/origin/availability and UI auto-fetches and auto-waits for 4-digit codes', async ({ page, context, request }) => {
  const id = await mailbox();
  const admin = await adminHeaders();
  const issue = await request.post('/api/admin/portal.issue', { headers: admin, data: { id } });
  const { secret, key_id } = await issue.json();

  expect((await request.post('/api/portal/code', { headers, data: {} })).status()).toBe(403);
  expect((await request.post('/api/portal/code', { headers: { origin: 'https://unrelated.example' }, data: {} })).status()).toBe(403);

  await db.query("UPDATE mailboxes SET status='sync_error', check_reason='grant_expired' WHERE id=$1", [id]);
  expect((await context.request.post('/api/activate', { headers, data: { email: mailboxEmail, key: secret } })).ok()).toBe(true);
  const unavailable = await context.request.post('/api/portal/code', { headers, data: {} });
  expect(unavailable.status()).toBe(503);
  expect(await unavailable.json()).toEqual({ error: 'mailbox_unavailable' });

  const firstTime = new Date();
  const secondTime = new Date(firstTime.getTime() + 10_000);
  let calls = 0;
  let mode: 'initial_wait' | 'new_code_wait' = 'initial_wait';

  await page.route('**/api/portal/code', async (route) => {
    calls++;
    const base = {
      checked_at: new Date().toISOString(),
      access_expires_at: new Date(firstTime.getTime() + 86_400_000).toISOString(),
      remaining_logins: 2,
      resets_at: null,
    };
    if (mode === 'initial_wait') {
      if (calls < 2) {
        await route.fulfill({ json: { ...base, status: 'not_found', code: null, received_at: null, expires_at: null } });
        return;
      }
      await route.fulfill({
        json: {
          ...base,
          status: 'found',
          code: '0428',
          received_at: firstTime.toISOString(),
          expires_at: new Date(firstTime.getTime() + 15 * 60_000).toISOString(),
        },
      });
      return;
    }
    // In 'new_code_wait', return the old code once, then a newer code on the next automatic poll.
    if (calls < 4) {
      await route.fulfill({
        json: {
          ...base,
          status: 'found',
          code: '0428',
          received_at: firstTime.toISOString(),
          expires_at: new Date(firstTime.getTime() + 15 * 60_000).toISOString(),
        },
      });
      return;
    }
    await route.fulfill({
      json: {
        ...base,
        status: 'found',
        code: '7391',
        received_at: secondTime.toISOString(),
        expires_at: new Date(secondTime.getTime() + 15 * 60_000).toISOString(),
      },
    });
  });

  // 1) Opens portal with active session: automatically waits without pressing any button, then pops 0428 on screen.
  await page.goto('/');
  await expect(page.locator('a[href="/admin"], a[href="/xt"]')).toHaveCount(0);
  expect((await request.get('/admin')).status()).toBe(404);
  await page.getByRole('button', { name: 'EN', exact: true }).click();
  await expect(page.getByTestId('netflix-waiting')).toContainText('Waiting for email from Netflix…');
  await expect(page.getByTestId('netflix-code')).toHaveText('0428', { timeout: 10_000 });
  await expect(page.getByTestId('netflix-waiting')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Copy code' })).toBeVisible();

  // 2) Pressing "Wait for new code" ignores the old 0428 timestamp and automatically updates when 7391 arrives.
  mode = 'new_code_wait';
  await page.getByRole('button', { name: 'Wait for new code' }).click();
  await expect(page.getByTestId('netflix-waiting')).toBeVisible();
  await expect(page.getByTestId('netflix-code')).toHaveText('7391', { timeout: 10_000 });
  await expect(page.getByTestId('netflix-waiting')).toHaveCount(0);

  // 3) Revoking KEY clears the displayed code and signs out.
  expect((await request.post('/api/admin/portal.revoke', { headers: admin, data: { id, keyId: key_id } })).ok()).toBe(true);
  await expect(page.getByTestId('netflix-code')).toHaveCount(0, { timeout: 8000 });
  await expect(page.getByText('Your access expired or was revoked.')).toBeVisible({ timeout: 8000 });
});
