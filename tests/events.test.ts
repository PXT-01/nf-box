import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { SignJWT, exportSPKI, generateKeyPair } from 'jose';
import { audience, classify, readHeaders } from '../lib/notifications';
import { random, seal, unseal } from '../lib/core';

const sourceId = randomUUID(), recipient = 'inbox@example.org', sender = 'events@example.org';
test('trusted profile event passes; other purposes, OTP, spoofing and expired events fail closed', async () => {
  const { privateKey, publicKey } = await generateKeyPair('EdDSA');
  const source = { id: sourceId, sender, public_key: await exportSPKI(publicKey) };
  const now = Date.now(), secs = Math.floor(now / 1000);
  const payload = { kind: 'login_activity', recipient, account: 'account-1', profile: 'profile-1' };
  const sign = (patch: object = {}, exp = secs + 60, iat = secs, key = privateKey) => new SignJWT({ ...payload, ...patch }).setProtectedHeader({ alg: 'EdDSA' }).setIssuer(sourceId).setAudience(audience).setJti(randomUUID()).setIssuedAt(iat).setExpirationTime(exp).sign(key);
  const mail = (jws: string) => ({ to: recipient, from: sender, received: new Date(now), headers: [{ name: 'X-Signal-Event', value: jws }] });
  const jws = await sign();
  assert.equal((await classify(mail(jws), source, now))?.profile, 'profile-1');
  assert.equal(await classify({ ...mail(jws), from: 'spoof@example.org' }, source, now), null);
  assert.equal(await classify({ ...mail(jws), to: 'different@example.org' }, source, now), null);
  assert.equal(await classify(mail(await sign({ profile: '*' })), source, now), null);
  assert.equal(await classify(mail(await sign({ otp: '000839' })), source, now), null);
  assert.equal(await classify(mail('000839'), source, now), null);
  assert.equal(await classify(mail(await sign({}, secs - 1, secs - 60)), source, now), null);
  const other = await generateKeyPair('EdDSA');
  assert.equal(await classify(mail(await sign({}, secs + 60, secs, other.privateKey)), source, now), null);
  for (const kind of ['login_otp','password_reset','password_change','email_change','identity_verification','account_recovery','security_change','billing','unrelated']) assert.equal(await classify(mail(await sign({ kind }),), source, now), null, kind);
  assert.equal(await classify({ ...mail(jws), headers: readHeaders(`X-Signal-Event: ${jws}\r\nX-Signal-Event: ${jws}\r\n`) }, source, now), null);
});
test('stored token envelope is authenticated and bound to its context', () => {
  process.env.TOKEN_KEY = random();
  const secured = seal({ token: 'fixture' }, 'box:imap');
  assert.deepEqual(unseal(secured, 'box:imap'), { token: 'fixture' });
  assert.throws(() => unseal(secured, 'box:graph'));
  assert.equal(secured.includes('fixture'), false);
});
