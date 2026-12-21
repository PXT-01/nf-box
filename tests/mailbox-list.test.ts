import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseMailboxList } from '../lib/mailbox-list';

const address='box@example.org';
const expected=[{row:1,email:address}];
const token='fixture!*%$:_-opaque';
const pass='fixture-password';
const id='622d3048-1bb6-4eff-8fa2-2f35afb027bd';
const tenant='b2e5c0e1-3d72-4686-91c5-5e49cf4d979b';
test('all seven example structures extract only mailbox email, never authentication fields',()=>{
  for(const text of [`${address}|${pass}|${token}|${id}`,`${address}|${pass}|${token}|${id}|backup@example.org`,`${address}|${token}|${id}`,`${address}|${id}|${token}`,`${address}|${token}`,`${address}|${tenant}|${id}|${token}`,JSON.stringify({email:address,refresh_token:token,client_id:id})]) assert.deepEqual(parseMailboxList(text),expected);
});
test('quoted CSV, JSON array, manual delimiter, bad rows and payload size',()=>{
  assert.deepEqual(parseMailboxList(`"password","email","token"\r\n"abc\nxyz","${address}","${token},""quote"""`),expected);
  assert.deepEqual(parseMailboxList(JSON.stringify([{email:address,access_token:token}])),expected);
  assert.deepEqual(parseMailboxList(`${address}:${token}`,'colon'),expected);
  assert.deepEqual(parseMailboxList(`${address}\t${token}`,'tab'),expected);
  assert.deepEqual(parseMailboxList(`invalid\n${address}|${token}`),[{row:1},{row:2,email:address}]);
  assert.throws(()=>parseMailboxList(`${address}\n`.repeat(51)),/list_too_many/);
  assert.throws(()=>parseMailboxList(`${address}|${'x'.repeat(524288)}`),/list_too_large/);
});
