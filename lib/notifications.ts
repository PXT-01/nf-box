import { importSPKI, jwtVerify } from 'jose';
import { db, email, uuid } from './core';
import { hasToken } from './mailbox-credentials';
import type { Header } from './mail-headers';
export { readHeaders, type Header } from './mail-headers';

export const audience = 'signal-portal:login-activity:v1';
// Legacy signed activity is the only customer-facing classification. Raw mail never enters its DTO.
export type Envelope = { to: string; from: string; received: Date; headers: Header[] };
export const reference = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9_:.@-]{1,160}$/.test(v);
export async function publicKey(pem: string) { return importSPKI(pem, 'EdDSA'); }
export function singleHeader(headers: Header[], name: string) {
  const matches = headers.filter(h => h.name.toLowerCase() === name.toLowerCase());
  return matches.length === 1 ? matches[0].value.trim() : '';
}
export async function classify(mail: Envelope, source: { id: string; sender: string; public_key: string }, now = Date.now()) {
  if (!email(mail.to) || email(mail.from) !== source.sender || !Number.isFinite(+mail.received) || +mail.received > now + 30000 || +mail.received < now - 3600000) return null;
  const signed = singleHeader(mail.headers, 'X-Signal-Event');
  if (!/^[\w-]+\.[\w-]+\.[\w-]+$/.test(signed) || signed.length > 4096) return null;
  try {
    const { payload: p } = await jwtVerify(signed, await publicKey(source.public_key), {
      algorithms: ['EdDSA'], audience, issuer: source.id, clockTolerance: 5, currentDate: new Date(now), requiredClaims: ['jti','iat','exp']
    });
    const allowed = new Set(['jti','iat','exp','aud','iss','kind','recipient','account','profile']);
    if (Object.keys(p).some(k => !allowed.has(k)) || p.kind !== 'login_activity' || p.recipient !== mail.to || !uuid(p.jti) || !reference(p.account) || !reference(p.profile)
      || !Number.isSafeInteger(p.iat) || !Number.isSafeInteger(p.exp) || p.exp! <= p.iat! || p.exp! - p.iat! > 3600 || p.exp! * 1000 <= now
      || p.iat! * 1000 > now + 5000 || p.iat! * 1000 > +mail.received + 30000) return null;
    return { event: p.jti, account: p.account, profile: p.profile, expires: new Date(p.exp! * 1000) };
  } catch { return null; }
}
export async function ingest(mailbox: string, mail: Envelope, generation: string, executor:Pick<typeof db,'query'>=db) {
  const sources = await executor.query('SELECT id,sender,public_key FROM sources WHERE enabled AND sender=$1', [email(mail.from)]);
  for (const source of sources.rows) {
    const event = await classify(mail, source);
    if (!event) continue;
    const result = await executor.query(`INSERT INTO notifications(profile_id,event_id,received_at,signed_until)
    SELECT p.id,$6,least($7,now()),$8 FROM profiles p JOIN mailboxes m ON m.id=p.mailbox_id
    JOIN sources s ON s.id=p.source_id JOIN customers c ON c.id=p.customer_id
    WHERE m.id=$1 AND m.email=$2 AND s.id=$3 AND p.account_ref=$4 AND p.profile_ref=$5
    AND p.enabled AND m.enabled AND s.enabled AND c.enabled AND s.public_key=$9
    AND m.status='connected' AND ${hasToken('m')} AND m.consent_version=$10
    AND $8>now() FOR SHARE OF m ON CONFLICT(profile_id,event_id) DO NOTHING`,
    [mailbox, mail.to, source.id, event.account, event.profile, event.event, mail.received, event.expires, source.public_key, generation]);
    return Boolean(result.rowCount);
  }
  return false;
}
export async function snapshot(sessionDigest: string) {
  const result = await db.query(`SELECT m.email, least(k.expires_at,s.expires_at) AS access_expires_at, now() AS server_time, w.window_seconds,
     coalesce((SELECT json_agg(item ORDER BY item.received_at DESC, item.id DESC) FROM
       (SELECT n.id,n.received_at,least(n.signed_until,n.received_at+w.window_seconds*interval '1 second',k.expires_at,s.expires_at) AS expires_at
       FROM notifications n WHERE n.profile_id=p.id AND n.signed_until>now()
       AND n.received_at>now()-w.window_seconds*interval '1 second' ORDER BY n.received_at DESC,n.id DESC LIMIT 30) item),'[]'::json) AS notices
     FROM sessions s JOIN access_keys k ON k.id=s.key_id JOIN profiles p ON p.id=k.profile_id
     JOIN customers c ON c.id=p.customer_id JOIN mailboxes m ON m.id=p.mailbox_id JOIN sources x ON x.id=p.source_id
     CROSS JOIN settings w WHERE s.digest=$1 AND s.role='customer' AND s.customer_id=c.id AND s.expires_at>now()
     AND k.expires_at>now() AND k.state='active' AND p.enabled AND c.enabled AND c.identity IS NOT NULL AND m.enabled AND x.enabled
     AND m.status='connected' AND ${hasToken('m')}`, [sessionDigest]);
  return result.rows[0];
}
