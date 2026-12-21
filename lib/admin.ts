import { db, email, invalid, random, sha, transaction, unseal, uuid } from './core';
import { portalRemainingLogins } from './portal';
import { hasToken } from './mailbox-credentials';

type RawPortalKey = { id: string; suffix: string | null; key_ciphertext: string | null; expires_at: string; remaining_logins: number };

function decryptPortalKey(row: RawPortalKey) {
  let key: string | null = null;
  if (typeof row.key_ciphertext === 'string' && row.key_ciphertext) {
    try {
      const value = unseal<string>(row.key_ciphertext, `portal-key:${row.id}`);
      if (typeof value === 'string' && /^NF[0-9]{8}$/.test(value)) key = value;
    } catch {
      key = null;
    }
  }
  return {
    id: row.id,
    key,
    suffix: row.suffix,
    expires_at: row.expires_at,
    remaining_logins: row.remaining_logins,
  };
}

export async function dashboard() {
  const [boxes, logs, counts] = await Promise.all([
    db.query(`SELECT m.id,m.email,m.transport,m.status,m.last_sync,m.imported_at,m.checked_at,m.check_reason,m.enabled,m.portal_status,
      (m.import_token IS NOT NULL OR ${hasToken('m')}) AS can_check,
      COALESCE((SELECT json_agg(json_build_object(
        'id',k.id,'suffix',k.suffix,'key_ciphertext',k.key_ciphertext,'expires_at',k.expires_at,'remaining_logins',${portalRemainingLogins}
      ) ORDER BY k.expires_at DESC,k.id) FROM portal_keys k WHERE k.mailbox_id=m.id AND k.expires_at>now()),'[]'::json) AS portal_keys
      FROM mailboxes m
      WHERE m.enabled ORDER BY m.email LIMIT 500`),
    db.query('SELECT at,event,actor,target FROM audit ORDER BY id DESC LIMIT 80'),
    db.query(`SELECT (SELECT count(*)::int FROM mailboxes WHERE enabled AND status='connected') AS connected,
      (SELECT count(*)::int FROM portal_keys k JOIN mailboxes m ON m.id=k.mailbox_id WHERE m.enabled AND k.expires_at>now()) AS active,
      (SELECT count(*)::int FROM audit WHERE event='security.rate_limit' AND at>now()-interval '1 day') AS alerts,
      (SELECT count(*)::int FROM audit WHERE event='portal.key.accepted' AND at>now()-interval '1 day') AS activations`),
  ]);
  const decryptedBoxes = boxes.rows.map((box) => ({
    ...box,
    portal_keys: Array.isArray(box.portal_keys) ? box.portal_keys.map(decryptPortalKey) : [],
  }));
  return { boxes: decryptedBoxes, audit: logs.rows, counts: counts.rows[0] };
}
export async function mutateAdmin(action: string, body: Record<string, unknown>) {
  const id = body.id, address = email(body.email);
  return transaction(async c => {
    let result;
    let secret: string | undefined;
    if (action === 'mailbox.create' && address && ['graph','imap'].includes(String(body.transport))) {
      result = await c.query('INSERT INTO mailboxes(email,transport) VALUES($1,$2) RETURNING id', [address, body.transport]);
    } else if (action === 'mailbox.invite' && uuid(id) && ['graph','imap'].includes(String(body.transport))) {
      const invite = random();
      const purpose = body.transport;
      result = await c.query(`INSERT INTO oauth_flows(digest,mailbox_id,purpose,expires_at,consent_version) SELECT $2,id,$3,now()+interval '20 minutes',consent_version FROM mailboxes
        WHERE id=$1 AND enabled AND transport=$3 RETURNING mailbox_id AS id`, [id, sha(invite), purpose]);
      secret = `/connect#${purpose}:${invite}`;
    } else if (action === 'mailbox.check' && uuid(id)) {
      result = await c.query(`UPDATE mailboxes SET status='checking',check_requested=true,check_reason=NULL,retry_at=NULL,consent_version=gen_random_uuid() WHERE id=$1 AND enabled
        AND (NOT check_requested OR (status='sync_error' AND check_reason IS DISTINCT FROM 'microsoft_throttled'))
        AND (import_token IS NOT NULL OR ${hasToken()}) RETURNING id`, [id]);
    } else if (['mailbox.disconnect','mailbox.delete'].includes(action) && uuid(id)) {
      await c.query('SELECT id FROM mailboxes WHERE id=$1 FOR UPDATE', [id]);
      await c.query('DELETE FROM portal_keys WHERE mailbox_id=$1', [id]);
      await c.query('DELETE FROM oauth_flows WHERE mailbox_id=$1', [id]);
      await c.query('DELETE FROM notifications WHERE profile_id IN (SELECT id FROM profiles WHERE mailbox_id=$1)', [id]);
      await c.query('DELETE FROM sessions WHERE key_id IN (SELECT k.id FROM access_keys k JOIN profiles p ON p.id=k.profile_id WHERE p.mailbox_id=$1)', [id]);
      if (action === 'mailbox.delete') {
        await c.query('DELETE FROM access_keys WHERE profile_id IN (SELECT id FROM profiles WHERE mailbox_id=$1)', [id]);
        await c.query('DELETE FROM profiles WHERE mailbox_id=$1', [id]);
        result = await c.query('DELETE FROM mailboxes WHERE id=$1 RETURNING id', [id]);
      } else {
        result = await c.query("UPDATE mailboxes SET graph_token=NULL,imap_token=NULL,import_token=NULL,check_requested=false,status='disconnected',last_sync=NULL,consent_version=gen_random_uuid() WHERE id=$1 AND enabled RETURNING id", [id]);
      }
    } else throw invalid();
    if (!result.rows[0]) throw invalid();
    await c.query('INSERT INTO audit(event,actor,target) VALUES($1,$2,$3)', [action, 'admin', result.rows[0].id]);
    return { id: result.rows[0].id, secret };
  });
}

