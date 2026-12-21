import { randomInt, randomUUID } from 'node:crypto';
import { audit, cookie, db, denied, fingerprint, HttpError, invalid, json, opaque, random, seal, setCookie, sha, transaction, uuid } from './core';
import { recordFailure } from './mail-check';
import { useReader } from './mail-reader';
import { mailboxLease, type Mailbox } from './mailbox-credentials';
import { findLatestNetflixSignInCode, type ExtractedSignInCode } from './netflix-code';
import { OAuthFailure } from './oauth-clients';
import { normalizePortalKey, PORTAL_KEY_LIMIT, PORTAL_KEY_DAYS, PORTAL_LOGIN_LIMIT, PORTAL_WINDOW_MINUTES, type PortalStatus } from './portal-policy';

const COOKIE = 'sig_portal';
const windowEnd = `k.window_started_at + interval '${PORTAL_WINDOW_MINUTES} minutes'`;
const newWindow = `(k.window_started_at IS NULL OR ${windowEnd}<=statement_timestamp())`;
export const portalRemainingLogins = `CASE WHEN ${newWindow} THEN ${PORTAL_LOGIN_LIMIT} ELSE k.remaining_logins END`;
const portalResetTime = `CASE WHEN ${newWindow} THEN NULL ELSE ${windowEnd} END`;
type SessionRow = { access_expires_at: Date; remaining_logins: number; resets_at: Date|null };

async function getPortalSession(sessionDigest: string) {
  const result = await db.query<SessionRow & {status:PortalStatus}>(`
    SELECT m.portal_status AS status, LEAST(k.expires_at,s.expires_at) AS access_expires_at,
      ${portalRemainingLogins} AS remaining_logins, ${portalResetTime} AS resets_at
    FROM portal_sessions s
    JOIN portal_keys k ON k.digest=s.key_digest JOIN mailboxes m ON m.id=k.mailbox_id
    WHERE s.digest=$1 AND m.enabled AND k.expires_at>now() AND s.expires_at>now()`, [sessionDigest]);
  return result.rows[0];
}

export async function activatePortal(req: Request, address: string, rawKey: unknown) {
  const key = normalizePortalKey(rawKey);
  if (!address || !key) throw denied();

  const oldSession = cookie(req, COOKIE);
  const token = random();
  const sessionDigest = sha(token);
  const digest = fingerprint(key);
  const snapshot = await transaction(async (c) => {
    const match = await c.query<{mailbox_id:string; status:PortalStatus; expires_at:Date}>(`
      SELECT k.mailbox_id, m.portal_status AS status, k.expires_at
      FROM portal_keys k JOIN mailboxes m ON m.id=k.mailbox_id
      WHERE k.digest=$1 AND m.email=$2 AND m.enabled AND k.expires_at>clock_timestamp()
      FOR UPDATE OF k`, [digest, address]);
    const mailbox = match.rows[0];
    if (!mailbox) return;

    const counters = await c.query<SessionRow>(`
      UPDATE portal_keys k SET
        remaining_logins=(${portalRemainingLogins})-1,
        window_started_at=CASE WHEN ${newWindow} THEN statement_timestamp() ELSE k.window_started_at END
      WHERE k.digest=$1 AND k.expires_at>clock_timestamp()
        AND (${portalRemainingLogins})>0
      RETURNING k.expires_at AS access_expires_at,k.remaining_logins,${windowEnd} AS resets_at`, [digest]);
    const quota = counters.rows[0];
    if (!quota) {
      if (+mailbox.expires_at <= Date.now()) throw denied();
      throw new HttpError(429,'portal_logins_exhausted');
    }

    if (opaque(oldSession)) await c.query('DELETE FROM portal_sessions WHERE digest=$1', [sha(oldSession)]);
    await c.query('INSERT INTO portal_sessions (digest,key_digest,expires_at) VALUES ($1,$2,$3)',
      [sessionDigest, digest, quota.access_expires_at]);
    await c.query("INSERT INTO audit(event,target) VALUES('portal.key.accepted',$1)", [mailbox.mailbox_id]);
    return {status: mailbox.status, ...quota};
  });
  if (!snapshot) throw denied();

  const res = json(snapshot);
  const seconds = Math.max(1, Math.ceil((+snapshot.access_expires_at-Date.now())/1000));
  setCookie(res, COOKIE, token, seconds);
  return res;
}

export async function portalSession(req: Request) {
  const token = cookie(req, COOKIE);
  if (!opaque(token)) throw denied();
  const session = await getPortalSession(sha(token));
  if (!session) throw denied();
  return json(session);
}

const NON_FATAL_CODE_REASONS = new Set(['mailbox_not_found', 'imap_junk_unavailable', 'imap_folder_changed']);
const CODE_CACHE_TTL_MS = 2500;

type ThrottleFn = (subject: string, max: number, name: string) => Promise<void>;
type CachedCode = { value: ExtractedSignInCode | null; at: number };

const codeCache = new Map<string, CachedCode>();
const codeInFlight = new Map<string, Promise<ExtractedSignInCode | null>>();
const auditedCodes = new Map<string, string>();

function pruneCodeCache(now: number) {
  if (codeCache.size <= 200) return;
  for (const [k, entry] of codeCache) {
    if (now - entry.at > CODE_CACHE_TTL_MS * 4) codeCache.delete(k);
  }
}

async function readMailboxCode(mailboxId: string, consentVersion: string): Promise<ExtractedSignInCode | null> {
  const cacheKey = `${mailboxId}:${consentVersion}`;
  const now = Date.now();
  const cached = codeCache.get(cacheKey);
  if (cached && now - cached.at <= CODE_CACHE_TTL_MS) return cached.value;

  const existing = codeInFlight.get(cacheKey);
  if (existing) return existing;

  const task = (async () => {
    const leased = await mailboxLease(mailboxId, async (c) => {
      const box = (await c.query<Mailbox & { status: string; check_reason: string | null; retry_at: Date | null }>(
        'SELECT * FROM mailboxes WHERE id=$1 AND enabled',
        [mailboxId],
      )).rows[0];
      if (!box || box.status !== 'connected') throw new HttpError(503, 'mailbox_unavailable');
      if (box.retry_at && +box.retry_at > Date.now()) throw new HttpError(503, 'mailbox_unavailable');

      try {
        const found = await useReader(c, box, (reader) => findLatestNetflixSignInCode(reader));
        const valid = found && /^[0-9]{4}$/.test(found.code) ? found : null;
        pruneCodeCache(Date.now());
        codeCache.set(`${box.id}:${box.consent_version}`, { value: valid, at: Date.now() });
        return { ok: true as const, value: valid };
      } catch (e) {
        const nonFatal = e instanceof OAuthFailure && NON_FATAL_CODE_REASONS.has(e.reason);
        if (!nonFatal) await recordFailure(c, box, e, false);
        if (e instanceof OAuthFailure && e.reason === 'microsoft_throttled') throw new HttpError(429, 'limited');
        throw new HttpError(503, 'mailbox_unavailable');
      }
    });
    if (!leased) throw new HttpError(409, 'mailbox_busy');
    return leased.value;
  })();

  codeInFlight.set(cacheKey, task);
  try {
    return await task;
  } finally {
    codeInFlight.delete(cacheKey);
  }
}

export async function portalCode(req: Request, throttle: ThrottleFn) {
  const token = cookie(req, COOKIE);
  if (!opaque(token)) throw denied();
  const sessionDigest = sha(token);

  const initial = await db.query<{ mailbox_id: string; consent_version: string; status: string; retry_at: Date | null }>(`
    SELECT k.mailbox_id, m.consent_version, m.status, m.retry_at
    FROM portal_sessions s
    JOIN portal_keys k ON k.digest=s.key_digest
    JOIN mailboxes m ON m.id=k.mailbox_id
    WHERE s.digest=$1 AND m.enabled AND k.expires_at>now() AND s.expires_at>now()`, [sessionDigest]);
  const target = initial.rows[0];
  if (!target) throw denied();

  await throttle(`portal:code:session:${sessionDigest}`, 45, 'portal.code');
  await throttle(`portal:code:mailbox:${target.mailbox_id}`, 90, 'portal.code');

  if (target.status !== 'connected' || (target.retry_at && +target.retry_at > Date.now())) {
    throw new HttpError(503, 'mailbox_unavailable');
  }

  const validCode = await readMailboxCode(target.mailbox_id, target.consent_version);

  const authorized = (await db.query<SessionRow>(`
    SELECT LEAST(k.expires_at,s.expires_at) AS access_expires_at,
      ${portalRemainingLogins} AS remaining_logins, ${portalResetTime} AS resets_at
    FROM portal_sessions s
    JOIN portal_keys k ON k.digest=s.key_digest
    JOIN mailboxes m ON m.id=k.mailbox_id
    WHERE s.digest=$1 AND m.id=$2 AND m.enabled AND m.consent_version=$3
      AND m.status='connected' AND k.expires_at>now() AND s.expires_at>now()`,
    [sessionDigest, target.mailbox_id, target.consent_version],
  )).rows[0];
  if (!authorized) throw denied();

  if (validCode) {
    const marker = sha(`${validCode.code}:${validCode.receivedAt}`);
    if (auditedCodes.get(target.mailbox_id) !== marker) {
      if (auditedCodes.size > 500) auditedCodes.clear();
      auditedCodes.set(target.mailbox_id, marker);
      await audit('portal.code.found', null, target.mailbox_id);
    }
  }

  const checked_at = new Date().toISOString();
  return json(
    validCode
      ? {
          status: 'found' as const,
          code: validCode.code,
          received_at: validCode.receivedAt,
          expires_at: validCode.expiresAt,
          checked_at,
          access_expires_at: authorized.access_expires_at,
          remaining_logins: authorized.remaining_logins,
          resets_at: authorized.resets_at,
        }
      : {
          status: 'not_found' as const,
          code: null,
          received_at: null,
          expires_at: null,
          checked_at,
          access_expires_at: authorized.access_expires_at,
          remaining_logins: authorized.remaining_logins,
          resets_at: authorized.resets_at,
        },
  );
}

export async function portalLogout(req: Request) {
  const token = cookie(req, COOKIE);
  if (opaque(token)) await db.query('DELETE FROM portal_sessions WHERE digest=$1', [sha(token)]);
  const res = json({ ok: true });
  setCookie(res, COOKIE, '', 0);
  return res;
}

export async function mutatePortal(action: string, body: Record<string, unknown>) {
  const id = body.id;
  if (!uuid(id)) throw invalid();

  if (action === 'portal.status' && (body.status === 'pending' || body.status === 'ready')) {
    return transaction(async (c) => {
      const result = await c.query('UPDATE mailboxes SET portal_status=$2 WHERE id=$1 AND enabled RETURNING id', [id, body.status]);
      if (!result.rowCount) throw invalid();
      await c.query("INSERT INTO audit(event,actor,target) VALUES('portal.status','admin',$1)", [id]);
      return { id };
    });
  }

  if (action === 'portal.revoke' && uuid(body.keyId)) {
    await transaction(async (c) => {
      await c.query('SELECT id FROM mailboxes WHERE id=$1 FOR UPDATE', [id]);
      const result = await c.query('DELETE FROM portal_keys WHERE mailbox_id=$1 AND id=$2', [id, body.keyId]);
      if (!result.rowCount) throw invalid();
      await c.query("INSERT INTO audit(event,actor,target) VALUES('portal.revoke','admin',$1)", [id]);
    });
    return { id };
  }

  if (action !== 'portal.issue') throw invalid();

  let requested = 1;
  if (body.fill === true) {
    requested = PORTAL_KEY_LIMIT;
  } else if (body.count !== undefined) {
    if (typeof body.count !== 'number' || !Number.isInteger(body.count) || body.count < 1 || body.count > PORTAL_KEY_LIMIT) {
      throw invalid();
    }
    requested = body.count;
  }

  return transaction(async (c) => {
    const mailbox = await c.query('SELECT id FROM mailboxes WHERE id=$1 AND enabled FOR UPDATE', [id]);
    if (!mailbox.rowCount) throw invalid();
    const active = await c.query<{count:number}>('SELECT count(*)::int AS count FROM portal_keys WHERE mailbox_id=$1 AND expires_at>clock_timestamp()', [id]);
    const remaining = PORTAL_KEY_LIMIT - active.rows[0].count;
    if (remaining <= 0) throw new HttpError(409, 'portal_key_limit');

    const toCreate = Math.min(requested, remaining);
    const created: { secret: string; key_id: string; expires_at: Date }[] = [];

    for (let i = 0; i < toCreate; i++) {
      let inserted: { id: string; expires_at: Date } | undefined;
      let secret = '';
      for (let attempt = 0; attempt < 5; attempt++) {
        const keyId = randomUUID();
        secret = `NF${String(randomInt(100_000_000)).padStart(8, '0')}`;
        const result = await c.query<{id:string; expires_at:Date}>(`
          INSERT INTO portal_keys (id,mailbox_id,digest,suffix,key_ciphertext,expires_at)
          VALUES ($1,$2,$3,$4,$5,clock_timestamp()+$6*interval '1 day')
          ON CONFLICT (digest) DO NOTHING RETURNING id, expires_at`,
          [keyId, id, fingerprint(secret), secret.slice(-4), seal(secret, `portal-key:${keyId}`), PORTAL_KEY_DAYS]);
        if (result.rows[0]) {
          inserted = result.rows[0];
          break;
        }
      }
      if (!inserted) throw new HttpError(503, 'unavailable');
      created.push({ secret, key_id: inserted.id, expires_at: inserted.expires_at });
    }

    await c.query("INSERT INTO audit(event,actor,target) VALUES('portal.issue','admin',$1)", [id]);
    const first = created[0];
    return { id, secret: first.secret, key_id: first.key_id, expires_at: first.expires_at, keys: created };
  });
}
