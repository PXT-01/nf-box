import './load-env';
import { checkMailbox, recordFailure } from '../lib/mail-check';
import { hasToken, mailboxLease, type Mailbox } from '../lib/mailbox-credentials';
import { useReader } from '../lib/mail-reader';
import { db, env, origin } from '../lib/core';
import { setTimeout as delay } from 'node:timers/promises';

type Box=Mailbox & {check_requested:boolean};
async function scan(requested:Box) {
  await mailboxLease(requested.id,async c=>{
    const box=(await c.query<Mailbox>(`SELECT * FROM mailboxes WHERE id=$1 AND consent_version=$2 AND enabled AND status='connected'`,[requested.id,requested.consent_version])).rows[0];
    if (!box) return;
    try {
      const ran=await useReader(c,box,async reader=>{
        await reader.probe();
        return true;
      });
      if (ran) await c.query(`UPDATE mailboxes SET last_sync=clock_timestamp() WHERE id=$1 AND enabled AND consent_version=$2`,[box.id,box.consent_version]);
    } catch(e) { await recordFailure(c,box,e,false); }
  });
}
async function main() {
  origin();env('DATABASE_URL');env('TOKEN_KEY');
  const lock=await db.connect();
  lock.on('error',()=>process.exit(1));
  if (!(await lock.query('SELECT pg_try_advisory_lock(120408145) AS acquired')).rows[0].acquired) throw new Error('Worker lock held');
  let stop=false;
  for (const signal of ['SIGTERM','SIGINT']) process.once(signal,()=>{stop=true;});
  try {
    while (!stop) {
      const boxes=(await db.query<Box>(`SELECT id,email,transport,graph_subject,oauth_client_id,graph_token,imap_token,import_token,consent_version,check_requested FROM mailboxes WHERE enabled
        AND (retry_at IS NULL OR retry_at<=clock_timestamp()) AND (import_token IS NOT NULL OR ${hasToken()})
        AND (check_requested OR status='connected') ORDER BY check_requested DESC,id`)).rows;
      let next=0;
      await Promise.all(Array.from({length:Math.min(boxes.length,4)},async()=>{
        while (!stop && next<boxes.length) {
          const box=boxes[next++];
          if (box.check_requested) await checkMailbox(box); else await scan(box);
        }
      }));
      for (const sql of ["DELETE FROM sessions WHERE expires_at<=now()", "DELETE FROM portal_sessions WHERE expires_at<=now()", "DELETE FROM portal_keys WHERE expires_at<now()-interval '1 day'", "DELETE FROM oauth_flows WHERE expires_at<=now()", "DELETE FROM notifications WHERE received_at<now()-interval '1 hour'", "DELETE FROM rate_limits WHERE bucket < floor(extract(epoch FROM now())/300)-2", "DELETE FROM audit WHERE at<now()-interval '90 days'"]) await db.query(sql);
      if (!stop) await delay(8000);
    }
  } finally { await lock.query('SELECT pg_advisory_unlock(120408145)');lock.release(); }
}
void main().then(()=>db.end()).catch(()=>{console.error('Worker stopped; check its configuration and database.');process.exit(1);});
