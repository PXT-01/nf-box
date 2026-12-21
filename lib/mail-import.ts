import { invalid, seal, transaction } from './core';
import { OAuthFailure } from './oauth-clients';
import { configuredOAuthClient } from './admin-oauth-apps';
import { parseImport, validateImportRows, type ImportRow } from './oauth-import-format';
import { maxListBytes } from './mailbox-list';
export const importBytes = maxListBytes;

export async function queueImport(body: Record<string,unknown>) {
  if (body.authorized !== true || (Object.hasOwn(body,'items') === Object.hasOwn(body,'data'))) throw invalid();
  let records:ImportRow[];
  try {
    // Revalidate canonical browser input; keep raw data compatibility for existing API callers.
    records = Object.hasOwn(body,'items') ? validateImportRows(body.items,true) : parseImport(body.data);
  } catch { throw invalid(); }
  return transaction(async c => {
    const rows = [];
    const clientErrors = new Map<string,string>();
    // Admin changes take the exclusive variant; a batch uses one consistent configuration.
    await c.query('SELECT pg_advisory_xact_lock_shared(120408147)');
    for (const id of [...new Set(records.flatMap(r=>r.grant?.client_id ? [r.grant.client_id] : []))].sort()) {
      try { await configuredOAuthClient(id,c); }
      catch (err) {
        if (!(err instanceof OAuthFailure)) throw err;
        clientErrors.set(id,err.reason);
      }
    }
    for (const item of [...records].sort((a,b)=>(a.grant?.email ?? '').localeCompare(b.grant?.email ?? ''))) {
      if (!item.grant) { rows.push(item); continue; }
      const grant = item.grant;
      const error = grant.client_id && clientErrors.get(grant.client_id);
      if (error) {
        rows.push({row:item.row,email:grant.email,status:'CONFIG',error});
        continue;
      }
      const automatic = grant.transport === 'auto';
      const transport = grant.transport === 'imap' ? 'imap' : 'graph';
      const inserted = await c.query(`INSERT INTO mailboxes(email,transport,status,imported_at,check_requested,import_token,oauth_client_id,auto_transport)
        VALUES($1,$2,'checking',now(),true,$3,$4,$5) ON CONFLICT(email) DO UPDATE SET transport=EXCLUDED.transport,
        status='checking',imported_at=now(),checked_at=NULL,last_sync=NULL,check_requested=true,check_reason=NULL,retry_at=NULL,
        import_token=EXCLUDED.import_token,oauth_client_id=EXCLUDED.oauth_client_id,auto_transport=EXCLUDED.auto_transport,consent_version=gen_random_uuid()
        WHERE mailboxes.enabled AND mailboxes.graph_token IS NULL AND mailboxes.imap_token IS NULL AND (
          (mailboxes.status IN ('expired','pending','disconnected','awaiting_imap') AND mailboxes.import_token IS NULL)
          OR (mailboxes.auto_transport AND mailboxes.status IN ('reauth','permission_denied','config_error') AND NOT mailboxes.check_requested)
        ) AND (mailboxes.transport=EXCLUDED.transport OR EXCLUDED.auto_transport OR mailboxes.auto_transport)
        RETURNING id`, [grant.email,transport,seal({...grant,transport},`import:${grant.email}:${transport}`),grant.client_id ?? null,automatic]);
      if (!inserted.rowCount) { rows.push({row:item.row,error:'duplicate'}); continue; }
      await c.query("INSERT INTO audit(event,actor,target) VALUES('mailbox.import','admin',$1)",[inserted.rows[0].id]);
      rows.push({row:item.row,email:grant.email,status:'CHECKING'});
    }
    return {rows:rows.sort((a,b)=>a.row-b.row)};
  });
}
