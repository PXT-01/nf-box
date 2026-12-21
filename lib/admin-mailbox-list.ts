import { invalid, transaction } from './core';
import { listEmail, maxListRows } from './mailbox-list';

export async function importMailboxList(body:Record<string,unknown>) {
  if (Object.keys(body).some(k=>k!=='rows'&&k!=='transport') || !Array.isArray(body.rows) || !body.rows.length || body.rows.length>maxListRows || (body.transport!=='graph'&&body.transport!=='imap')) throw invalid();
  const transport=body.transport;
  const list=body.rows.map((item,i)=>{
    if (!item || typeof item!=='object' || Array.isArray(item) || Object.keys(item).some(k=>k!=='row'&&k!=='email') || item.row!==i+1) throw invalid();
    return {row:i+1,email:listEmail(item.email)};
  });
  return transaction(async c=>{
    const rows=[];
    const sorted=[...list].sort((a,b)=>a.email.localeCompare(b.email)||a.row-b.row);
    for(const row of sorted) {
      if(!row.email) {rows.push({row:row.row,status:'INVALID FORMAT'});continue;}
      const result=await c.query(`INSERT INTO mailboxes(email,transport,status,imported_at) VALUES($1,$2,'pending',now()) ON CONFLICT(email) DO NOTHING RETURNING id`,[row.email,transport]);
      if(!result.rowCount) {rows.push({...row,status:'DUPLICATE'});continue;}
      await c.query("INSERT INTO audit(event,actor,target) VALUES('mailbox.list_import','admin',$1)",[result.rows[0].id]);
      rows.push({...row,status:'REAUTH REQUIRED'});
    }
    return {rows:rows.sort((a,b)=>a.row-b.row)};
  });
}
