// Shared by the admin browser and the server. Only normalized OAuth grants leave the browser.
import { appId, tenantId } from './oauth-clients';
import { listEmail, maxListBytes, maxListRows } from './mailbox-list';
import type { Transport } from './mailbox-credentials';

export type ImportTransport = Transport | 'auto';
export type ImportGrant = { email:string } & (
  { transport:ImportTransport; client_id:string; refresh_token:string; tenant_id?:string; access_token?:never } |
  { transport:Transport; client_id?:never; access_token:string; refresh_token?:never; tenant_id?:never }
);
type ImportError = 'invalid_record'|'missing_application'|'invalid_tenant'|'duplicate';
export type ImportRow = {row:number} & (
  {grant:ImportGrant; email?:never; error?:never} |
  {grant?:never; email?:string; error:ImportError}
);
const errors = new Set<unknown>(['invalid_record','missing_application','invalid_tenant','duplicate']);
export const browserImportItems = (text:unknown, transport:ImportTransport = 'auto') => parseImport(text,transport).map(r=>r.grant ?? {error:r.error,email:r.email});
const fields = new Set(['email','transport','client_id','tenant_id','refresh_token','access_token','password','recovery_email',
  'token_type','expires_in','expires_at','ext_expires_in','scope','id_token']);
// Refresh grants are opaque form values. A bearer additionally has to fit into one HTTP header.
const token = (value:unknown, bearer = false) => {
  if (typeof value !== 'string') return '';
  return !value.trim() || /[\x00-\x1f\x7f]/.test(value) || (bearer && /[^\x21-\x7e]/.test(value)) ? '' : value;
};
const missing = (s:unknown) => s === undefined || s === null || s === '';

function delimited(text:string, separator:string, recover = true):(string[]|null)[] {
  const rows: (string[] | null)[] = [];
  let row:string[] = [], field = '', quoted = false, closed = false, invalid = false, recordStart = 0;
  const endField = () => { row.push(field); field=''; closed=false; };
  const push = (record:string[]|null) => { rows.push(record); if (rows.length > maxListRows+1) throw new Error('invalid'); };
  const endRow = () => { endField(); if (invalid || row.some(Boolean)) push(invalid ? null : row); row=[]; invalid=false; };
  for (let i=0; i<text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch !== '"') field += ch;
      else if (text[i+1] === '"') { field += '"'; i++; }
      else { quoted=false; closed=true; }
    } else if (ch === separator) endField();
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i+1] === '\n') i++; endRow(); recordStart=i+1; }
    else if (ch === '"' && !field.trim() && !closed) { field=''; quoted=true; }
    else if (ch === '"' || (closed && !/\s/.test(ch))) {
      if (recover) {
        // After malformed quoting, retry from the next physical line rather than dropping valid rows it swallowed.
        const breaks = text.slice(recordStart,i).match(/\r\n|\r|\n/);
        if (breaks?.index !== undefined) {
          push(null);row=[];field='';closed=false;invalid=false;
          recordStart += breaks.index+breaks[0].length;
          i=recordStart-1;
          continue;
        }
      }
      invalid=true;
    }
    else if (!closed) field += ch;
  }
  if (recover && (quoted || invalid) && /[\r\n]/.test(text.slice(recordStart))) {
    // An unclosed quote can consume the rest of the file. Keep good records, then recover physical rows.
    return rows.concat(text.slice(recordStart).split(/\r\n|\r|\n/).filter(line=>line.trim()).map(line=>delimited(line,separator,false)[0] ?? null));
  }
  invalid ||= quoted;
  endRow();
  return rows;
}

function positional(v:string[]) {
  const [email, a, b, c] = v;
  if (v.length === 2) return {email,access_token:a};
  if (v.length === 3) {
    const first = !!appId(a), second = !!appId(b);
    if (!first && !second) return {email,client_id:b,refresh_token:a};
    return first && second ? null : {email,client_id:first ? a : b,refresh_token:first ? b : a};
  }
  if (v.length === 5) return {email,refresh_token:b,client_id:c};
  if (v.length !== 4) return null;
  const asTenant = !!appId(b), asPassword = !!appId(c);
  if (asTenant && asPassword) return null;
  if (asTenant && ['auto','graph','imap'].includes(a.trim().toLowerCase())) return {email,transport:a,client_id:b,refresh_token:c};
  if (asTenant) return {email,tenant_id:a,client_id:b,refresh_token:c};
  return {email,refresh_token:b,client_id:c};
}

export function validateImportRows(items:unknown, browser = false, defaultTransport:ImportTransport = 'auto'):ImportRow[] {
  if (!Array.isArray(items) || !items.length || items.length > maxListRows) throw new Error('invalid');
  const seen = new Set<string>();
  return items.map((value,i):ImportRow => {
    const row = i+1;
    if (!value || typeof value !== 'object' || Array.isArray(value)) return {row,error:'invalid_record'};
    const r = value as Record<string,unknown>;
    const email = listEmail(r.email);
    // Browser-reported invalid rows are informational and can never queue credentials.
    if (browser && errors.has(r.error) && Object.keys(r).every(k=>k==='email' || k==='error')) {
      return {row,error:r.error as ImportError,...(email ? {email} : {})};
    }
    const transport = missing(r.transport) ? defaultTransport : typeof r.transport === 'string' && r.transport.trim().toLowerCase();
    if (!email || (transport !== 'auto' && transport !== 'graph' && transport !== 'imap') || Object.keys(r).some(k=>!fields.has(k)) ||
      (!missing(r.token_type) && (typeof r.token_type !== 'string' || r.token_type.toLowerCase() !== 'bearer'))) return {row,error:'invalid_record'};
    const client_id = appId(r.client_id);
    const tenant_id = tenantId(r.tenant_id);
    if (!missing(r.client_id) && !client_id) return {row,email,error:'missing_application'};
    if (!missing(r.tenant_id) && !tenant_id) return {row,email,error:'invalid_tenant'};
    const access = token(r.access_token,true), refresh = token(r.refresh_token);
    let grant:ImportGrant;
    if (!missing(r.refresh_token)) {
      if (!refresh) return {row,email,error:'invalid_record'};
      if (!client_id) return {row,email,error:'missing_application'};
      grant = {email,transport,client_id,refresh_token:refresh,...(tenant_id ? {tenant_id} : {})};
    } else if (access) {
      // The selected resource validates access tokens; input metadata is not an identity binding.
      grant = {email,transport:transport === 'auto' ? 'graph' : transport,access_token:access};
    } else return {row,error:'invalid_record'};
    if (seen.has(email)) return {row,error:'duplicate'};
    seen.add(email);
    return {row,grant};
  });
}

export function parseImport(text:unknown, transport:ImportTransport = 'auto'):ImportRow[] {
  if (typeof text !== 'string' || new TextEncoder().encode(text).length > maxListBytes || !text.trim()) throw new Error('invalid');
  const content = text.replace(/^\uFEFF/,'');
  if (/^[{\[]/.test(content.trimStart())) {
    let items:unknown;
    try { const value = JSON.parse(content); items = Array.isArray(value) ? value : [value]; }
    catch {
      if (content.trimStart().startsWith('[')) throw new Error('invalid');
      items = content.split(/\r\n|\r|\n/).filter(x=>x.trim()).map(x=>{try{return JSON.parse(x);}catch{return null;}});
    }
    return validateImportRows(items,false,transport);
  }
  const lines = content.split(/\r\n|\r|\n/);
  const layout = /^(?:"([^"\r\n]+)"|([^,|:\t\r\n]+))([,|:\t])/;
  const separator = lines.map(line=>{
    const m = line.match(layout);
    const first = (m?.[1] ?? m?.[2] ?? '').trim().toLowerCase();
    return listEmail(first) || fields.has(first) ? m?.[3] : undefined;
  }).find(Boolean) ?? ',';
  const rows = delimited(content,separator);
  const first = rows.findIndex(row=>row && (listEmail(row[0]) || row.some(x=>x.trim().toLowerCase()==='email')));
  const names = rows[first]?.map(x=>x.trim().toLowerCase());
  if (names?.includes('email') && !listEmail(names[0])) {
    const known = names.filter(x=>fields.has(x));
    if (new Set(known).size !== known.length) throw new Error('invalid');
    return validateImportRows([...rows.slice(0,first),...rows.slice(first+1).map(row=>row?.length === names.length ? Object.fromEntries(names.flatMap((name,i)=>fields.has(name) ? [[name,row[i]]] : [])) : null)],false,transport);
  }
  return validateImportRows(rows.map(row=>row ? positional(row) : null),false,transport);
}