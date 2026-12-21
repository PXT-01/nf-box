// Shared by the browser and server; no credential field leaves the browser in list mode.
export const maxListBytes = 512 * 1024;
export const maxListRows = 50;
export type ListFormat = 'auto' | 'pipe' | 'colon' | 'tab' | 'csv' | 'json';
export type ListRow = { row:number; email?:string };
export function listEmail(value: unknown) {
  if (typeof value !== 'string') return '';
  const s = value.trim().toLowerCase();
  return s.length <= 254 && /^[a-z0-9.!#$%&'*+/=?^_`{}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(s) ? s : '';
}
// Consume CSV records, retaining only the declared email column. Quoted line breaks are valid CSV.
function csvEmails(text:string): unknown[] {
  const records: string[][] = [];
  let row: string[] = [], field = '', quoted = false, closed = false;
  const endField = () => { row.push(field); field=''; closed=false; };
  const endRow = () => { endField(); if(row.some(v=>v.trim())) records.push(row); row=[]; };
  for(let i=0;i<text.length;i++) {
    const ch=text[i];
    if(quoted) {
      if(ch!=='"') field+=ch;
      else if(text[i+1]==='"') {field+='"';i++;}
      else {quoted=false;closed=true;}
    } else if(ch===',') endField();
    else if(ch==='\r'||ch==='\n') {if(ch==='\r'&&text[i+1]==='\n') i++;endRow();}
    else if(ch==='"'&&!field.trim()&&!closed) {field='';quoted=true;}
    else if(ch==='"'||(closed&&!/\s/.test(ch))) throw new Error('invalid_list_csv');
    else field+=ch;
  }
  if(quoted) throw new Error('invalid_list_csv');
  endRow();
  const first=records[0]?.map(x=>x.trim().toLowerCase()) ?? [];
  const index=first.indexOf('email');
  return index<0 ? records.map(r=>r[0]) : records.slice(1).map(r=>r[index]);
}
function jsonEmails(text:string):unknown[] {
  const extract=(value:unknown)=>value && typeof value==='object' && !Array.isArray(value) && Object.hasOwn(value,'email') ? (value as Record<string,unknown>).email : value;
  try { const value=JSON.parse(text); return (Array.isArray(value)?value:[value]).map(extract); }
  catch {
    if(text.startsWith('[')) throw new Error('invalid_list_json');
    return text.split(/\r\n|\r|\n/).filter(x=>x.trim()).map(line=>{try{return extract(JSON.parse(line));}catch{return undefined;}});
  }
}
export function parseMailboxList(source:string, format:ListFormat='auto'):ListRow[] {
  if(new TextEncoder().encode(source).length>maxListBytes) throw new Error('list_too_large');
  const text=source.replace(/^\uFEFF/,'').trim();
  if(!text) throw new Error('list_empty');
  const first=text.split(/\r\n|\r|\n/,1)[0];
  const detected=format!=='auto' ? format : /^[\[{]/.test(text) ? 'json' : (first.startsWith('"') || (/^[^|:\t\r\n]+,/.test(first) && !/^[^,]*[|:\t]/.test(first))) ? 'csv' : 'auto';
  const separator=detected==='pipe' ? '|' : detected==='colon' ? ':' : detected==='tab' ? '\t' : /[|:\t,]/;
  const values=detected==='json' ? jsonEmails(text) : detected==='csv' ? csvEmails(text) : text.split(/\r\n|\r|\n/).filter(x=>x.trim()).map(x=>x.split(separator,1)[0]);
  const fields=values[0]==='email' ? values.slice(1) : values;
  if(!fields.length || fields.length>maxListRows) throw new Error(fields.length?'list_too_many':'list_empty');
  return fields.map((value,i)=>{const email=listEmail(value);return email?{row:i+1,email}:{row:i+1};});
}
