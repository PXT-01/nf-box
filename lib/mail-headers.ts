export type Header = {name:string; value:string};
export function readHeaders(raw:string):Header[] {
  if (raw.length>32000) return [];
  return raw.replace(/\r?\n[\t ]+/g,'').split(/\r?\n/).flatMap(line=>{
    const i=line.indexOf(':');
    return i>0 ? [{name:line.slice(0,i),value:line.slice(i+1).trim()}] : [];
  });
}
