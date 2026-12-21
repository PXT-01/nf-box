'use client';
import { useEffect, useRef, useState } from 'react';
import { api, type Translate } from '../ui';
import type { MailDetail, MailFolder, MailPage } from '../../lib/mailbox-credentials';

export default function MailViewer({id,address,folder,t,date,close,errorLabel}:{id:string;address:string;folder:MailFolder;t:Translate;date:(x:unknown)=>string;close:()=>void;errorLabel:(code:unknown,t:Translate)=>string}) {
  const [page,setPage]=useState<MailPage>(), [message,setMessage]=useState<MailDetail>(), [query,setQuery]=useState(''), [activeQuery,setActiveQuery]=useState('');
  const [history,setHistory]=useState<(string|undefined)[]>([undefined]), [busy,setBusy]=useState(false), [error,setError]=useState<unknown>();
  const serial=useRef(0);
  async function load(nextQuery:string, stack:(string|undefined)[]) {
    const seq=++serial.current;
    setBusy(true);setError(undefined);setMessage(undefined);
    try {
      const response:MailPage=await api('admin/mailbox.read',{id,folder,query:nextQuery,cursor:stack.at(-1)});
      if (seq===serial.current) {setPage(response);setActiveQuery(nextQuery);setHistory(stack);}
    } catch(e) { if (seq===serial.current) setError(e); }
    finally { if (seq===serial.current) setBusy(false); }
  }
  useEffect(()=>{void load('',[undefined]);return ()=>{serial.current++;};},[]);
  async function read(msg:string) {
    const seq=++serial.current;
    setBusy(true);setError(undefined);setMessage(undefined);
    try {
      const response=await api('admin/mailbox.read',{id,folder,message:msg});
      if (seq===serial.current) setMessage(response.message);
    } catch(e) { if (seq===serial.current) setError(e); }
    finally { if (seq===serial.current) setBusy(false); }
  }
  return <section className="mail-import" aria-label={folder==='inbox'?'Inbox':'Junk Mail'}>
    <div className="row-actions"><h3>{address} · {folder==='inbox'?'Inbox':'Junk Mail'}</h3><button className="secondary" onClick={close}>{t('Đóng hộp thư','Close mailbox')}</button></div>
    <form className="row-actions" onSubmit={e=>{e.preventDefault();void load(query.trim(),[undefined]);}}>
      <input className="mail-control" aria-label={t('Tìm trong thư','Search mail')} value={query} onChange={e=>setQuery(e.target.value)} maxLength={150}/>
      <button className="secondary" disabled={busy}>{t('Tìm','Search')}</button><button type="button" className="secondary" disabled={busy} onClick={()=>void load(activeQuery,[undefined])}>{t('Tải thư mới','Reload mail')}</button>
    </form>
    {busy && <p role="status">{t('Đang đọc thư…','Reading mail…')}</p>}
    {Boolean(error) && <p role="alert" className="message error">{errorLabel(error instanceof Error ? error.message : null,t)}</p>}
    {message && <article className="message"><div className="row-actions"><h4>{message.subject || t('(Không có tiêu đề)','(No subject)')}</h4><button className="secondary" onClick={()=>setMessage(undefined)}>{t('Đóng thư','Close message')}</button></div>
      <p>{message.from} · {date(message.receivedAt)}</p>
      {message.bodyType==='unsupported' ? <p>{t('Thư không có phần nội dung văn bản hoặc HTML hiển thị được.','No displayable text or HTML body.')}</p> : <>
        {message.bodyType==='html' && <p className="muted">{t('Nguồn HTML được hiển thị dưới dạng chữ; không tải ảnh, liên kết hay mã từ thư.','HTML source is shown as text; no images, links or code are loaded.')}</p>}
        <pre className="mail-body">{message.body}</pre>
        {message.truncated && <p>{t('Nội dung vượt giới hạn xem; chỉ hiển thị phần đầu.','The body exceeds the preview limit; only the beginning is shown.')}</p>}
      </>}
    </article>}
    {page && <><div className="table-wrap"><table><thead><tr><th>{t('Tiêu đề','Subject')}</th><th>{t('Người gửi','Sender')}</th><th>{t('Thời gian nhận','Received')}</th></tr></thead><tbody>
      {page.messages.length===0 && <tr><td colSpan={3}>{t('Không có thư phù hợp.','No matching mail.')}</td></tr>}
      {page.messages.map(m=><tr key={m.id}><td><button className="secondary" disabled={busy} onClick={()=>void read(m.id)}>{m.subject || t('(Không có tiêu đề)','(No subject)')}</button></td><td>{m.from}</td><td>{date(m.receivedAt)}</td></tr>)}
    </tbody></table></div><div className="row-actions"><button className="secondary" disabled={busy || history.length<2} onClick={()=>void load(activeQuery,history.slice(0,-1))}>{t('Trang trước','Previous page')}</button><button className="secondary" disabled={busy || !page.next} onClick={()=>void load(activeQuery,[...history,page.next!])}>{t('Trang sau','Next page')}</button></div></>}
  </section>;
}
