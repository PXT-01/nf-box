'use client';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { api, errorText, type Translate } from '../ui';
import { parseMailboxList, maxListBytes, type ListFormat, type ListRow } from '../../lib/mailbox-list';
import { browserImportItems, type ImportGrant, type ImportTransport } from '../../lib/oauth-import-format';
import { PORTAL_KEY_LIMIT, PORTAL_KEY_DAYS, PORTAL_LOGIN_LIMIT, PORTAL_WINDOW_MINUTES, type PortalKeyInfo } from '../../lib/portal-policy';
import MailViewer from './mail-viewer';
export type MailboxRow = {
  id: string; email: string; status: string; transport: 'graph' | 'imap';
  portal_status: 'ready' | 'pending'; portal_keys: PortalKeyInfo[];
  imported_at: string | null; checked_at: string | null; last_sync: string | null;
  check_reason: string | null; can_check: boolean;
};
export type MailboxActionResponse = { secret?: string; key_id?: string; expires_at?: string };
type Result = {row:number; email?:string; status?:string; error?:string};
const states: Record<string,string> = {connected:'LIVE',sync_error:'FAIL',config_error:'CONFIG',checking:'CHECKING',expired:'EXPIRED',reauth:'FAIL',permission_denied:'PERMISSION DENIED',internal_error:'FAIL',pending:'REAUTH REQUIRED',awaiting_imap:'REAUTH REQUIRED',disconnected:'REAUTH REQUIRED'};
function reason(code: unknown,t: Translate) {
  const messages:Record<string,[string,string]> = {
    duplicate:['Email đã tồn tại','Email already exists'], invalid_record:['Dòng dữ liệu không hợp lệ','Invalid record'],
    missing_application:['Thiếu hoặc sai định dạng Client ID','Missing or malformed client ID'], application_not_allowed:['Chưa xác nhận Client ID này trong PXT; chưa gửi yêu cầu tới Microsoft','Client ID is not allowlisted; no request was sent to Microsoft'],
    application_disabled:['Ứng dụng OAuth đang bị tắt trong Admin','The OAuth application is disabled in Admin'],
    invalid_application:['Cấu hình của Client ID này không hợp lệ','Invalid setup for this client ID'], invalid_registry:['Danh sách ứng dụng OAuth không phải JSON hợp lệ','Invalid OAuth application registry'],
    missing_client_secret:['Confidential Client này thiếu Client Secret','This confidential client is missing its client secret'],
    client_auth_rejected:['Microsoft từ chối cấu hình xác thực của ứng dụng','Microsoft rejected application authentication'], grant_rejected:['Microsoft từ chối grant cho ứng dụng này; kiểm tra Client ID và quyền đã cấp','Microsoft rejected the grant for this app; check the client ID and consent'],
    grant_expired:['Grant đã hết hạn hoặc bị thu hồi','The grant expired or was revoked'], consent_required:['Microsoft yêu cầu bổ sung quyền hoặc cấp quyền lại','Microsoft requires additional or renewed consent'],
    interaction_required:['Microsoft yêu cầu chủ hộp thư xác thực lại','Microsoft requires the mailbox owner to authenticate again'],
    application_binding_mismatch:['Grant không khớp với cấu hình hộp thư đã lưu','The grant does not match the stored mailbox binding'],
    legacy_client_unknown:['Hộp thư cũ chưa lưu Client ID; cấu hình MS_LEGACY_CLIENT_ID đúng ứng dụng gốc','Legacy mailbox has no stored client ID; set MS_LEGACY_CLIENT_ID to the original app'],
    missing_refresh_grant:['Không có refresh token cho phương thức này','No refresh grant is available for this transport'],
    imap_auth_rejected:['IMAP từ chối xác thực; kiểm tra quyền IMAP và cấu hình hộp thư','IMAP authentication rejected; check permissions and mailbox settings'],
    mailbox_mismatch:['Tài khoản Microsoft không khớp với hộp thư đã nhập','Microsoft account does not match the imported mailbox'],
    read_unauthorized:['Microsoft từ chối access token khi đọc hộp thư','Microsoft rejected the access token during the read check'],
    invalid_tenant:['Tenant ID hoặc tên miền tenant không hợp lệ','Invalid tenant ID or tenant domain'], tenant_not_found:['Microsoft không tìm thấy tenant đã cấu hình','Microsoft could not find the configured tenant'],
    access_expired:['Access token đã hết hạn và không có refresh token','The access token expired and no refresh token is available'],
    graph_response_invalid:['Microsoft Graph trả dữ liệu hộp thư không đúng định dạng','Microsoft Graph returned an invalid mailbox response'],
    graph_body_unavailable:['Graph không cấp nội dung thư; cần quyền delegated Mail.Read','Graph did not provide the body; delegated Mail.Read is required'],
    graph_empty_unverified:['Inbox và Junk trống; chưa thể xác minh quyền đọc nội dung của access token độc lập. Thêm một thư thử và kiểm tra lại.','Inbox and Junk are empty; body permission cannot be verified for this bearer. Add a test message and recheck.'],
    internal_mail_error:['Lỗi nội bộ khi xử lý hộp thư; không phải phản hồi từ Microsoft','Internal mailbox processing error; not a Microsoft response'],
    microsoft_token_invalid:['Điểm cấp token Microsoft trả dữ liệu không hợp lệ','Microsoft returned an invalid token response'],
    imap_read_failed:['Không đọc được hộp thư qua IMAP; kiểm tra dịch vụ và thử lại','Could not read via IMAP; check the service and retry'],
    imap_junk_unavailable:['Máy chủ IMAP không công bố thư mục Junk','The IMAP server did not advertise a Junk folder'],
    imap_folder_changed:['Thư mục IMAP đã thay đổi; tải lại danh sách','The IMAP folder changed; reload the list'],
    mailbox_not_live:['Hãy kiểm tra hộp thư và chờ trạng thái LIVE','Check this mailbox and wait for LIVE'],
    mailbox_busy:['Hộp thư đang đồng bộ; vui lòng thử lại','Mailbox is syncing; please retry'],
    mail_cursor_invalid:['Trang đã hết hạn; tải lại danh sách thư','Page expired; reload messages'],
    denied:['Phiên quản trị hoặc quyền hộp thư không còn hiệu lực','Admin session or mailbox authorization is no longer valid'],
    read_forbidden:['Ứng dụng chưa có quyền đọc hộp thư','The app is not allowed to read the mailbox'],
    mailbox_not_found:['Microsoft không tìm thấy hộp thư hoặc thư khi kiểm tra','Microsoft could not find the mailbox or message during the check'],
    mailbox_read_failed:['Microsoft báo lỗi khi thử đọc hộp thư','Microsoft returned an error during the read check'],
    microsoft_throttled:['Microsoft giới hạn yêu cầu; thử lại sau','Microsoft throttled the request; retry later'],
    microsoft_unreachable:['Không kết nối được với Microsoft hoặc hết thời gian chờ','Microsoft was unreachable or timed out'],
    microsoft_token_error:['Điểm cấp token Microsoft trả lỗi','Microsoft token endpoint returned an error'],
    connection_failed:['Không thể hoàn tất kiểm tra kết nối','Could not complete the connection check']
  };
  return t(...(messages[String(code)] ?? messages.connection_failed));
}
export default function Mailboxes({ rows,t,date,apply,refresh,busy,actionError }: {
  rows:MailboxRow[];
  t:Translate;
  date:(value:unknown)=>string;
  apply:(action:string,args:Record<string,unknown>)=>Promise<MailboxActionResponse|undefined>;
  refresh:()=>Promise<void>;
  busy:boolean;
  actionError:unknown;
}) {
  const [open,setOpen] = useState(false), [search,setSearch] = useState(''), [filter,setFilter] = useState('');
  const [result,setResult] = useState<Result[]>([]), [err,setErr] = useState<unknown>(), [sending,setSending] = useState(false);
  const secret = useRef<HTMLTextAreaElement>(null);
  // Only failed grants needed for inline retry stay in this component's memory, never browser storage.
  const pending = useRef(new Map<number,ImportGrant>());
  const approved = useRef(new Set<string>());
  const [appToApprove,setAppToApprove] = useState('');
  const [appMode,setAppMode] = useState<'public'|'confidential'|''>('');
  const [inventory,setInventory] = useState(false);
  const [format,setFormat] = useState<ListFormat>('auto');
  const [transport,setTransport] = useState<'graph'|'imap'>('graph');
  const [importTransport,setImportTransport] = useState<ImportTransport>('auto');
  const [selectedId,setSelectedId] = useState<string>();
  const selected = rows.find(row => row.id === selectedId);
  const [folder,setFolder] = useState<'inbox'|'junk'>();
  const [issued,setIssued] = useState<{id:string; value:string; expires?:string; keyId?:string}>();
  const [copied,setCopied] = useState('');
  const [copyError,setCopyError] = useState<unknown>();
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const element = dialog.current;
    if (selectedId && element && !element.open) element.showModal();
  }, [selectedId]);
  const [preview,setPreview] = useState<ListRow[]>();
  const [feedback,setFeedback] = useState('');
  const [duplicates,setDuplicates] = useState(0);
  const validCount = (preview?.filter(r=>r.email).length ?? 0)-duplicates;
  function clearRetry() { pending.current.clear();approved.current.clear();setAppToApprove('');setAppMode(''); }
  function resetImport() { if(secret.current) secret.current.value=''; clearRetry();setPreview(undefined);setFeedback('');setResult([]);setErr(undefined);setDuplicates(0); }
  const pendingRows = [...pending.current.entries()].filter(([,grant])=>grant.client_id===appToApprove);
  async function approveAndRetry(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (sending || !appToApprove || !pendingRows.length || (!appMode && !approved.current.has(appToApprove))) return;
    const form=e.currentTarget, fields=new FormData(form);
    const input=form.elements.namedItem('clientSecret');
    if (input instanceof HTMLInputElement) input.value='';
    setSending(true);setErr(undefined);
    try {
      if (!approved.current.has(appToApprove)) {
        await api('admin/oauth-app.approve',{id:appToApprove,mode:appMode,confirmed:fields.get('confirmed')==='on',...(appMode==='confidential' ? {clientSecret:fields.get('clientSecret')} : {})});
        approved.current.add(appToApprove);
      }
      const response=await api('admin/mailbox.import',{authorized:true,items:pendingRows.map(([,grant])=>grant)});
      const retried=new Map<number,Result>();
      for (const item of response.rows as Result[]) {
        const original=pendingRows[item.row-1]?.[0];
        if (original===undefined) continue;
        pending.current.delete(original);
        retried.set(original,{...item,row:original});
      }
      setResult(prev=>prev.map(item=>retried.get(item.row) ?? item));
      setAppToApprove('');setAppMode('');
      await refresh();
    } catch(error) { setErr(error); }
    finally { setSending(false); }
  }
  function reviewList(data:string) {
    const sanitized=parseMailboxList(data,format);
    const known=new Set(rows.map(r=>String(r.email)));
    let count=0;
    for(const row of sanitized) if(row.email) {if(known.has(row.email)) count++;known.add(row.email);}
    setDuplicates(count);setPreview(sanitized);
  }
  function listError(err:unknown) {
    const code=err instanceof Error?err.message:'';
    const labels:Record<string,[string,string]> = {list_empty:['Chưa nhập danh sách email.','Enter an email list first.'],list_too_many:['Tối đa 50 dòng mỗi lần.','Up to 50 rows per batch.'],list_too_large:['Tệp vượt quá 512 KiB.','The file exceeds 512 KiB.'],invalid_list_csv:['CSV có dấu ngoặc kép không hợp lệ.','CSV has invalid quoting.'],invalid_list_json:['Mảng JSON không hợp lệ.','The JSON array is invalid.']};
    setFeedback(labels[code]?t(...labels[code]):errorText(err,t));
  }
  const list = rows.filter(r => String(r.email).includes(search.trim().toLowerCase()) && (!filter || states[String(r.status)] === filter));
  function openMailbox(id: string) {
    setFolder(undefined);
    setIssued(undefined);
    setCopied('');
    setCopyError(undefined);
    setSelectedId(id);
  }
  async function action(name: string, id: string, extra: Record<string,unknown> = {}) {
    const response = await apply(name, { id, ...extra });
    if (!response) return;
    if (name === 'mailbox.invite' && response.secret) {
      setCopied('');
      setCopyError(undefined);
      setIssued({id,value:new URL(response.secret, location.origin).href,expires:response.expires_at,keyId:response.key_id});
    }
    if (name === 'mailbox.disconnect') setIssued(undefined);
    if (name === 'mailbox.delete') dialog.current?.close();
  }
  async function copy(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(label);
      setCopyError(undefined);
    } catch (err) {
      setCopied('');
      setCopyError(err);
    }
  }
  const activeIssue = issued?.id === selectedId ? issued : undefined;
  return <>
    <div className="row-actions mailbox-toolbar"><button className="primary" aria-expanded={open} disabled={sending} onClick={() => {resetImport();setOpen(!open);}}>{t('Import Email','Import Email')}</button><label><span className="sr-only">{t('Tìm email','Find email')}</span><input className="mail-control" value={search} onChange={e => setSearch(e.target.value)} placeholder={t('Tìm địa chỉ email…','Find an email…')}/></label><select className="mail-control" aria-label={t('Lọc trạng thái','Filter status')} value={filter} onChange={e=>setFilter(e.target.value)}><option value="">{t('Tất cả trạng thái','All statuses')}</option>{['LIVE','FAIL','CONFIG','CHECKING','EXPIRED','PERMISSION DENIED','REAUTH REQUIRED'].map(s=><option key={s}>{s}</option>)}</select></div>
    {open && <div className="row-actions" aria-label={t('Kiểu nhập','Import mode')}><button className="secondary" aria-pressed={!inventory} disabled={sending} onClick={()=>{resetImport();setInventory(false);}}>OAuth2</button><button className="secondary" aria-pressed={inventory} disabled={sending} onClick={()=>{resetImport();setInventory(true);}}>{t('Chỉ nhập địa chỉ email','Email addresses only')}</button></div>}
    {open && inventory && <form className="mail-import" method="post" action="/api/admin/mailbox.list-import" onSubmit={e=>{
      e.preventDefault();if(sending)return;
      const data=secret.current?.value ?? '';
      if(secret.current) secret.current.value='';
      setFeedback('');setErr(undefined);setResult([]);
      if(!preview) {try {reviewList(data);}catch(error){listError(error);}return;}
      setSending(true);
      void api('admin/mailbox.list-import',{rows:preview,transport}).then(r=>{setResult(r.rows);setPreview(undefined);return refresh();}).catch(setErr).finally(()=>setSending(false));
    }}>
      <p className="muted">{t('Chỉ lấy địa chỉ email trong trình duyệt. Các trường mật khẩu, token và email khôi phục không được gửi hoặc lưu. Hộp thư cần được cấp quyền trước khi được kiểm tra.','Only email addresses are extracted in the browser. Passwords, tokens and recovery emails are not sent or stored. Mailboxes must be authorized before they can be checked.')}</p>
      <label>{t('Định dạng danh sách','List format')}<select className="mail-control" value={format} disabled={!!preview||sending} onChange={e=>setFormat(e.target.value as ListFormat)}>{(['auto','pipe','colon','tab','csv','json'] as const).map(x=><option key={x} value={x}>{({auto:t('Tự nhận diện','Automatic'),pipe:'|',colon:':',tab:'Tab',csv:'CSV',json:'JSON'})[x]}</option>)}</select></label>
      <label>{t('Phương thức sau khi cấp quyền','Transport after consent')}<select className="mail-control" value={transport} disabled={sending} onChange={e=>setTransport(e.target.value as 'graph'|'imap')}><option value="graph">Microsoft Graph</option><option value="imap">IMAP OAuth2</option></select></label>
      {!preview && <><label>{t('Chọn tệp danh sách','Choose list file')} <input type="file" accept=".txt,.csv,.json" onChange={e=>{const file=e.target.files?.[0];e.target.value='';resetImport();if(!file)return;if(file.size>maxListBytes){listError(new Error('list_too_large'));return;}void file.text().then(reviewList).catch(listError);}}/></label>
      <label>{t('Dán danh sách hộp thư','Paste mailbox list')}<textarea className="mail-control" rows={5} ref={secret} spellCheck={false} autoComplete="off" autoCapitalize="none" maxLength={maxListBytes}/></label></>}
      {preview && <p className="message" role="status">{t(`${validCount} hợp lệ · ${preview.filter(r=>!r.email).length} sai định dạng · ${duplicates} trùng (ước tính)`,`${validCount} valid · ${preview.filter(r=>!r.email).length} invalid · ${duplicates} duplicates (estimated)`)}</p>}
      {feedback && <p className="message error" role="alert">{feedback}</p>}
      <div className="row-actions"><button className="primary" disabled={sending}>{preview?t('Lưu danh sách email','Save email list'):t('Xem trước danh sách','Preview list')}</button>{preview && <button type="button" className="secondary" disabled={sending} onClick={resetImport}>{t('Đổi danh sách','Change list')}</button>}</div>
    </form>}
    {open && !inventory && <form className="mail-import" method="post" action="/api/admin/mailbox.import" onSubmit={e=>{
      e.preventDefault(); if (sending || !secret.current) return;
      const f=e.currentTarget, data=secret.current.value, authorized=new FormData(f).get('authorized')==='on';
      f.reset(); clearRetry();setResult([]);setErr(undefined);
      try {
        const items=browserImportItems(data,importTransport);
        setSending(true);
        void api('admin/mailbox.import',{items,authorized}).then(r=>{
          for (const row of r.rows as Result[]) {
            const grant=items[row.row-1];
            if (row.error==='application_not_allowed' && grant && 'client_id' in grant && grant.client_id) pending.current.set(row.row,grant);
          }
          setResult(r.rows);
          return refresh();
        }).catch(setErr).finally(()=>setSending(false));
      } catch(error) { setErr(error); }
    }}>
      <p className="muted">{t('TXT, CSV, JSON hoặc dán trực tiếp · tối đa 50 hộp thư / 512 KiB. Chỉ dùng token đã được cấp quyền. Trình duyệt loại bỏ mật khẩu và email khôi phục trước khi gửi.','TXT, CSV, JSON or paste · up to 50 mailboxes / 512 KiB. Use only authorized tokens. The browser strips passwords and recovery emails before sending.')}</p>
      <details><summary>{t('Định dạng hỗ trợ','Supported formats')}</summary><ul>{['email|refresh_token|client_id','email|client_id|refresh_token','email|tenant_id|client_id|refresh_token','email|access_token','email|password|refresh_token|client_id','email|password|refresh_token|client_id|recovery_email','email,transport,client_id,refresh_token'].map(example=><li key={example}><code>{example}</code></li>)}</ul><p>{t('JSON: mỗi object có email và access_token, hoặc email, client_id, refresh_token và tenant_id nếu cần. Tự động thử Graph và IMAP với refresh token. Access token độc lập dùng Graph mặc định và không tự làm mới.','JSON: each object contains email and access_token, or email, client_id, refresh_token and optionally tenant_id. Automatic checks Graph and IMAP using a refresh token. A standalone access token defaults to Graph and cannot be renewed.')}</p></details>
      <label>{t('Chọn tệp','Choose file')} <input type="file" accept=".txt,.csv,.json" onChange={e=>{const file=e.target.files?.[0]; if(!file) return; e.target.value='';setErr(undefined); if(file.size>524288){setErr(new Error('invalid'));return;} void file.text().then(s=>{if(secret.current)secret.current.value=s;}).catch(setErr);}}/></label>
      <label>{t('Giao thức mặc định khi dòng không chỉ rõ','Default transport when not specified in a row')}<select className="mail-control" value={importTransport} disabled={sending} onChange={e=>setImportTransport(e.target.value as ImportTransport)}><option value="auto">{t('Tự động (Graph / IMAP)','Automatic (Graph / IMAP)')}</option><option value="graph">Microsoft Graph</option><option value="imap">IMAP XOAUTH2</option></select></label>
      <label>{t('Dán dữ liệu OAuth2','Paste OAuth2 data')}<textarea className="mail-control" rows={5} ref={secret} required spellCheck={false} autoComplete="off" autoCapitalize="none" maxLength={524288}/></label>
      <label className="check"><input name="authorized" type="checkbox" required/> {t('Tôi xác nhận các hộp thư đã cấp quyền cho đúng ứng dụng Microsoft của hệ thống.','I confirm the mailboxes authorized this exact Microsoft application.')}</label>
      <button className="primary" disabled={sending}>{t('Import và kiểm tra','Import and validate')}</button>
    </form>}
    {err ? <p className="message error" role="alert">{errorText(err,t)}</p>:null}
    {result.length>0 && <ul className="message" role="status">{result.map(r=>{
      const clientId=pending.current.get(r.row)?.client_id;
      return <li key={r.row}>#{r.row} {r.email} — {r.status ?? (r.error==='duplicate' ? 'DUPLICATE' : 'INVALID FORMAT')}{r.error && ` · ${reason(r.error,t)}`}
        {clientId && <div className="row-actions"><button type="button" className="secondary" disabled={sending} onClick={()=>{setAppToApprove(clientId);setAppMode('');setErr(undefined);}}>{t('Xác nhận ứng dụng và thử lại','Approve application and retry')}</button></div>}
      </li>;
    })}</ul>}
    {open && !inventory && appToApprove && pendingRows.length>0 && <form key={appToApprove} className="mail-import" method="post" action="/api/admin/oauth-app.approve" onSubmit={approveAndRetry}>
      <p>{t('Client ID trong dữ liệu import','Client ID in the imported data')}: <code>{appToApprove}</code></p>
      <p className="muted">{t(`Sẽ kiểm tra lại ${pendingRows.length} dòng dùng Client ID này. Token chỉ giữ tạm trong trang khi chờ bạn xác nhận.`,`This retries ${pendingRows.length} rows using this client ID. Their tokens are held temporarily in this page while you confirm.`)}</p>
      {!approved.current.has(appToApprove) && <>
        <label>{t('Loại ứng dụng theo đăng ký Microsoft','Application type in Microsoft')}<select className="mail-control" required value={appMode} onChange={e=>setAppMode(e.target.value as typeof appMode)}><option value="" disabled>{t('Chọn…','Choose…')}</option><option value="public">Public Client</option><option value="confidential">Confidential Client</option></select></label>
        {appMode==='confidential' && <label>Client Secret<input className="mail-control" type="password" name="clientSecret" autoComplete="new-password" required/></label>}
        <label className="check"><input type="checkbox" name="confirmed" required/>{t('Tôi xác nhận mình được phép sử dụng ứng dụng Microsoft có Client ID trên.','I confirm I am authorized to use the Microsoft app with the client ID above.')}</label>
      </>}
      <div className="row-actions"><button className="primary" disabled={sending}>{approved.current.has(appToApprove) ? t('Thử lại','Retry') : t('Lưu ứng dụng và kiểm tra','Save application and check')}</button><button type="button" className="secondary" disabled={sending} onClick={()=>{for(const [row] of pendingRows)pending.current.delete(row);setAppToApprove('');setAppMode('');setErr(undefined);}}>{t('Hủy','Cancel')}</button></div>
    </form>}
    <div className="table-wrap mailbox-table-wrap">
      <table className="mailbox-table">
        <colgroup><col/><col className="mailbox-status-col"/><col className="mailbox-key-col"/><col className="mailbox-action-col"/></colgroup>
        <thead><tr><th>{t('Địa chỉ email','Mailbox')}</th><th>{t('Trạng thái','Status')}</th><th>KEY</th><th>{t('Thao tác','Actions')}</th></tr></thead>
        <tbody>
          {!list.length && <tr><td colSpan={4}>{t('Không tìm thấy hộp thư.','No mailboxes found.')}</td></tr>}
          {list.map(row => {
            const status = states[String(row.status)] ?? '—';
            const keyLabel = `${row.portal_keys.length}/${PORTAL_KEY_LIMIT}`;
            return <tr key={row.id}>
              <td><span className="mailbox-email" title={String(row.email)}>{row.email}</span></td>
              <td><span className={`mail-state ${String(row.status)}`} title={row.check_reason ? reason(row.check_reason,t) : status}>{status}</span></td>
              <td title={t('Số KEY còn hạn','Unexpired keys')}>{keyLabel}</td>
              <td><button className="secondary" onClick={()=>openMailbox(row.id)}>{t('Mở','Open')}</button></td>
            </tr>;
          })}
        </tbody>
      </table>
    </div>
    <dialog ref={dialog} className="mailbox-dialog" aria-labelledby="mailbox-dialog-title"
      onClose={()=>{setSelectedId(undefined);setIssued(undefined);setFolder(undefined);}}>
      {selected && <>
        <header className="mailbox-dialog-head">
          <h2 id="mailbox-dialog-title">{selected.email}</h2>
          <button className="secondary" onClick={()=>dialog.current?.close()}>{t('Đóng','Close')}</button>
        </header>
        <div className="mailbox-dialog-body">
          {Boolean(actionError) && <p className="message error" role="alert">{errorText(actionError,t)}</p>}
          <div className="row-actions">
            <button className="secondary" aria-pressed={!folder} onClick={()=>setFolder(undefined)}>{t('Quản lý KEY','Manage KEY')}</button>
            <button className="secondary" aria-pressed={folder==='inbox'} disabled={selected.status!=='connected'} onClick={()=>setFolder('inbox')}>{t('Xem Inbox','View Inbox')}</button>
            <button className="secondary" aria-pressed={folder==='junk'} disabled={selected.status!=='connected'} onClick={()=>setFolder('junk')}>{t('Xem Junk Mail','View Junk Mail')}</button>
          </div>
          {folder && selected.status==='connected' ? (
            <MailViewer key={`${selected.id}:${folder}`} id={selected.id} folder={folder} address={String(selected.email)} t={t} date={date} close={()=>setFolder(undefined)} errorLabel={reason}/>
          ) : <>
            <section className="mail-import" aria-label={t('Quản lý KEY khách hàng','Customer KEY management')}>
              <div className="row-actions">
                <span>{selected.portal_status==='ready' ? t('Đã sẵn sàng','Ready') : t('Đang xử lý','In progress')}</span>
                <button className="secondary" disabled={busy} onClick={()=>void action('portal.status',selected.id,{
                  status:selected.portal_status==='ready' ? 'pending' : 'ready',
                })}>{selected.portal_status==='ready' ? t('Đánh dấu đang xử lý','Mark in progress') : t('Đánh dấu sẵn sàng','Mark ready')}</button>
              </div>
              <div className="row-actions">
                <button className="primary" disabled={busy || selected.portal_keys.length>=PORTAL_KEY_LIMIT}
                  onClick={()=>void action('portal.issue',selected.id,{fill:true})}>
                  {selected.portal_keys.length === 0
                    ? t(`Tạo ${PORTAL_KEY_LIMIT} KEY`, `Create ${PORTAL_KEY_LIMIT} KEYs`)
                    : t(`Tạo đủ ${PORTAL_KEY_LIMIT} KEY`, `Fill to ${PORTAL_KEY_LIMIT} KEYs`)}
                </button>
                {selected.portal_keys.some(k => k.key) && (
                  <button className="secondary" disabled={busy} onClick={()=>void copy('all',
                    selected.portal_keys.filter(k => k.key).map(k => k.key!).join('\n')
                  )}>
                    {copied==='all' ? t('Đã sao chép tất cả', 'All KEYs copied') : t('Sao chép tất cả KEY', 'Copy all KEYs')}
                  </button>
                )}
                <span className="muted">{t(
                  `${selected.portal_keys.length}/${PORTAL_KEY_LIMIT} KEY còn hạn · ${PORTAL_KEY_DAYS} ngày · ${PORTAL_LOGIN_LIMIT} lượt đăng nhập mỗi ${PORTAL_WINDOW_MINUTES} phút`,
                  `${selected.portal_keys.length}/${PORTAL_KEY_LIMIT} unexpired keys · ${PORTAL_KEY_DAYS} days · ${PORTAL_LOGIN_LIMIT} sign-ins every ${PORTAL_WINDOW_MINUTES} minutes`,
                )}</span>
              </div>
              {selected.portal_keys.length>0 && <ul className="mail-key-list">
                {selected.portal_keys.map(key => {
                  const fullKey = key.key ?? null;
                  const keyDisplay = fullKey ?? (key.suffix ? `NF…${key.suffix}` : t('KEY cũ','Previous-format KEY'));
                  return <li key={key.id}>
                    <div className="mail-key-info">
                      <code className="mail-key-code" data-testid="admin-portal-key">{keyDisplay}</code>
                      <span>{t(`Còn ${key.remaining_logins} lượt`, `${key.remaining_logins} left`)}</span>
                      <time dateTime={key.expires_at} title={date(key.expires_at)}>{date(key.expires_at)}</time>
                    </div>
                    <div className="mail-key-actions">
                      {fullKey && <>
                        <button className="secondary" disabled={busy} onClick={()=>void copy(`key:${key.id}`, fullKey)}>
                          {copied===`key:${key.id}` ? t('Đã sao chép','Copied') : t('Sao chép','Copy')}
                        </button>
                        <button className="secondary" disabled={busy} onClick={()=>void copy(`details:${key.id}`, [
                          `${t('Cổng khách hàng','Customer portal')}: ${location.origin}/`,
                          `Email: ${selected.email}`,
                          `KEY: ${fullKey}`,
                          `${t('Hạn sử dụng','Expires')}: ${date(key.expires_at)}`,
                        ].join('\n'))}>
                          {copied===`details:${key.id}` ? t('Đã sao chép TT','Details copied') : t('Sao chép TT','Copy details')}
                        </button>
                      </>}
                      <button className="secondary" disabled={busy} onClick={()=>void action('portal.revoke',selected.id,{keyId:key.id})}>
                        {t('Thu hồi','Revoke')}
                      </button>
                    </div>
                  </li>;
                })}
              </ul>}
            </section>
            <details className="mailbox-details">
              <summary>{t('Kết nối hộp thư','Mailbox connection')}</summary>
              <dl>
                <dt>{t('Giao thức','Transport')}</dt><dd>{selected.transport==='imap' ? 'IMAP OAuth2' : 'Microsoft Graph'}</dd>
                <dt>{t('Trạng thái','Status')}</dt><dd>{states[String(selected.status)] ?? '—'}</dd>
                {Boolean(selected.check_reason) && <><dt>{t('Kết quả kiểm tra','Check result')}</dt><dd>{reason(selected.check_reason,t)}</dd></>}
                <dt>{t('Đã nhập','Imported')}</dt><dd>{date(selected.imported_at)}</dd>
                <dt>{t('Đã kiểm tra','Checked')}</dt><dd>{date(selected.checked_at)}</dd>
                <dt>{t('Đồng bộ','Synced')}</dt><dd>{date(selected.last_sync)}</dd>
              </dl>
              <div className="row-actions">
                {selected.can_check && <button className="secondary" disabled={busy || selected.status==='checking'} onClick={()=>void action('mailbox.check',selected.id)}>{selected.checked_at ? t('Kiểm tra lại','Recheck') : t('Kiểm tra kết nối','Check connection')}</button>}
                <button className="secondary" disabled={busy} onClick={()=>void action('mailbox.invite',selected.id,{transport:selected.transport})}>{selected.transport==='imap' ? t('Mời IMAP','Invite IMAP') : t('Mời Graph','Invite Graph')}</button>
                <button className="secondary" disabled={busy} onClick={()=>void action('mailbox.disconnect',selected.id)}>{t('Ngắt kết nối','Disconnect')}</button>
                <button className="secondary" disabled={busy} onClick={()=>{if(confirm(t('Xóa email và thu hồi tất cả KEY liên quan?','Remove this mailbox and revoke all related keys?'))) void action('mailbox.delete',selected.id);}}>{t('Xóa email','Delete mailbox')}</button>
              </div>
              {activeIssue && !activeIssue.expires && <div className="mail-credential">
                <label>{t('Liên kết cấp quyền Microsoft','Microsoft consent link')}<input className="mail-control" value={activeIssue.value} readOnly onFocus={e=>e.target.select()}/></label>
                <button className="secondary" disabled={busy} onClick={()=>void copy('invite',activeIssue.value)}>{copied==='invite' ? t('Đã sao chép liên kết','Link copied') : t('Sao chép liên kết','Copy link')}</button>
              </div>}
            </details>
          </>}
          {Boolean(copyError) && <p className="message error" role="alert">{t('Không thể sao chép tự động. Hãy chọn và sao chép giá trị trong ô.', 'Clipboard unavailable. Select and copy the value in the field.')}</p>}
        </div>
      </>}
    </dialog>
  </>;
}

