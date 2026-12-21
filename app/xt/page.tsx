'use client';
import { useEffect, useState, type FormEvent } from 'react';
import { api, errorText, Frame, useLanguage } from '../ui';
import Mailboxes, { type MailboxRow, type MailboxActionResponse } from './mailboxes';
import OAuthApps, { type OAuthAppsData } from './oauth-apps';
type Data = { boxes: MailboxRow[]; audit: {event:string; at:string; actor:string|null; target:string|null}[]; oauth: OAuthAppsData };
type Mode = 'boxes' | 'oauth' | 'audit';

export default function Admin() {
  const l = useLanguage(), { t, lang } = l;
  const [data, setData] = useState<Data>();
  const [auth, setAuth] = useState<boolean>();
  const [localAdmin, setLocalAdmin] = useState(false);
  const [tab, setTab] = useState<Mode>('boxes');
  const [err, setErr] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const checking = data?.boxes.some(b => b.status === 'checking');
  useEffect(() => {
    if (!auth || tab!=='boxes') return;
    const id=setInterval(()=>{if (!document.hidden) void refresh().catch(()=>{});},checking ? 3000 : 10000);
    return ()=>clearInterval(id);
  },[auth,tab,checking]);
  async function refresh() { setData(await api('admin')); }
  useEffect(() => { api('session').then(s => { setLocalAdmin(s.localAdmin); setAuth(s.admin); if (s.admin) return refresh(); }).catch(setErr); }, []);
  function login(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const fields = new FormData(form);
    form.reset();
    void task(async () => {
      await api('admin/login', { username: String(fields.get('username')).trim().toLowerCase(), password: fields.get('password') });
      await refresh();
      setAuth(true);
    });
  }
  async function task<T>(fn: () => Promise<T>) {
    setBusy(true);
    setErr(undefined);
    try { return await fn(); }
    catch (e) { setErr(e); }
    finally { setBusy(false); }
  }
  function apply(action: string, values: Record<string, unknown>) {
    return task(async () => {
      const response: MailboxActionResponse = await api(`admin/${action}`, values);
      await refresh().catch(setErr);
      return response;
    });
  }
  const tabs: [Mode, string][] = [
    ['boxes',t('Quản lý Email','Email management')],
    ['oauth',t('Ứng dụng OAuth','OAuth applications')],
    ['audit',t('Nhật ký','Audit')],
  ];
  const date = (s: unknown) => typeof s === 'string' ? new Date(s).toLocaleString(lang === 'vi' ? 'vi-VN' : 'en-US') : '—';
  return <Frame language={l} admin><main className="admin-main"><div className="admin-head"><h1>{t('Quản trị truy cập','Access management')}</h1>{auth && <div className="row-actions"><button className="secondary" disabled={busy} onClick={() => void task(refresh)}>{t('Làm mới','Refresh')}</button><button className="secondary" onClick={() => void task(async () => { await api('logout',{}); setAuth(false); setData(undefined); })}>{t('Thoát','Sign out')}</button></div>}</div>
  {err ? <p className="message error" role="alert">{errorText(err,t)}</p> : null}
  {auth === false ? <section className="panel access-form">
    {localAdmin && <form className="grid gap-3" method="post" action="/api/admin/login" onSubmit={login}>
      <label>{t('Tên đăng nhập','Username')}<span className="field"><input name="username" autoComplete="username" required maxLength={32}/></span></label>
      <label>{t('Mật khẩu','Password')}<span className="field"><input name="password" type="password" autoComplete="current-password" required maxLength={256}/></span></label>
      <button className="primary" disabled={busy}>{t('Đăng nhập quản trị','Sign in as admin')}</button>
    </form>}
    {!localAdmin && <p role="status">{t('Đăng nhập quản trị chưa được bật trên máy chủ.','Administrator sign-in is disabled on this server.')}</p>}
  </section> : null}
  {auth && data ? <>
    <nav className="tabs" aria-label={t('Chức năng quản trị','Admin areas')}>
      {tabs.map(([k,label]) => <button key={k} aria-current={tab === k ? 'page' : undefined} onClick={() => { setTab(k); setErr(undefined); }}>{label}</button>)}
    </nav>
    <section className="panel admin-content">
      {tab === 'boxes' && <Mailboxes rows={data.boxes} t={t} date={date} apply={apply} refresh={refresh} busy={busy} actionError={err}/>}
      {tab === 'oauth' && <OAuthApps data={data.oauth} t={t} apply={async (action,values) => { await apply(action,values); }} busy={busy}/>}
      {tab === 'audit' && <div className="table-wrap">
        <table><thead><tr><th>{t('Sự kiện','Event')}</th><th>{t('Thời gian','Time')}</th><th>{t('Chi tiết','Details')}</th></tr></thead>
          <tbody>{data.audit.length ? data.audit.map((row,i) => <tr key={i}><td>{row.event}</td><td>{date(row.at)}</td><td>{row.actor} {row.target}</td></tr>)
            : <tr><td colSpan={3}>{t('Chưa có dữ liệu.','No records yet.')}</td></tr>}</tbody>
        </table>
      </div>}
    </section></> : null}
  </main></Frame>;
}

