'use client';
import { useEffect, useState } from 'react';
import { api, Frame, useLanguage, errorText } from '../ui';
export default function Connect() {
  const l = useLanguage(), { t } = l;
  const [invite, setInvite] = useState(''), [status, setStatus] = useState(''), [err, setErr] = useState<unknown>(), [busy, setBusy] = useState(false);
  useEffect(() => {
    setInvite(location.hash.slice(1));
    if (location.hash) history.replaceState(null, '', location.pathname);
    const p = new URLSearchParams(location.search); setStatus(p.has('success') ? 'ok' : p.has('error') ? 'error' : '');
  }, []);
  async function start() {
    const [type, code] = invite.split(':');
    if (!['graph','imap'].includes(type)) return;
    setBusy(true);
    try { location.assign((await api(`oauth/${type}`, { invite: code })).url); }
    catch (e) { setErr(e); setBusy(false); }
  }
  return <Frame language={l}><main className="portal"><section className="panel portal-panel"><div className="panel-heading"><div><h2>{t('Kết nối hộp thư','Connect mailbox')}</h2><p>{t('Chỉ tiếp tục nếu bạn là chủ hộp thư.','Continue only if you own this mailbox.')}</p></div></div><div className="access-form">
    {status === 'ok' ? <p className="message" role="status">{t('Đã ghi nhận quyền OAuth. Báo cho quản trị viên để kiểm tra đồng bộ.','OAuth consent was saved. Ask your administrator to check sync status.')}</p> : status === 'error' ? <p className="message error" role="alert">{t('Không thể kết nối. Hãy kiểm tra đúng tài khoản Microsoft hoặc yêu cầu liên kết mới.','Connection failed. Check your Microsoft account or request a new link.')}</p> : invite ? <button className="primary" disabled={busy} onClick={() => void start()}>{t('Cấp quyền qua Microsoft','Grant access with Microsoft')}</button> : <p className="muted">{t('Yêu cầu quản trị viên cấp liên kết kết nối.','Request a connection link from your administrator.')}</p>}
    {err ? <p className="message error" role="alert">{errorText(err,t)}</p> : null}
  </div></section></main></Frame>;
}
