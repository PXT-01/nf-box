'use client';
import { useState } from 'react';
import type { Translate } from '../ui';

export type OAuthAppsData = {apps:{id:string; mode:'public'|'confidential'; enabled:boolean; is_default:boolean; tenant:string|null; managed:boolean}[]; warning?:string};
export default function OAuthApps({data,t,apply,busy}:{data:OAuthAppsData;t:Translate;apply:(action:string,values:Record<string,unknown>)=>Promise<void>;busy:boolean}) {
  const [id,setId] = useState('');
  const [mode,setMode] = useState<'public'|'confidential'>('public');
  const [makeDefault,setDefault] = useState(false);
  const [tenant,setTenant] = useState('');
  const existing = data.apps.find(app=>app.id===id.trim().toLowerCase());
  const retainSecret = existing?.managed && existing.mode==='confidential';
  return <>
    <p className="muted">{t('Chỉ thêm ứng dụng Microsoft mà bạn quản lý hoặc được phép sử dụng. Client ID phải khớp ứng dụng đã cấp refresh token. Public Client không cần secret.','Add only Microsoft apps you manage or are authorized to use. The client ID must match the app that issued the refresh token. Public clients need no secret.')}</p>
    {data.warning && <p className="message error" role="status">{t('Danh sách OAuth cũ từ môi trường không hợp lệ. Bạn vẫn có thể dùng các ứng dụng cấu hình ở đây.','The legacy OAuth environment list is invalid. Apps configured here still work.')}</p>}
    <form className="mail-import" method="post" action="/api/admin/oauth-app.save" onSubmit={e=>{
      e.preventDefault();if(busy)return;
      const form=e.currentTarget;
      const clientSecret = new FormData(form).get('clientSecret');
      const input=form.elements.namedItem('clientSecret');
      if(input instanceof HTMLInputElement) input.value='';
      void apply('oauth-app.save',{id,mode,makeDefault,tenant:tenant.trim(),...(mode==='confidential' ? {clientSecret} : {})});
    }}>
      <label>Application (client) ID<input name="id" className="mail-control" required maxLength={36} value={id} onChange={e=>setId(e.target.value)} autoComplete="off" spellCheck={false}/></label>
      <label>{t('Loại ứng dụng','Application type')}<select className="mail-control" value={mode} onChange={e=>setMode(e.target.value as typeof mode)}><option value="public">Public Client</option><option value="confidential">Confidential Client</option></select></label>
      {mode==='confidential' && <label>Client Secret<input className="mail-control" name="clientSecret" type="password" autoComplete="new-password" required={!retainSecret}/>{retainSecret && <small>{t('Để trống nếu giữ secret hiện tại.','Leave blank to keep the current secret.')}</small>}</label>}
      <label>{t('Tenant OAuth (tùy chọn)','OAuth tenant (optional)')}<input className="mail-control" value={tenant} onChange={e=>setTenant(e.target.value)} maxLength={253} placeholder="common / consumers / organizations / tenant ID"/><small>{t('common: cá nhân và tổ chức; consumers: cá nhân; organizations: tổ chức. Với Entra một tenant, dùng ID hoặc tên miền tenant.','common: personal and work; consumers: personal; organizations: work. For single-tenant Entra apps, use the tenant ID or domain.')}</small></label>
      <label className="check"><input type="checkbox" checked={makeDefault} onChange={e=>setDefault(e.target.checked)}/>{t('Dùng mặc định cho đăng nhập Microsoft và lời mời không có ứng dụng riêng','Use as the default for Microsoft sign-in and unbound invitations')}</label>
      <button className="primary" disabled={busy}>{t('Lưu ứng dụng','Save application')}</button>
    </form>
    <div className="table-wrap"><table><thead><tr><th>Client ID</th><th>{t('Loại / trạng thái','Type / status')}</th><th>{t('Thao tác','Actions')}</th></tr></thead><tbody>
      {!data.apps.length && <tr><td colSpan={3}>{t('Chưa có ứng dụng OAuth nào.','No OAuth applications configured.')}</td></tr>}
      {data.apps.map(app=><tr key={app.id}><td><code>{app.id}</code></td><td>{app.mode==='public'?'Public Client':'Confidential Client'}<small>{[app.enabled?t('Đang bật','Enabled'):t('Không khả dụng','Unavailable'),app.is_default?t('Mặc định','Default'):null,app.managed?t('Quản lý trong Admin','Admin-managed'):t('Cấu hình môi trường','Environment')].filter(Boolean).join(' · ')}</small></td><td><div className="row-actions">
        <button className="secondary" disabled={busy} onClick={()=>{setId(app.id);setMode(app.mode);setDefault(app.is_default);setTenant(app.tenant ?? '');}}>{t('Sửa','Edit')}</button>
        {app.enabled && <button className="secondary" disabled={busy} onClick={()=>{if(confirm(t('Tắt ứng dụng và tạm dừng quyền xem của các hộp thư dùng ứng dụng này?','Disable this app and pause access for its connected mailboxes?')))void apply('oauth-app.disable',{id:app.id});}}>{t('Tắt ứng dụng','Disable application')}</button>}
        {!app.enabled && app.managed && <button className="secondary" disabled={busy} onClick={()=>void apply('oauth-app.enable',{id:app.id})}>{t('Bật lại','Re-enable')}</button>}
      </div></td></tr>)}
    </tbody></table></div>
  </>;
}