'use client';
import { useEffect, useState } from 'react';

export type Lang = 'vi' | 'en';
export type Translate = (vi: string, en: string) => string;
export function useLanguage() {
  const [lang, setLang] = useState<Lang>('vi');
  useEffect(() => { if (localStorage.getItem('signal-lang') === 'en') setLang('en'); }, []);
  useEffect(() => { document.documentElement.lang = lang; }, [lang]);
  return { lang, t: ((vi, en) => lang === 'vi' ? vi : en) as Translate, setLang(l: Lang) { localStorage.setItem('signal-lang', l); setLang(l); } };
}
export function Icon({ name, size = 20 }: { name: string; size?: number }) {
  const lines: Record<string, React.ReactNode> = {
    signal: <><path d="M2 13h5l3-8 4 14 3-6h5"/></>, shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></>,
    lock: <><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 1 1 8 0v4m-4 4v2"/></>,
    mail: <><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></>,
    key: <><circle cx="8" cy="15" r="4"/><path d="m11 12 8-8 2 2-2 2 1 1-2 2-1-1"/></>,
    arrow: <path d="M3 12h17m-6-6 6 6-6 6"/>, clock: <><circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/></>,
    eye: <><path d="M2 12s4-6 10-6 10 6 10 6-4 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="2.5"/></>,
    user: <><circle cx="12" cy="8" r="4"/><path d="M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2"/></>,
    grid: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{lines[name] ?? lines.signal}</svg>;
}
export function Frame({ children, language, admin = false }: { children: React.ReactNode; language: ReturnType<typeof useLanguage>; admin?: boolean }) {
  const { t, lang, setLang } = language;
  return (
    <div className="frame">
      <header className="top">
        <a className="brand" href="/">
          <span className="brand-mark" aria-hidden="true">P</span>
          <span className="brand-name">PXT Box</span>
        </a>
        <div className="top-right">
          {admin && (
            <a className="admin-link" href="/">
              {t('Trang khách', 'Customer portal')}
            </a>
          )}
          <div className="language" aria-label={t('Ngôn ngữ', 'Language')}>
            {(['vi', 'en'] as const).map((l) => (
              <button key={l} onClick={() => setLang(l)} aria-pressed={lang === l}>
                {l.toUpperCase()}
              </button>
            ))}
          </div>
        </div>
      </header>
      {children}
      <footer className="bottom">
        <span>© {new Date().getFullYear()} PXT</span>
        <span>{t('Sản phẩm demo thử nghiệm', 'Demo / experimental product')}</span>
      </footer>
    </div>
  );
}
export async function api(path: string, data?: Record<string, unknown>) {
  const r = await fetch(`/api/${path}`, { cache: 'no-store', ...(data === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) }) });
  const body = await r.json();
  if (!r.ok) throw new Error(body.error || 'unavailable');
  return body;
}
export function errorText(e: unknown, t: Translate) {
  switch (e instanceof Error ? e.message : '') {
    case 'portal_key_format': return t('Nhập KEY dạng NF và 8 chữ số, hoặc dán cả khối thông tin cấp quyền.', 'Enter NF followed by eight digits, or paste the full access details.');
    case 'portal_key_denied': return t('Không xác minh được email và KEY. Hãy dùng đúng KEY do quản trị viên cấp và kiểm tra thời hạn của mã.', 'Could not verify the email and KEY. Use the KEY issued for this address and check its expiry.');
    case 'portal_key_limit': return t('Hộp thư đã có đủ 5 KEY còn hạn. Thu hồi một mã hoặc chờ hết hạn để tạo thêm.', 'This mailbox has five unexpired keys. Revoke a key or wait for it to expire.');
    case 'portal_logins_exhausted': return t('KEY đã dùng đủ 3 lượt đăng nhập trong chu kỳ này. Hãy thử khi chu kỳ 30 phút kết thúc.', 'This KEY has used its three sign-ins for the current period. Try again when the 30-minute period ends.');
    case 'portal_origin': return t('Hãy mở địa chỉ cổng khách do quản trị viên sao chép rồi thử lại.', 'Open the portal address copied by your administrator and try again.');
    case 'mailbox_unavailable': return t('Hộp thư tạm thời chưa sẵn sàng để đọc mã. Vui lòng thử lại sau hoặc liên hệ quản trị viên.', 'The mailbox is temporarily unavailable to retrieve a code. Please try again later or contact your administrator.');
    case 'mailbox_busy': return t('Hộp thư đang được kiểm tra. Vui lòng thử lại sau vài giây.', 'The mailbox is currently being checked. Please try again in a few seconds.');
    case 'denied': return t('Không thể xác minh quyền truy cập. Kiểm tra email và KEY hoặc liên hệ quản trị viên.', 'Access could not be verified. Check the email and KEY or contact your administrator.');
    case 'limited': return t('Quá nhiều yêu cầu. Vui lòng thử lại sau vài phút.', 'Too many requests. Try again in a few minutes.');
    case 'missing_application': return t('Chưa có ứng dụng mặc định cho luồng này. Liên hệ quản trị viên.','No default application is configured for this flow. Contact your administrator.');
    case 'application_disabled': return t('Ứng dụng OAuth đã bị tắt.','The OAuth application has been disabled.');
    case 'application_already_configured': return t('Client ID đã được cấu hình. Kiểm tra trạng thái và loại ứng dụng trong mục Ứng dụng OAuth.','This client ID is already configured. Check its status and type under OAuth applications.');
    case 'application_not_allowed': return t('Client ID chưa được phép sử dụng.','This Microsoft client ID is not allowlisted.');
    case 'missing_client_secret': return t('Confidential Client này chưa có Client Secret.','This confidential client does not have a client secret.');
    case 'invalid_registry': case 'invalid_application': return t('Cấu hình ứng dụng OAuth trên máy chủ không hợp lệ.','Invalid OAuth application configuration on the server.');
    case 'admin_credentials': return t('Tên đăng nhập hoặc mật khẩu không đúng.', 'Incorrect username or password.');
    case 'invalid': return t('Dữ liệu không hợp lệ hoặc thao tác không áp dụng được.', 'Invalid data or the action cannot be applied.');
    case 'conflict': return t('Dữ liệu đã tồn tại hoặc liên kết không hợp lệ.', 'The record already exists or the link is invalid.');
    default: return t('Không thể kết nối. Vui lòng thử lại.', 'Could not connect. Please try again.');
  }
}
