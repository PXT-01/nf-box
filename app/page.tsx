'use client';

import { useEffect, useRef, useState, type ClipboardEvent, type FormEvent } from 'react';
import { normalizePortalKey, type PortalCodeSnapshot, type PortalSnapshot } from '../lib/portal-policy';
import { api, errorText, Frame, Icon, useLanguage } from './ui';

const STRICT_FOUR_DIGIT = /^[0-9]{4}$/;
const AUTO_WAIT_MS = 60_000;
const AUTO_POLL_MS = 4500;

type BaselineCode = { code: string; receivedMs: number };

function formatRemaining(ms: number) {
  const totalSeconds = Math.max(0, Math.ceil(ms / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
}

export default function Page() {
  const language = useLanguage();
  const { t, lang } = language;
  const [access, setAccess] = useState<PortalSnapshot>();
  const [busy, setBusy] = useState(false);
  const [codeBusy, setCodeBusy] = useState(false);
  const [codeResult, setCodeResult] = useState<PortalCodeSnapshot>();
  const [codeError, setCodeError] = useState<unknown>();
  const [waitUntil, setWaitUntil] = useState<number | null>(null);
  const [waitStoppedEmpty, setWaitStoppedEmpty] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [expired, setExpired] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [error, setError] = useState<unknown>();
  const active = Boolean(access);
  const authVersion = useRef(0);
  const watchVersion = useRef(0);
  const baselineRef = useRef<BaselineCode | undefined>(undefined);
  const autoStartedRef = useRef(false);
  const pollTimerRef = useRef<number | undefined>(undefined);

  function stopWatchTimer() {
    if (pollTimerRef.current !== undefined) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = undefined;
    }
  }

  function clearCodeState() {
    watchVersion.current++;
    stopWatchTimer();
    baselineRef.current = undefined;
    autoStartedRef.current = false;
    setWaitUntil(null);
    setWaitStoppedEmpty(false);
    setCodeBusy(false);
    setCodeResult(undefined);
    setCodeError(undefined);
    setCopied(false);
    setCopyFailed(false);
  }

  useEffect(() => {
    return () => {
      watchVersion.current++;
      stopWatchTimer();
    };
  }, []);

  function isNewTargetCode(result: PortalCodeSnapshot, baseline?: BaselineCode) {
    if (result.status !== 'found' || !result.code || !STRICT_FOUR_DIGIT.test(result.code)) return false;
    const expiresMs = result.expires_at ? Date.parse(result.expires_at) : 0;
    if (expiresMs <= Date.now()) return false;
    if (!baseline) return true;
    const receivedMs = result.received_at ? Date.parse(result.received_at) : 0;
    return result.code !== baseline.code || receivedMs > baseline.receivedMs;
  }

  async function runWatchCycle(currentAuthVersion: number, currentWatchVersion: number, deadline: number) {
    if (currentAuthVersion !== authVersion.current || currentWatchVersion !== watchVersion.current) return;
    setCodeBusy(true);
    setCodeError(undefined);
    try {
      const result: PortalCodeSnapshot = await api('portal/code', {});
      if (currentAuthVersion !== authVersion.current || currentWatchVersion !== watchVersion.current) return;
      const currentNow = Date.now();
      setNow(currentNow);
      setCodeResult(result);
      setAccess((prev) =>
        prev
          ? {
              ...prev,
              access_expires_at: result.access_expires_at,
              remaining_logins: result.remaining_logins,
              resets_at: result.resets_at,
            }
          : prev,
      );

      if (isNewTargetCode(result, baselineRef.current)) {
        baselineRef.current = undefined;
        setWaitUntil(null);
        setWaitStoppedEmpty(false);
        setCopied(false);
        setCopyFailed(false);
        return;
      }

      if (currentNow + 500 >= deadline) {
        baselineRef.current = undefined;
        setWaitUntil(null);
        setWaitStoppedEmpty(true);
        return;
      }

      const delay = Math.min(AUTO_POLL_MS, Math.max(500, deadline - currentNow));
      pollTimerRef.current = window.setTimeout(() => {
        void runWatchCycle(currentAuthVersion, currentWatchVersion, deadline);
      }, delay);
    } catch (err) {
      if (currentAuthVersion !== authVersion.current || currentWatchVersion !== watchVersion.current) return;
      const code = err instanceof Error ? err.message : '';
      if (code === 'denied') {
        setExpired(true);
        setAccess(undefined);
        clearCodeState();
        return;
      }
      // Transient advisory-lock contention: keep waiting quietly until the 60s window ends.
      if (code === 'mailbox_busy' && Date.now() + 500 < deadline) {
        const delay = Math.min(AUTO_POLL_MS, Math.max(500, deadline - Date.now()));
        pollTimerRef.current = window.setTimeout(() => {
          void runWatchCycle(currentAuthVersion, currentWatchVersion, deadline);
        }, delay);
        return;
      }
      baselineRef.current = undefined;
      setWaitUntil(null);
      setWaitStoppedEmpty(false);
      setCodeError(err);
    } finally {
      if (currentAuthVersion === authVersion.current && currentWatchVersion === watchVersion.current) {
        setCodeBusy(false);
      }
    }
  }

  function startCodeWatch(onlyNewerThanCurrent: boolean) {
    stopWatchTimer();
    const nextWatch = ++watchVersion.current;
    const currentNow = Date.now();
    const deadline = currentNow + AUTO_WAIT_MS;
    if (
      onlyNewerThanCurrent &&
      codeResult?.status === 'found' &&
      codeResult.code &&
      STRICT_FOUR_DIGIT.test(codeResult.code) &&
      codeResult.received_at &&
      (!codeResult.expires_at || Date.parse(codeResult.expires_at) > currentNow)
    ) {
      baselineRef.current = {
        code: codeResult.code,
        receivedMs: Date.parse(codeResult.received_at),
      };
    } else {
      baselineRef.current = undefined;
    }
    setNow(currentNow);
    setWaitUntil(deadline);
    setWaitStoppedEmpty(false);
    setCodeError(undefined);
    void runWatchCycle(authVersion.current, nextWatch, deadline);
  }

  useEffect(() => {
    let disposed = false;
    let running = false;
    async function refresh() {
      if (running) return;
      running = true;
      const version = authVersion.current;
      try {
        const session: PortalSnapshot = await api('portal');
        if (!disposed && version === authVersion.current) {
          setAccess(session);
          if (!autoStartedRef.current) {
            autoStartedRef.current = true;
            startCodeWatch(false);
          }
        }
      } catch (err) {
        if (disposed || version !== authVersion.current) return;
        if (err instanceof Error && err.message === 'denied') {
          if (active) setExpired(true);
          setAccess(undefined);
          clearCodeState();
        } else if (!active) setError(err);
      } finally {
        running = false;
      }
    }
    void refresh();
    const timer = active ? window.setInterval(refresh, 5000) : undefined;
    if (active) window.addEventListener('focus', refresh);
    return () => {
      disposed = true;
      window.clearInterval(timer);
      window.removeEventListener('focus', refresh);
    };
  }, [active]);

  const codeExpiresMs = codeResult?.status === 'found' && codeResult.expires_at ? Date.parse(codeResult.expires_at) : 0;
  const codeActive = Boolean(
    codeResult?.status === 'found' &&
      codeResult.code &&
      STRICT_FOUR_DIGIT.test(codeResult.code) &&
      codeExpiresMs > now,
  );
  const waiting = waitUntil !== null && waitUntil > now;

  useEffect(() => {
    if (!codeActive && !waiting) return;
    const timer = window.setInterval(() => {
      const tick = Date.now();
      setNow(tick);
      if (waitUntil !== null && tick >= waitUntil && pollTimerRef.current === undefined && !codeBusy) {
        baselineRef.current = undefined;
        setWaitUntil(null);
        setWaitStoppedEmpty(true);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [codeActive, waiting, waitUntil, codeBusy]);

  function pasteAccess(event: ClipboardEvent<HTMLInputElement>) {
    const details = event.clipboardData.getData('text');
    const key = normalizePortalKey(details.match(/^KEY:[ \t]*([^\r\n]+)$/im)?.[1]);
    const keyField = event.currentTarget.form?.elements.namedItem('key');
    if (!key || !(keyField instanceof HTMLInputElement)) return;
    const address = details.match(/^Email:[ \t]*([^\r\n]+)$/im)?.[1]?.trim();
    const addressField = event.currentTarget.form?.elements.namedItem('email');
    event.preventDefault();
    keyField.value = key;
    if (address && addressField instanceof HTMLInputElement) addressField.value = address;
  }

  async function activate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const key = normalizePortalKey(data.get('key'));
    if (!key) {
      setError(new Error('portal_key_format'));
      return;
    }
    authVersion.current++;
    setBusy(true);
    setError(undefined);
    setExpired(false);
    clearCodeState();
    try {
      const snapshot: PortalSnapshot = await api('activate', { email: String(data.get('email') ?? '').trim(), key });
      authVersion.current++;
      autoStartedRef.current = true;
      setAccess(snapshot);
      form.reset();
      startCodeWatch(false);
    } catch (err) {
      setError(err instanceof Error && err.message === 'denied' ? new Error('portal_key_denied') : err);
    } finally {
      setBusy(false);
    }
  }

  async function copyCode(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setCopyFailed(false);
    } catch {
      setCopied(false);
      setCopyFailed(true);
    }
  }

  async function refreshStatus() {
    if (busy || !access) return;
    const currentWatch = watchVersion.current;
    setBusy(true);
    setError(undefined);
    try {
      const snapshot: PortalSnapshot = await api('portal');
      if (currentWatch === watchVersion.current) setAccess(snapshot);
    } catch (err) {
      if (err instanceof Error && err.message === 'denied') {
        authVersion.current++;
        setExpired(true);
        setAccess(undefined);
        clearCodeState();
      } else setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function signOut() {
    authVersion.current++;
    setBusy(true);
    setError(undefined);
    clearCodeState();
    try {
      await api('portal/logout', {});
      setAccess(undefined);
      setExpired(false);
      setShowKey(false);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const locale = lang === 'vi' ? 'vi-VN' : 'en-US';
  const codeExpiredNow = !waiting && codeResult?.status === 'found' && codeExpiresMs > 0 && codeExpiresMs <= now;
  const waitSecondsLeft = waiting && waitUntil ? Math.max(1, Math.ceil((waitUntil - now) / 1000)) : 0;

  return (
    <Frame language={language}>
      <main className="portal">
        <section className="panel portal-panel">
          <div className="panel-heading">
            <div>
              <h2>{access ? t('Mã đăng nhập', 'Sign-in code') : t('Đăng nhập', 'Sign in')}</h2>
              {!access && <p>{t('Nhập email và KEY đã cấp để lấy mã.', 'Enter your assigned email and KEY to continue.')}</p>}
            </div>
            {access && <button className="text-button ml-auto" disabled={busy} onClick={signOut}>{t('Thoát', 'Sign out')}</button>}
          </div>
          {error ? <p className="message error" role="alert">{errorText(error, t)}</p> : null}
          {expired && !access && <p className="message error" role="alert">{t('Quyền truy cập đã hết hạn hoặc bị thu hồi.', 'Your access expired or was revoked.')}</p>}
          {access ? (
            <div className="access-form">
              <div className="status-row">
                <span className="status-label">{t('Trạng thái', 'Status')}</span>
                <span className={`status-pill ${access.status}`} role="status">{access.status === 'ready' ? t('Đã sẵn sàng', 'Ready') : t('Đang xử lý', 'In progress')}</span>
              </div>

              <section className="code-card" aria-label={t('Mã đăng nhập 4 số', '4-digit sign-in code')}>
                <div className="code-card-head">
                  <h3>{t('Mã 4 số', '4-digit code')}</h3>
                </div>
                <p className="code-note">
                  {t(
                    'Tự kiểm tra khi đăng nhập. Chỉ hiển thị mã 4 số.',
                    'Checks automatically on sign-in. Only the 4-digit code is displayed.',
                  )}
                </p>

                {codeError ? <p className="message error" role="alert">{errorText(codeError, t)}</p> : null}

                {waiting && (
                  <div className="code-waiting" data-testid="netflix-waiting">
                    <span className="code-waiting-label">
                      <span className="spinner" aria-hidden="true" />
                      {t('Đang chờ thư từ Netflix…', 'Waiting for email from Netflix…')}
                    </span>
                    <span className="code-waiting-time">{waitSecondsLeft}s</span>
                  </div>
                )}

                {codeActive && codeResult?.code ? (
                  <div className="code-result" role="region" aria-label={t('Mã 4 số mới nhất', 'Latest 4-digit code')}>
                    <div className="code-value" data-testid="netflix-code">{codeResult.code}</div>
                    <div className="code-meta">
                      {codeResult.received_at && (
                        <span>
                          {t('Nhận lúc', 'Received')}{' '}
                          <time dateTime={codeResult.received_at}>
                            {new Date(codeResult.received_at).toLocaleTimeString(locale)}
                          </time>
                        </span>
                      )}
                      {codeResult.expires_at && (
                        <span className="countdown">
                          <Icon name="clock" size={13} />
                          {t('Hết hạn sau', 'Expires in')} {formatRemaining(codeExpiresMs - now)}
                        </span>
                      )}
                    </div>
                    <div className="code-actions">
                      <button type="button" className="secondary" onClick={() => void copyCode(codeResult.code!)}>
                        {copied ? t('Đã sao chép mã', 'Code copied') : t('Sao chép mã', 'Copy code')}
                      </button>
                    </div>
                    {copyFailed && (
                      <p className="code-note error" role="alert">
                        {t('Không thể sao chép tự động. Hãy chọn và sao chép 4 chữ số trên.', 'Clipboard unavailable. Select and copy the 4 digits above.')}
                      </p>
                    )}
                  </div>
                ) : codeExpiredNow ? (
                  <p className="message">
                    {t('Mã trước đó đã hết hạn 15 phút. Hãy bấm gửi mã mới trên Netflix rồi bấm Đợi mã mới.', 'The previous code has expired after 15 minutes. Request a new code on Netflix and press Wait for new code.')}
                  </p>
                ) : !waiting && (waitStoppedEmpty || codeResult?.status === 'not_found') && !codeError ? (
                  <p className="message">
                    {t('Chưa thấy thư mã đăng nhập 4 số mới sau 60 giây chờ. Hãy kiểm tra đã bấm gửi mã trên Netflix rồi bấm đợi tiếp.', 'No new 4-digit sign-in code arrived within 60 seconds. Make sure you requested a code on Netflix, then press below to wait again.')}
                  </p>
                ) : null}

                {!waiting && (
                  <button
                    type="button"
                    className="primary"
                    onClick={() => startCodeWatch(codeActive)}
                    disabled={codeBusy || busy}
                  >
                    {t('Đợi mã mới', 'Wait for new code')}
                  </button>
                )}
              </section>

              <div className="portal-meta">
                <p>
                  {t(`Còn ${access.remaining_logins} lượt đăng nhập`, `${access.remaining_logins} ${access.remaining_logins === 1 ? 'sign-in' : 'sign-ins'} remaining`)}
                  {access.resets_at && Date.parse(access.resets_at) < Date.parse(access.access_expires_at) && (
                    <>
                      {' · '}
                      {t('Cấp lại lúc', 'Refills at')}{' '}
                      <time dateTime={access.resets_at}>
                        {new Date(access.resets_at).toLocaleTimeString(locale)}
                      </time>
                    </>
                  )}
                </p>
                <p>
                  {t('KEY hết hạn lúc', 'KEY expires at')}{' '}
                  <time dateTime={access.access_expires_at}>
                    {new Date(access.access_expires_at).toLocaleString(locale)}
                  </time>
                </p>
                <div className="row-actions">
                  <button type="button" className="secondary" onClick={refreshStatus} disabled={busy}>
                    {t('Tải lại trạng thái', 'Refresh status')}
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <form method="post" action="/api/activate" onSubmit={activate} className="access-form">
              <label>{t('Địa chỉ email', 'Email address')}<span className="field">
                <Icon name="mail" size={17} />
                <input name="email" type="email" onPaste={pasteAccess} autoComplete="email" required maxLength={254} placeholder="email@example.com" />
              </span></label>
              <label>KEY<span className="field">
                <Icon name="key" size={17} />
                <input name="key" onPaste={pasteAccess} type={showKey ? 'text' : 'password'} autoComplete="off" autoCapitalize="none" spellCheck={false} required maxLength={64} />
                <button type="button" className="icon-btn" onClick={() => setShowKey(!showKey)} aria-label={showKey ? t('Ẩn KEY', 'Hide KEY') : t('Hiện KEY', 'Show KEY')}><Icon name="eye" size={18} /></button>
              </span></label>
              <button className="primary" disabled={busy}>{t('Mở hồ sơ', 'Open profile')}</button>
            </form>
          )}
        </section>
      </main>
    </Frame>
  );
}
