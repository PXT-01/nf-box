export const PORTAL_KEY_LIMIT = 5;
export const PORTAL_KEY_DAYS = 30;
export const PORTAL_WINDOW_MINUTES = 30;
export const PORTAL_LOGIN_LIMIT = 3;

export type PortalStatus = 'pending' | 'ready';
export type PortalSession = { access_expires_at: string; remaining_logins: number; resets_at: string|null };
export type PortalSnapshot = PortalSession & { status: PortalStatus };
export type PortalCodeSnapshot = PortalSession & {
  status: 'found' | 'not_found';
  code: string | null;
  received_at: string | null;
  expires_at: string | null;
  checked_at: string;
};
export type PortalKeyInfo = { id: string; key?: string | null; suffix: string | null; expires_at: string; remaining_logins: number };

export function normalizePortalKey(value: unknown) {
  if (typeof value !== 'string') return '';
  const key = value.trim();
  if (/^NF[0-9]{8}$/i.test(key)) return key.toUpperCase();
  return /^[A-Za-z0-9_-]{43}$/.test(key) ? key : '';
}
