import { email } from './core';
import type { MailDetail, MailFolder, MailReader, MailSummary } from './mailbox-credentials';
import { OAuthFailure } from './oauth-clients';

export const SIGN_IN_CODE_MAX_AGE_MINUTES = 15;
export const SIGN_IN_CODE_MAX_FUTURE_MS = 2 * 60_000;
export const MAX_CANDIDATES_TO_INSPECT = 5;

export type ExtractedSignInCode = {
  code: string;
  receivedAt: string;
  expiresAt: string;
};

const NETFLIX_DOMAIN_RE = /^(?:[a-z0-9-]+\.)*netflix\.com$/i;
const NETFLIX_ACCOUNT_DOMAIN_RE = /^account\.netflix\.com$/i;
const NETFLIX_MARKETING_DOMAIN_RE = /^(?:members|emails?)\.netflix\.com$/i;
const STRICT_CODE_RE = /^[0-9]{4}$/;
const SIX_DIGIT_RE = /(?<![A-Za-z0-9_-])\d{6}(?![A-Za-z0-9_-])/;
const SIX_DIGIT_SPLIT_RE = /(?<![A-Za-z0-9_-])\d{3}[\s-]\d{3}(?![A-Za-z0-9_-])/;

// Support official Netflix 4-digit sign-in code emails (EN, VI, ES, PT, FR, TR, DE, IT).
const SIGN_IN_INTENT_RE = new RegExp(
  [
    // English
    '(?:your\\s+)?(?:netflix\\s+)?sign[\\s-]?in\\s+code',
    'enter\\s+this\\s+code\\s+to\\s+sign\\s+in',
    'use\\s+this\\s+code\\s+to\\s+sign\\s+in',
    // Vietnamese
    'mã\\s+đăng\\s+nhập(?:\\s+netflix)?',
    'nhập\\s+mã\\s+này\\s+để\\s+đăng\\s+nhập',
    'dùng\\s+mã\\s+này\\s+để\\s+đăng\\s+nhập',
    // Spanish
    'tu\\s+código\\s+de\\s+inicio\\s+de\\s+sesión',
    'código\\s+de\\s+inicio\\s+de\\s+sesión',
    'escribe\\s+este\\s+código\\s+para\\s+iniciar\\s+sesión',
    'ingresa\\s+este\\s+código\\s+para\\s+iniciar\\s+sesión',
    'introduce\\s+este\\s+código\\s+para\\s+iniciar\\s+sesión',
    // Portuguese
    'seu\\s+código\\s+de\\s+acesso',
    'código\\s+de\\s+início\\s+de\\s+sessão',
    'digite\\s+este\\s+código\\s+para\\s+entrar',
    'insira\\s+este\\s+código\\s+para\\s+iniciar\\s+sessão',
    // French
    'votre\\s+code\\s+d[\'’]identification',
    'code\\s+d[\'’]identification\\s+netflix',
    'saisissez\\s+ce\\s+code\\s+pour\\s+vous\\s+identifier',
    'entrez\\s+ce\\s+code\\s+pour\\s+vous\\s+connecter',
    // Turkish
    'oturum\\s+açma\\s+kodunuz',
    'oturum\\s+açmak\\s+için\\s+bu\\s+kodu\\s+girin',
    // German
    'ihr\\s+anmeldecode',
    'dein\\s+anmeldecode',
    'diesen\\s+code\\s+zum\\s+anmelden\\s+eingeben',
    // Italian
    'il\\s+tuo\\s+codice\\s+di\\s+accesso',
    'inserisci\\s+questo\\s+codice\\s+per\\s+accedere',
  ].join('|'),
  'i',
);

const SIGN_IN_SUBJECT_RE = /(?:sign[\s-]?in\s+code|mã\s+đăng\s+nhập|código\s+de\s+inicio\s+de\s+sesión|código\s+de\s+acesso|código\s+de\s+início\s+de\s+sessão|code\s+d['’]identification|oturum\s+açma\s+kodu|anmeldecode|codice\s+di\s+accesso)/i;

// Reject non-sign-in Netflix emails even if they contain a 4-digit number.
// Note: Avoid blocking bare "hogar" because Spanish sign-in emails include
// "no compartas este código con gente que no sea de tu hogar."
const BLOCKED_INTENT_RE = new RegExp(
  [
    // Password reset/change
    'reset\\s+your\\s+password',
    'change\\s+your\\s+password',
    'password\\s+has\\s+been\\s+changed',
    'password\\s+reset',
    'đặt\\s+lại\\s+mật\\s+khẩu',
    'thay\\s+đổi\\s+mật\\s+khẩu',
    'mật\\s+khẩu(?:\\s+của\\s+bạn)?\\s+đã\\s+(?:được\\s+)?thay\\s+đổi',
    'restablecer\\s+tu\\s+contraseña',
    'cambiar\\s+tu\\s+contraseña',
    'contraseña\\s+(?:se\\s+ha\\s+|ha\\s+sido\\s+)?(?:cambiado|actualizado)',
    'redefinir\\s+sua\\s+senha',
    'réinitialiser\\s+votre\\s+mot\\s+de\\s+passe',
    'parolanızı\\s+sıfırlayın',
    // Email / phone change
    'change\\s+your\\s+email',
    'email\\s+address\\s+has\\s+been\\s+changed',
    'update\\s+your\\s+email',
    'thay\\s+đổi\\s+email',
    'địa\\s+chỉ\\s+email\\s+đã\\s+(?:được\\s+)?thay\\s+đổi',
    'cambiar\\s+tu\\s+correo',
    'actualizar\\s+tu\\s+correo',
    'phone\\s+number',
    'số\\s+điện\\s+thoại',
    'número\\s+de\\s+teléfono',
    // Household / temporary access / traveling
    'netflix\\s+household',
    'update\\s+your\\s+(?:netflix\\s+)?household',
    'hộ\\s+gia\\s+đình',
    'actualizar\\s+tu\\s+hogar',
    'actualiza\\s+tu\\s+hogar',
    'hogar\\s+(?:con|de)\\s+netflix',
    'atualizar\\s+sua\\s+residência',
    'foyer\\s+netflix',
    'temporary\\s+access',
    'mã\\s+truy\\s+cập\\s+tạm\\s+thời',
    'código\\s+de\\s+acceso\\s+temporal',
    'did\\s+you\\s+make\\s+this\\s+request',
    'bạn\\s+có\\s+thực\\s+hiện\\s+yêu\\s+cầu\\s+này',
    '¿has\\s+hecho\\s+tú\\s+esta\\s+solicitud',
    '¿hiciste\\s+esta\\s+solicitud',
    "i['’]m\\s+traveling",
    'tôi\\s+đang\\s+đi\\s+du\\s+lịch',
    'estoy\\s+de\\s+viaje',
    // Generic OTP / security / verification
    'verification\\s+code',
    'one[\\s-]time\\s+password',
    'security\\s+code',
    'two[\\s-]factor',
    '\\botp\\b',
    'mã\\s+xác\\s+minh',
    'mã\\s+xác\\s+thực',
    'mã\\s+bảo\\s+mật',
    'mã\\s+một\\s+lần',
    'código\\s+de\\s+verificación',
    'código\\s+de\\s+seguridad',
    'código\\s+de\\s+verificação',
    'code\\s+de\\s+vérification',
    // Billing / payment / renewal
    '\\binvoice\\b',
    '\\breceipt\\b',
    '\\bpayment\\b',
    '\\bbilling\\b',
    'hóa\\s+đơn',
    'thanh\\s+toán',
    'facturación',
    'factura',
    'se\\s+renovará\\s+pronto',
  ].join('|'),
  'i',
);

const CUE_PATTERNS: RegExp[] = [
  // English
  /enter\s+this\s+code\s+to\s+sign\s+in[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /use\s+this\s+code\s+to\s+sign\s+in[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /(?:your\s+)?(?:netflix\s+)?sign[\s-]?in\s+code(?:\s+is)?[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  // Vietnamese
  /nhập\s+mã\s+này\s+để\s+đăng\s+nhập[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /dùng\s+mã\s+này\s+để\s+đăng\s+nhập[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /mã\s+đăng\s+nhập(?:\s+netflix)?(?:\s+của\s+bạn)?(?:\s+là)?[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  // Spanish
  /(?:escribe|ingresa|introduce)\s+este\s+código\s+para\s+iniciar\s+sesión[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /(?:tu\s+)?código\s+de\s+inicio\s+de\s+sesión(?:\s+es)?[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  // Portuguese
  /(?:digite|insira)\s+este\s+código\s+para\s+(?:entrar|iniciar\s+sessão)[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /(?:seu\s+)?código\s+de\s+(?:acesso|início\s+de\s+sessão)(?:\s+é)?[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  // French
  /(?:saisissez|entrez)\s+ce\s+code\s+pour\s+vous\s+(?:identifier|connecter)[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /(?:votre\s+)?code\s+d['’]identification(?:\s+netflix)?(?:\s+est)?[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  // Turkish
  /oturum\s+açmak\s+için\s+bu\s+kodu\s+girin[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /oturum\s+açma\s+kodunuz[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  // German
  /(?:ihr|dein)\s+anmeldecode(?:\s+lautet)?[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /diesen\s+code\s+zum\s+anmelden\s+eingeben[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  // Italian
  /inserisci\s+questo\s+codice\s+per\s+accedere[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
  /(?:il\s+tuo\s+)?codice\s+di\s+accesso(?:\s+è)?[\s:–—-]*(\d{4})(?![A-Za-z0-9])/gi,
];

const FOOTER_START_RE = /^\s*(?:©|copyright\b|121\s+albright\s+way\b|netflix,\s*inc\.|netflix\s+pte\.\s*ltd\.|netflix\s+international\b|netflix\s+services\b|this\s+email\s+was\s+mailed\s+to\b|email\s+này\s+được\s+gửi\s+đến\b|netflix\s+ha\s+enviado\s+este\s+correo\b|src\s*:|msgid\s*:)/i;
const NON_FATAL_FOLDER_REASONS = new Set(['mailbox_not_found', 'imap_junk_unavailable', 'imap_folder_changed']);

// Universal Netflix URL paths are always in English regardless of email language.
const OPTIONAL_LOCALE = '(?:[a-z]{2}(?:-[a-z]{2})?\\/)?';
const SIGN_IN_PATH_RE = new RegExp(`^\\/${OPTIONAL_LOCALE}(?:manage)?accountaccess(?:\\/|$)`, 'i');
const BLOCKED_ACTION_PATH_RE = new RegExp(
  `^\\/${OPTIONAL_LOCALE}(?:password|loginhelp|reset|verify|household|travel|mfa|challenge|confirm|support\\/18|account\\/(?:membership|security|email|phone|owner|travel|household|update-primary-location|getmycode|verify)|youraccount)(?:\\/|$)`,
  'i',
);

function inspectNetflixPaths(rawBody: string): { hasSignInPath: boolean; hasBlockedPath: boolean } {
  const matches = rawBody.match(/https?:\/\/[^\s<>'")\]]+/gi) ?? [];
  let hasSignInPath = false;
  let hasBlockedPath = false;
  for (const raw of matches) {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      continue;
    }
    const host = parsed.hostname.toLowerCase();
    if (host !== 'netflix.com' && !host.endsWith('.netflix.com')) continue;
    if (host === 'help.netflix.com' && /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?support\/18(?:\/|$)/i.test(parsed.pathname)) {
      hasBlockedPath = true;
      continue;
    }
    if (host === 'help.netflix.com') continue;
    if (SIGN_IN_PATH_RE.test(parsed.pathname)) hasSignInPath = true;
    if (BLOCKED_ACTION_PATH_RE.test(parsed.pathname)) hasBlockedPath = true;
  }
  return { hasSignInPath, hasBlockedPath };
}

const NAMED_ENTITIES: Record<string, string> = {
  nbsp: ' ',
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  ndash: '-',
  mdash: '-',
};

function senderDomain(address: string): string {
  const normalized = email(address);
  if (!normalized) return '';
  const at = normalized.lastIndexOf('@');
  return at === -1 ? '' : normalized.slice(at + 1);
}

export function isNetflixSender(address: string): boolean {
  const domain = senderDomain(address);
  return Boolean(domain) && NETFLIX_DOMAIN_RE.test(domain);
}

function isMarketingSender(address: string): boolean {
  const domain = senderDomain(address);
  return Boolean(domain) && NETFLIX_MARKETING_DOMAIN_RE.test(domain);
}

function isAccountSender(address: string): boolean {
  const domain = senderDomain(address);
  return Boolean(domain) && NETFLIX_ACCOUNT_DOMAIN_RE.test(domain);
}

function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (full, entity: string) => {
    const lower = entity.toLowerCase();
    if (lower in NAMED_ENTITIES) return NAMED_ENTITIES[lower];
    if (lower.startsWith('#x')) {
      const codePoint = Number.parseInt(lower.slice(2), 16);
      return Number.isFinite(codePoint) && codePoint > 0 && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : ' ';
    }
    if (lower.startsWith('#')) {
      const codePoint = Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(codePoint) && codePoint > 0 && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : ' ';
    }
    return full;
  });
}

export function htmlToText(html: string): string {
  const withoutBlocks = html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(head|style|script|noscript|svg|title)\b[^>]*>[\s\S]*?(?:<\/\1\s*>|$)/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|tr|li|h[1-6]|td|th|table|section|article|header|footer)\s*>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');
  return decodeEntities(withoutBlocks);
}

function normalizeText(raw: string): string {
  return raw
    .replace(/\r\n?/g, '\n')
    .replace(/[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/g, ' ')
    .replace(/[\u200b-\u200d\ufeff]/g, '')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function stripLinksAndAddresses(text: string): string {
  return text
    .replace(/https?:\/\/[^\s<>'")\]]+/gi, ' ')
    .replace(/\bwww\.[^\s<>'")\]]+/gi, ' ')
    .replace(/\b[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+\b/gi, ' ');
}

function stripFooter(text: string): string {
  const lines = text.split('\n');
  const kept: string[] = [];
  for (const line of lines) {
    if (kept.length > 0 && FOOTER_START_RE.test(line)) break;
    kept.push(line);
  }
  return kept.join('\n').trim();
}

export function isFreshTimestamp(receivedAt: string | null, now = Date.now()): number | null {
  if (!receivedAt) return null;
  const ts = Date.parse(receivedAt);
  if (!Number.isFinite(ts)) return null;
  const maxAgeMs = SIGN_IN_CODE_MAX_AGE_MINUTES * 60_000;
  if (ts < now - maxAgeMs || ts > now + SIGN_IN_CODE_MAX_FUTURE_MS) return null;
  return ts;
}

export function extractNetflixSignInCode(
  message: Pick<MailDetail, 'from' | 'subject' | 'receivedAt' | 'body' | 'bodyType'>,
  now = Date.now(),
): ExtractedSignInCode | null {
  if (!isNetflixSender(message.from)) return null;
  if (message.bodyType === 'unsupported') return null;

  const ts = isFreshTimestamp(message.receivedAt, now);
  if (ts === null) return null;

  const rawSubject = normalizeText(message.subject ?? '');
  const rawBody = message.bodyType === 'html' ? htmlToText(message.body ?? '') : (message.body ?? '');
  const subject = stripLinksAndAddresses(rawSubject);
  const bodyWithoutLinks = stripLinksAndAddresses(normalizeText(rawBody));
  const mainBody = stripFooter(bodyWithoutLinks);
  if (!mainBody) return null;

  // Reject any email with a 6-digit code (plain or split 3+3) in subject or main body.
  if (
    SIX_DIGIT_RE.test(subject) ||
    SIX_DIGIT_SPLIT_RE.test(subject) ||
    SIX_DIGIT_RE.test(mainBody) ||
    SIX_DIGIT_SPLIT_RE.test(mainBody)
  ) {
    return null;
  }

  // Reject unrelated Netflix action links (language-independent) and check sign-in code path.
  const { hasSignInPath, hasBlockedPath } = inspectNetflixPaths(message.body ?? '');
  if (hasBlockedPath) return null;

  // Reject unrelated Netflix flows (password reset, household, OTP/verification, billing, etc.).
  const combined = `${subject}\n${mainBody}`;
  if (BLOCKED_INTENT_RE.test(combined)) return null;

  const hasKnownLanguageIntent = SIGN_IN_INTENT_RE.test(combined);
  // Universal fallback for any language (JA, KO, ZH, TH, AR, RU, PL, NL, etc.):
  // official account sender + /accountaccess path + no blocked paths + no 6-digit code + 15-min marker.
  const hasUniversalFingerprint = isAccountSender(message.from) && hasSignInPath && /(?<!\d)15(?!\d)/.test(mainBody);
  if (!hasKnownLanguageIntent && !hasUniversalFingerprint) return null;

  const candidates = new Set<string>();
  for (const pattern of CUE_PATTERNS) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(mainBody)) !== null) {
      if (STRICT_CODE_RE.test(match[1])) candidates.add(match[1]);
    }
  }

  if (candidates.size === 0 && (SIGN_IN_SUBJECT_RE.test(subject) || hasUniversalFingerprint)) {
    for (const line of mainBody.split('\n')) {
      const standalone = line.match(/^\s*(\d{4})\s*$/);
      if (standalone && STRICT_CODE_RE.test(standalone[1])) candidates.add(standalone[1]);
    }
  }

  // Fail closed unless there is a single unambiguous 4-digit code.
  if (candidates.size !== 1) return null;
  const code = [...candidates][0];
  if (!STRICT_CODE_RE.test(code)) return null;

  return {
    code,
    receivedAt: new Date(ts).toISOString(),
    expiresAt: new Date(ts + SIGN_IN_CODE_MAX_AGE_MINUTES * 60_000).toISOString(),
  };
}

type Candidate = { folder: MailFolder; summary: MailSummary; ts: number; priority: number };

const NON_FATAL_JUNK_REASONS = new Set([...NON_FATAL_FOLDER_REASONS, 'imap_read_failed', 'mailbox_read_failed']);

export async function findLatestNetflixSignInCode(
  reader: Pick<MailReader, 'list' | 'detail'>,
  now = Date.now(),
): Promise<ExtractedSignInCode | null> {
  const candidates: Candidate[] = [];
  const seen = new Set<string>();

  for (const folder of ['inbox', 'junk'] as const) {
    let page;
    try {
      page = await reader.list(folder, '');
    } catch (e) {
      const allowed = folder === 'junk' ? NON_FATAL_JUNK_REASONS : NON_FATAL_FOLDER_REASONS;
      if (e instanceof OAuthFailure && allowed.has(e.reason)) continue;
      throw e;
    }
    for (const summary of page.messages) {
      if (!isNetflixSender(summary.from) || isMarketingSender(summary.from)) continue;
      const ts = isFreshTimestamp(summary.receivedAt, now);
      if (ts === null) continue;
      const key = `${folder}:${summary.id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      candidates.push({ folder, summary, ts, priority: isAccountSender(summary.from) ? 0 : 1 });
    }
  }

  candidates.sort((a, b) => a.priority - b.priority || b.ts - a.ts);

  for (const candidate of candidates.slice(0, MAX_CANDIDATES_TO_INSPECT)) {
    let detail: MailDetail;
    try {
      detail = await reader.detail(candidate.folder, candidate.summary.id);
    } catch (e) {
      if (e instanceof OAuthFailure && NON_FATAL_FOLDER_REASONS.has(e.reason)) continue;
      throw e;
    }
    const extracted = extractNetflixSignInCode(detail, now);
    if (extracted) return extracted;
  }

  return null;
}
