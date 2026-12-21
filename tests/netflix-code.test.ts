import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  extractNetflixSignInCode,
  findLatestNetflixSignInCode,
  htmlToText,
  isNetflixSender,
  SIGN_IN_CODE_MAX_AGE_MINUTES,
} from '../lib/netflix-code';
import type { MailDetail, MailSummary } from '../lib/mailbox-credentials';
import { OAuthFailure } from '../lib/oauth-clients';

const NOW = Date.parse('2026-12-21T00:10:00.000Z');
const recentIso = (minutesAgo = 1) => new Date(NOW - minutesAgo * 60_000).toISOString();

function mail(overrides: Partial<MailDetail> = {}): MailDetail {
  return {
    id: 'msg-1',
    from: 'info@account.netflix.com',
    subject: 'Netflix: Your sign-in code',
    receivedAt: recentIso(1),
    isRead: false,
    bodyType: 'text',
    truncated: false,
    body: 'Enter this code to sign in\n\n4821\n\nThis code expires in 15 minutes.',
    ...overrides,
  };
}

test('isNetflixSender accepts official Netflix domains and rejects lookalikes', () => {
  assert.equal(isNetflixSender('info@account.netflix.com'), true);
  assert.equal(isNetflixSender('no-reply@mailer.netflix.com'), true);
  assert.equal(isNetflixSender('INFO@NETFLIX.COM'), true);
  assert.equal(isNetflixSender('spoof@fake-netflix.com'), false);
  assert.equal(isNetflixSender('info@netflix.com.evil.com'), false);
  assert.equal(isNetflixSender('user@gmail.com'), false);
  assert.equal(isNetflixSender(''), false);
});

test('extractNetflixSignInCode extracts English and Vietnamese 4-digit codes only', () => {
  const en = extractNetflixSignInCode(mail(), NOW);
  assert.deepEqual(en, {
    code: '4821',
    receivedAt: recentIso(1),
    expiresAt: new Date(Date.parse(recentIso(1)) + SIGN_IN_CODE_MAX_AGE_MINUTES * 60_000).toISOString(),
  });
  assert.deepEqual(Object.keys(en!).sort(), ['code', 'expiresAt', 'receivedAt']);

  const vi = extractNetflixSignInCode(
    mail({
      subject: 'Netflix: Mã đăng nhập của bạn',
      body: 'Xin chào,\n\nNhập mã này để đăng nhập\n\n0934\n\nMã này sẽ hết hạn sau 15 phút.\n\nhttps://www.netflix.com/help/123456\n© 2026 Netflix, Inc.',
    }),
    NOW,
  );
  assert.equal(vi?.code, '0934');

  const inline = extractNetflixSignInCode(
    mail({
      subject: 'Your Netflix sign-in code',
      body: 'Your Netflix sign-in code is 2026. This code expires in 15 minutes.',
    }),
    NOW,
  );
  assert.equal(inline?.code, '2026');

  // Real-world Spanish Netflix sign-in code format (includes "tu hogar" warning and Netflix Pte. Ltd. footer).
  const es = extractNetflixSignInCode(
    mail({
      subject: 'Netflix: Tu código de inicio de sesión',
      body: [
        'Escribe este código para iniciar sesión',
        '',
        'Escribe este código para iniciar sesión',
        '',
        '5829',
        '',
        'Escribe en tu dispositivo el código que aparece más arriba para iniciar sesión en Netflix. Ese código caducará dentro de 15 minutos.',
        '',
        'Si no has enviado esta solicitud, ignora este correo o revisa la actividad reciente del dispositivo',
        '[https://www.netflix.com/manageaccountaccess]',
        '',
        'Para proteger tu cuenta, no compartas este código con gente que no sea de tu hogar.',
        '',
        'El equipo de Netflix',
        'Netflix Pte. Ltd.',
        'SRC: 123456AC_ead1fe2d-b731-4d98-a971-e309eb0e1234_es-ES_VN_EVO',
      ].join('\n'),
    }),
    NOW,
  );
  assert.equal(es?.code, '5829');
});

test('extractNetflixSignInCode safely strips HTML, styles, scripts, links, and footer noise', () => {
  const html = `
    <html>
      <head>
        <style>.box { color: #e50914; background: #221f1f; width: 600px; }</style>
        <script>const tracking = 123456;</script>
      </head>
      <body>
        <!-- comment 654321 -->
        <p>Enter this code to sign in</p>
        <div><strong>7391</strong></div>
        <p><a href="https://www.netflix.com/login?token=998877665544&id=123456">Sign in link</a></p>
        <p>If you didn&#39;t request this, ignore it.</p>
        <p>&copy; 2026 Netflix, Inc. 121 Albright Way, Los Gatos, CA 95032</p>
      </body>
    </html>
  `;
  const text = htmlToText(html);
  assert.equal(text.includes('#e50914'), false);
  assert.equal(text.includes('123456'), false);
  assert.equal(text.includes('998877665544'), false);

  const result = extractNetflixSignInCode(mail({ bodyType: 'html', body: html }), NOW);
  assert.equal(result?.code, '7391');
});

test('extractNetflixSignInCode rejects 6-digit codes, unrelated intents, spoofed senders, ambiguity, and stale emails', () => {
  // 6-digit codes (plain, split, subject, or alongside a 4-digit code)
  assert.equal(extractNetflixSignInCode(mail({ body: 'Your code is 123456' }), NOW), null);
  assert.equal(extractNetflixSignInCode(mail({ body: 'Enter this code to sign in\n4821\nBackup code: 987654' }), NOW), null);
  assert.equal(extractNetflixSignInCode(mail({ body: 'Enter this code to sign in\n4821\nCode: 123 456' }), NOW), null);
  assert.equal(extractNetflixSignInCode(mail({ body: 'Enter this code to sign in\n4821\nCode: 123-456' }), NOW), null);
  assert.equal(extractNetflixSignInCode(mail({ subject: 'Netflix: Your code is 123456' }), NOW), null);

  // Blocked non-sign-in Netflix intents
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Netflix: Complete your password reset',
        body: 'Enter this code to reset your password: 4821',
      }),
      NOW,
    ),
    null,
  );
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Update your Netflix Household',
        body: 'Did you make this request? Code: 4821',
      }),
      NOW,
    ),
    null,
  );
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Netflix: Cập nhật hộ gia đình Netflix',
        body: 'Mã đăng nhập của bạn: 4821',
      }),
      NOW,
    ),
    null,
  );
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Netflix: Temporary access code',
        body: 'Your temporary access code is 4821',
      }),
      NOW,
    ),
    null,
  );
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Netflix: Your verification code',
        body: 'Your verification code is 4821',
      }),
      NOW,
    ),
    null,
  );
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Netflix: Mã xác minh của bạn',
        body: 'Mã xác minh của bạn là 4821',
      }),
      NOW,
    ),
    null,
  );
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Netflix: Payment receipt',
        body: 'Thank you for your payment ending in 4821',
      }),
      NOW,
    ),
    null,
  );

  // Non-Netflix sender
  assert.equal(extractNetflixSignInCode(mail({ from: 'info@netflix.evil.com' }), NOW), null);

  // Ambiguous multiple 4-digit codes
  assert.equal(
    extractNetflixSignInCode(
      mail({
        body: 'Enter this code to sign in\n1111\nYour sign-in code is 2222',
      }),
      NOW,
    ),
    null,
  );

  // Stale (>15 min) or future (>2 min) or unsupported body
  assert.equal(extractNetflixSignInCode(mail({ receivedAt: recentIso(16) }), NOW), null);
  assert.equal(extractNetflixSignInCode(mail({ receivedAt: new Date(NOW + 5 * 60_000).toISOString() }), NOW), null);
  assert.equal(extractNetflixSignInCode(mail({ bodyType: 'unsupported', body: '' }), NOW), null);
});

test('findLatestNetflixSignInCode skips 6-digit/unrelated/non-Netflix messages, checks Junk, and tolerates missing Junk', async () => {
  const detailsCalled: string[] = [];
  const inbox: MailSummary[] = [
    { id: 'personal', from: 'friend@example.com', subject: 'Hi', receivedAt: recentIso(1), isRead: false },
    { id: 'old-nf', from: 'info@account.netflix.com', subject: 'Netflix: Your sign-in code', receivedAt: recentIso(30), isRead: false },
    { id: 'six-digit', from: 'info@account.netflix.com', subject: 'Netflix: Security code', receivedAt: recentIso(1), isRead: false },
  ];
  const junk: MailSummary[] = [
    { id: 'valid-4', from: 'info@account.netflix.com', subject: 'Netflix: Mã đăng nhập của bạn', receivedAt: recentIso(2), isRead: false },
  ];
  const bodies: Record<string, MailDetail> = {
    'six-digit': mail({ id: 'six-digit', receivedAt: recentIso(1), body: 'Your code is 654321' }),
    'valid-4': mail({
      id: 'valid-4',
      subject: 'Netflix: Mã đăng nhập của bạn',
      receivedAt: recentIso(2),
      body: 'Nhập mã này để đăng nhập\n\n0519\n\nhttps://www.netflix.com/secret',
    }),
  };

  const result = await findLatestNetflixSignInCode(
    {
      list: async (folder) => ({ messages: folder === 'inbox' ? inbox : junk, next: null }),
      detail: async (_folder, id) => {
        detailsCalled.push(id);
        return bodies[id];
      },
    },
    NOW,
  );

  assert.deepEqual(detailsCalled, ['six-digit', 'valid-4']);
  assert.equal(result?.code, '0519');
  assert.deepEqual(Object.keys(result!).sort(), ['code', 'expiresAt', 'receivedAt']);

  // Tolerates missing Junk folder or non-fatal IMAP Junk read error, and skips members.netflix.com marketing emails.
  const fetchedIds: string[] = [];
  const withoutJunk = await findLatestNetflixSignInCode(
    {
      list: async (folder) => {
        if (folder === 'junk') throw new OAuthFailure('sync_error', 'imap_read_failed');
        return {
          messages: [
            { id: 'marketing-1', from: 'info@members.netflix.com', subject: 'Hemos añadido una película', receivedAt: recentIso(0.5), isRead: false },
            { id: 'inbox-4', from: 'info@account.netflix.com', subject: 'Netflix: Your sign-in code', receivedAt: recentIso(1), isRead: false },
          ],
          next: null,
        };
      },
      detail: async (_folder, id) => {
        fetchedIds.push(id);
        return mail({ id, body: 'Enter this code to sign in\n3842' });
      },
    },
    NOW,
  );
  assert.deepEqual(fetchedIds, ['inbox-4']);
  assert.equal(withoutJunk?.code, '3842');
});

test('extractNetflixSignInCode supports any Netflix language via universal /accountaccess fingerprint and blocks action paths', () => {
  const multilingualCases: Array<{ subject: string; body: string; expected: string }> = [
    {
      subject: 'Netflix: ログインコード',
      body: 'ログインするには次のコードを入力してください\n\n6104\n\nこのコードの有効期限は15分です。\n[https://www.netflix.com/accountaccess]\nNetflix Pte. Ltd.',
      expected: '6104',
    },
    {
      subject: 'Netflix: 로그인 코드',
      body: '로그인하려면 이 코드를 입력하세요\n\n0287\n\n이 코드는 15분 후에 만료됩니다.\n[https://www.netflix.com/kr/accountaccess]\nNetflix Services Korea Ltd.',
      expected: '0287',
    },
    {
      subject: 'Netflix: รหัสเข้าสู่ระบบของคุณ',
      body: 'ป้อนรหัสนี้เพื่อเข้าสู่ระบบ\n\n9412\n\nรหัสนี้จะหมดอายุภายใน 15 นาที\n[https://www.netflix.com/th/accountaccess]\nNetflix Pte. Ltd.',
      expected: '9412',
    },
    {
      subject: 'Netflix: رمز تسجيل الدخول الخاص بك',
      body: 'أدخل هذا الرمز لتسجيل الدخول\n\n3750\n\nستنتهي صلاحية هذا الرمز خلال 15 دقيقة.\n[https://www.netflix.com/accountaccess]\nNetflix International B.V.',
      expected: '3750',
    },
    {
      subject: 'Netflix: 您的登录验证码',
      body: '输入此代码以登录\n\n8821\n\n此代码将在15分钟后过期。\n[https://www.netflix.com/manageaccountaccess]\nNetflix, Inc.',
      expected: '8821',
    },
    {
      subject: 'Netflix: Ваш код для входа',
      body: 'Введите этот код для входа\n\n4409\n\nСрок действия кода истекает через 15 минут.\n[https://www.netflix.com/accountaccess]\nNetflix International B.V.',
      expected: '4409',
    },
  ];

  for (const item of multilingualCases) {
    const result = extractNetflixSignInCode(
      mail({ subject: item.subject, body: item.body }),
      NOW,
    );
    assert.equal(result?.code, item.expected, item.subject);
  }

  // Must block unrelated action URL paths even if /accountaccess or a 4-digit line appears.
  const blockedUrls = [
    'https://www.netflix.com/password',
    'https://www.netflix.com/account/update-primary-location',
    'https://www.netflix.com/travel/verify',
    'https://www.netflix.com/account/membership',
    'https://www.netflix.com/loginhelp',
    'https://help.netflix.com/support/18',
  ];
  for (const url of blockedUrls) {
    const result = extractNetflixSignInCode(
      mail({
        subject: 'Netflix: ログイン',
        body: `テスト\n\n6104\n\n15分\n[https://www.netflix.com/accountaccess]\n[${url}]`,
      }),
      NOW,
    );
    assert.equal(result, null, url);
  }

  // Must block 6-digit codes in any language even with /accountaccess present.
  assert.equal(
    extractNetflixSignInCode(
      mail({
        subject: 'Netflix: ログイン',
        body: 'コード\n\n6104\n\n123456\n\n15分\n[https://www.netflix.com/accountaccess]',
      }),
      NOW,
    ),
    null,
  );
});
