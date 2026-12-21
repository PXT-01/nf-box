# PXT Box

Cổng lấy **mã đăng nhập Netflix 4 chữ số** từ hộp thư Microsoft (Graph / IMAP OAuth2) do quản trị viên quản lý.

- Khách hàng đăng nhập bằng **Email + KEY** tại `/` để nhận mã 4 số mới nhất (tự kiểm tra khi đăng nhập và tự động chờ thư mới trong 60 giây).
- Chỉ trả về đúng 4 chữ số mã đăng nhập; tự động chặn mã 6 số, liên kết, và toàn bộ nội dung email gốc.
- Hỗ trợ đa ngôn ngữ email Netflix (EN, VI, ES, PT, FR, TR, DE, IT và nhận diện phổ quát qua `/accountaccess` cho các ngôn ngữ khác).
- Quản trị viên truy cập tại `/xt` (`/admin` trả về 404) để import hộp thư, xem thư và tạo/thu hồi KEY (mặc định tạo đủ 5 KEY/hộp thư, mã hóa AES-256-GCM trong database).

## Yêu cầu

- Node.js `>= 22`
- PostgreSQL `>= 15`

## Cài đặt & chạy local

```bash
npm install
cp .env.example .env.local
# Điền DATABASE_URL, APP_ORIGIN, TOKEN_KEY, KEY_PEPPER (base64url 32 bytes)
npm run migrate
npm run admin:set -- <username>
npm run build
npm run start
# Chạy worker ở tiến trình riêng:
npm run worker
```

Hoặc trên macOS với PostgreSQL 17 qua Homebrew: chạy `Open Signal Access.command`.

## Kiểm thử

```bash
npm test
npm run typecheck
TEST_DATABASE_URL=postgresql://.../signal_test npm run test:e2e
```
