import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'PXT Box',
  description: 'Cổng nhận mã đăng nhập 4 số.',
};

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="vi">
      <body>{children}</body>
    </html>
  );
}
