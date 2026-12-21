import './load-env';
import { db, env } from '../lib/core';
import { setLocalAdmin, usernameOf } from '../lib/local-admin';

async function main() {
  env('DATABASE_URL');
  const username = usernameOf(process.argv[2]);
  if (!username) throw new Error('Usage: npm run admin:set -- <username> (password via stdin)');
  if (process.stdin.isTTY) throw new Error('Pipe a new password through stdin using the hidden prompt in README.md.');
  const data: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 258) throw new Error('Password input too long.');
    data.push(chunk);
  }
  const password = Buffer.concat(data).toString('utf8').replace(/\r?\n$/, '');
  if (!password || /[\r\n]/.test(password)) throw new Error('Enter a non-empty password without line breaks.');
  await setLocalAdmin(username, password);
  console.log(`Admin credential saved for ${username}; existing admin sessions revoked.`);
}
void main().catch(() => {
  console.error('Admin setup failed. Check DATABASE_URL, run migrations, and supply a new password (1–256 UTF-8 bytes, no line breaks) via stdin.');
  process.exitCode = 1;
}).finally(() => db.end());
