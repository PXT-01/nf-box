#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
umask 077
port=3420
pg_port=55441
base="$PWD/.signal-local"
check=0
if [[ ${1:-} == --check ]]; then check=1; shift; fi
[[ $# == 0 ]] || { echo 'Usage: Open Signal Access.command [--check]' >&2; exit 2; }
node -e 'if (+process.versions.node.split(".")[0]<22) process.exit(1)' 2>/dev/null || { echo 'Cần Node.js 22+.' >&2; exit 1; }
if command -v pg_ctl >/dev/null; then bin="$(dirname "$(command -v pg_ctl)")";
elif command -v brew >/dev/null; then bin="$(brew --prefix postgresql@17)/bin";
else echo 'Cần PostgreSQL 17+ trong PATH.' >&2; exit 1; fi
[[ -x "$bin/initdb" && -x "$bin/pg_ctl" ]] || { echo 'Chạy brew install postgresql@17 trước.' >&2; exit 1; }
mkdir -p "$base"
[[ ! -L "$base" && -O "$base" ]] || { echo 'Thư mục dữ liệu cục bộ không hợp lệ.' >&2; exit 1; }
chmod 700 "$base"
mkdir "$base/launcher.lock" 2>/dev/null || { echo "Launcher đang chạy hoặc còn lock cũ: $base/launcher.lock" >&2; exit 1; }
web_pid='' worker_pid='' pg_started=0 pwfile=''
cleanup() {
  [[ -z "$worker_pid" ]] || kill "$worker_pid" 2>/dev/null || true
  [[ -z "$web_pid" ]] || kill "$web_pid" 2>/dev/null || true
  [[ -z "$pwfile" ]] || rm -f "$pwfile"
  if [[ $pg_started == 1 ]]; then "$bin/pg_ctl" -D "$base/pg" -w -m fast stop >/dev/null || true; fi
  rmdir "$base/launcher.lock" || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ ! -x node_modules/.bin/next ]]; then npm ci; fi
if [[ ! -f "$base/secrets" ]]; then
  node -e 'const fs=require("node:fs"), r=()=>require("node:crypto").randomBytes(32).toString("base64url");fs.writeFileSync(process.argv[1],[r(),r(),r()].join("\n")+"\n",{mode:0o600,flag:"wx"})' "$base/secrets"
fi
{ read -r dbpw; read -r TOKEN_KEY; read -r KEY_PEPPER; } < "$base/secrets"
for k in "$dbpw" "$TOKEN_KEY" "$KEY_PEPPER"; do [[ $k =~ ^[A-Za-z0-9_-]{43}$ ]] || { echo 'Tệp secrets cục bộ không hợp lệ.' >&2; exit 1; }; done
if [[ ! -f "$base/pg/PG_VERSION" ]]; then
  pwfile=$(mktemp "$base/db-password.XXXXXX")
  printf '%s\n' "$dbpw" > "$pwfile"
  "$bin/initdb" -D "$base/pg" -U signal --auth=scram-sha-256 --pwfile="$pwfile" --no-locale -E UTF8 >/dev/null
  rm -f "$pwfile"; pwfile=''
fi
# No unauthenticated TCP or shared Unix socket. Only this process manages this cluster.
"$bin/pg_ctl" -D "$base/pg" -l "$base/postgres.log" -o "-h 127.0.0.1 -p $pg_port -c unix_socket_directories=''" -w start >/dev/null
pg_started=1
export DATABASE_URL="postgresql://signal:$dbpw@127.0.0.1:$pg_port/signal_local" TOKEN_KEY KEY_PEPPER
export APP_ORIGIN="http://127.0.0.1:$port" ALLOW_LOCAL_HTTP=1 ENABLE_LOCAL_ADMIN=1 TRUST_PROXY=0
export NODE_ENV=production
PGPASSWORD="$dbpw" "$bin/psql" -h 127.0.0.1 -p "$pg_port" -U signal -d postgres -Atc "SELECT 1 FROM pg_database WHERE datname='signal_local'" | grep -qx 1 || PGPASSWORD="$dbpw" "$bin/createdb" -h 127.0.0.1 -p "$pg_port" -U signal signal_local
npm run migrate
has_admin=$(PGPASSWORD="$dbpw" "$bin/psql" -h 127.0.0.1 -p "$pg_port" -U signal -d signal_local -Atc "SELECT 1 FROM local_admins WHERE username='xuantoi'")
if [[ -z "$has_admin" && $check == 0 ]]; then
  read -rs -p 'Đặt mật khẩu cho xuantoi: ' pw; printf '\n'
  printf '%s\n' "$pw" | npm run admin:set -- xuantoi
  unset pw
fi
npm run build
node node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port "$port" > "$base/web.log" 2>&1 & web_pid=$!
for ((i=0;i<30;i++)); do
  if curl --noproxy '*' --max-time 2 -fsS "$APP_ORIGIN/api/session" >/dev/null 2>&1; then break; fi
  kill -0 "$web_pid" 2>/dev/null || { echo "Không mở được web; xem $base/web.log" >&2; exit 1; }
  sleep 1
done
curl --noproxy '*' --max-time 3 -fsS "$APP_ORIGIN/api/session" >/dev/null
if [[ $check == 1 ]]; then echo "Kiểm tra thành công: $APP_ORIGIN/xt"; exit 0; fi
node --import tsx scripts/worker.ts > "$base/worker.log" 2>&1 & worker_pid=$!
echo "Mở $APP_ORIGIN/xt — tài khoản xuantoi. Giữ cửa sổ này mở; Ctrl+C để dừng."
if command -v open >/dev/null && [[ $(uname -s) == Darwin ]]; then open "$APP_ORIGIN/xt" || true; fi
while kill -0 "$web_pid" 2>/dev/null; do
  if [[ -n "$worker_pid" ]] && ! kill -0 "$worker_pid" 2>/dev/null; then echo "Worker đã dừng; xem $base/worker.log" >&2; worker_pid=''; fi
  sleep 2
done
wait "$web_pid"
