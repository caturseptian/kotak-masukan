#!/usr/bin/env bash
# Uji end-to-end di lokal: wrangler pages dev + D1 lokal + encrypt di Node
# (public/encrypt.js yang sama dengan browser) + decrypt di CLI Go.
#
# Tidak menyentuh private key asli: key uji dibuat di folder sementara.
# public/public-key.js di-backup dulu dan di-restore saat selesai.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
PORT=8788
WORK="$(mktemp -d /tmp/kotak-masukan-test.XXXXXX)"
PASSWORD="uji-sandi-$(openssl rand -hex 8)"
PASSPHRASE="uji-passphrase-$(openssl rand -hex 8)"
SERVER_PID=""
FAILS=0

if lsof -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "port $PORT sudah dipakai, berhenti" >&2
  exit 1
fi

if [ -f public/public-key.js ]; then
  cp public/public-key.js "$WORK/public-key.js.backup"
fi

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ -f "$WORK/public-key.js.backup" ]; then
    cp "$WORK/public-key.js.backup" "$ROOT/public/public-key.js"
  else
    rm -f "$ROOT/public/public-key.js"
  fi
  rm -f "$ROOT/.dev.vars"
  rm -rf "$WORK"
}
trap cleanup EXIT

check() {
  # check <nama> <diharapkan> <aktual>
  if [ "$2" = "$3" ]; then
    echo "LULUS  $1 ($3)"
  else
    echo "GAGAL  $1: diharapkan $2, aktual $3"
    FAILS=$((FAILS + 1))
  fi
}

go build -o "$WORK/kotak-masukan" ./cmd/kotak-masukan
printf '%s\n%s\n' "$PASSPHRASE" "$PASSPHRASE" | "$WORK/kotak-masukan" keygen --private-key "$WORK/private-key.json" --public-key-js public/public-key.js >/dev/null
PUBLIC_KEY="$(sed -n 's/^export const PUBLIC_KEY = "\(.*\)";$/\1/p' public/public-key.js)"
check "keygen tidak menimpa private key" 1 "$(printf '%s\n%s\n' "$PASSPHRASE" "$PASSPHRASE" | "$WORK/kotak-masukan" keygen --private-key "$WORK/private-key.json" --public-key-js "$WORK/x.js" >/dev/null 2>&1; echo $?)"
check "keygen passphrase tidak sama ditolak" 1 "$(printf '%s\n%s\n' "$PASSPHRASE" "lain-lain-lain-lain" | "$WORK/kotak-masukan" keygen --private-key "$WORK/k2.json" --public-key-js "$WORK/x.js" >/dev/null 2>&1; echo $?)"
check "keygen passphrase pendek ditolak" 1 "$(printf 'pendek\npendek\n' | "$WORK/kotak-masukan" keygen --private-key "$WORK/k3.json" --public-key-js "$WORK/x.js" >/dev/null 2>&1; echo $?)"
check "keygen gagal tidak membuat berkas" 0 "$(ls "$WORK"/k2.json "$WORK"/k3.json 2>/dev/null | wc -l | tr -d ' ')"
check "berkas private key terenkripsi (pbkdf2)" 1 "$(grep -c '"kdf":"pbkdf2-sha256","iterations":600000' "$WORK/private-key.json")"
check "mode private key" 600 "$(/usr/bin/stat -f %Lp "$WORK/private-key.json")"

PASSWORD_HASH="$(printf '%s' "$PASSWORD" | shasum -a 256 | cut -d' ' -f1)"
printf 'PASSWORD_SHA256=%s\n' "$PASSWORD_HASH" > .dev.vars

rm -rf .wrangler/state
npx wrangler d1 execute DB --local --file schema.sql >/dev/null 2>&1
npx wrangler pages dev public --port "$PORT" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 60); do
  if curl -s -o /dev/null "http://127.0.0.1:$PORT/api/status"; then break; fi
  sleep 0.5
done
URL="http://127.0.0.1:$PORT/api/submit"

PLAIN_1='{"ratings":{"communication":4,"direction":null,"incident_response":5,"openness":2,"technical":5,"leadership":3,"attitude":4},"keep":"responsnya cepat","change":"rapat terlalu panjang","other":"semangat"}'
PLAIN_2='{"ratings":{"communication":2,"direction":3,"incident_response":null,"openness":null,"technical":null,"leadership":null,"attitude":null},"keep":"","change":"emoji 🙂 dan \"kutip\"","other":""}'
node test/encrypt-node.mjs "$PUBLIC_KEY" "$PLAIN_1" > "$WORK/c1.json"
node test/encrypt-node.mjs "$PUBLIC_KEY" "$PLAIN_2" > "$WORK/c2.json"

post() {
  # post <password> <content-type> <berkas body> -> HTTP status
  curl -s -o /dev/null -w '%{http_code}' -X POST "$URL" -H "X-Password: $1" -H "Content-Type: $2" --data-binary "@$3"
}

check "isian 1 sandi benar" 204 "$(post "$PASSWORD" application/json "$WORK/c1.json")"
check "isian 2 sandi benar" 204 "$(post "$PASSWORD" application/json "$WORK/c2.json")"
check "isian 1 dikirim ulang (boleh berkali-kali)" 204 "$(post "$PASSWORD" application/json "$WORK/c1.json")"
check "sandi salah" 403 "$(post "salah" application/json "$WORK/c1.json")"
check "tanpa sandi" 403 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL" -H 'Content-Type: application/json' --data-binary "@$WORK/c1.json")"
check "content-type salah" 415 "$(post "$PASSWORD" text/plain "$WORK/c1.json")"
printf 'bukan json' > "$WORK/bad1"
check "body bukan JSON" 400 "$(post "$PASSWORD" application/json "$WORK/bad1")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.extra="x";process.stdout.write(JSON.stringify(d))' "$WORK/c1.json" > "$WORK/bad2"
check "field tambahan" 400 "$(post "$PASSWORD" application/json "$WORK/bad2")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.v=2;process.stdout.write(JSON.stringify(d))' "$WORK/c1.json" > "$WORK/bad3"
check "versi salah" 400 "$(post "$PASSWORD" application/json "$WORK/bad3")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.ct="AAAA";process.stdout.write(JSON.stringify(d))' "$WORK/c1.json" > "$WORK/bad4"
check "ciphertext terlalu pendek" 400 "$(post "$PASSWORD" application/json "$WORK/bad4")"
head -c 50000 /dev/zero | tr '\0' 'a' > "$WORK/bad5"
check "body terlalu besar" 413 "$(post "$PASSWORD" application/json "$WORK/bad5")"
check "GET /api/submit ditolak" 405 "$(curl -s -o /dev/null -w '%{http_code}' "$URL")"

# Ciphertext yang diubah 1 karakter: diterima server (server tidak bisa decrypt),
# tapi CLI wajib menolaknya saat decrypt.
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));const c=d.ct;d.ct=c.slice(0,10)+(c[10]==="A"?"B":"A")+c.slice(11);process.stdout.write(JSON.stringify(d))' "$WORK/c2.json" > "$WORK/tampered.json"

npx wrangler d1 execute DB --local --json --command "SELECT payload FROM submissions" > "$WORK/export.json" 2>/dev/null
check "jumlah baris di D1" 3 "$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1]))[0].results.length)' "$WORK/export.json")"
check "kolom tabel hanya id,payload" "id,payload" "$(npx wrangler d1 execute DB --local --json --command "SELECT group_concat(name) AS c FROM pragma_table_info('submissions')" 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s)[0].results[0].c))')"
check "plaintext tidak ada di D1" 0 "$(grep -c 'responsnya cepat' "$WORK/export.json" || true)"

printf 'CLOSES_AT = "2099-01-01T00:00:00+07:00"\n' > "$WORK/future.toml"
printf 'CLOSES_AT = "2020-01-01T00:00:00+07:00"\n' > "$WORK/past.toml"
check "open passphrase salah ditolak" 1 "$(printf 'passphrase-salah-sekali\n' | "$WORK/kotak-masukan" open --private-key "$WORK/private-key.json" --export "$WORK/export.json" --wrangler-toml "$WORK/past.toml" >"$WORK/wrong.md" 2>&1; echo $?)"
check "passphrase salah tidak membuka isian" 0 "$(grep -c 'responsnya cepat' "$WORK/wrong.md" || true)"
check "open ditolak sebelum CLOSES_AT" 1 "$(printf '%s\n' "$PASSPHRASE" | "$WORK/kotak-masukan" open --private-key "$WORK/private-key.json" --export "$WORK/export.json" --wrangler-toml "$WORK/future.toml" >/dev/null 2>&1; echo $?)"

printf '%s\n' "$PASSPHRASE" | "$WORK/kotak-masukan" open --private-key "$WORK/private-key.json" --export "$WORK/export.json" --wrangler-toml "$WORK/past.toml" > "$WORK/report.md"
check "open sesudah CLOSES_AT" 0 "$?"
check "jumlah isian terbuka" 1 "$(grep -c '^Jumlah isian: 3 (gagal decrypt/validasi: 0)$' "$WORK/report.md")"
check "rata-rata komunikasi (4,2,4)" 1 "$(grep -c '^- Komunikasi: 3.33 (3 nilai)$' "$WORK/report.md")"
check "teks unicode utuh" 1 "$(grep -c '^emoji 🙂 dan "kutip"$' "$WORK/report.md")"

node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));const t=JSON.parse(require("fs").readFileSync(process.argv[2]));d[0].results.push({payload:JSON.stringify(t)});process.stdout.write(JSON.stringify(d))' "$WORK/export.json" "$WORK/tampered.json" > "$WORK/export-tampered.json"
printf '%s\n' "$PASSPHRASE" | "$WORK/kotak-masukan" open --private-key "$WORK/private-key.json" --export "$WORK/export-tampered.json" --wrangler-toml "$WORK/past.toml" > "$WORK/report2.md" 2>&1 && rc=0 || rc=$?
check "ciphertext diubah -> exit 1" 1 "$rc"
check "ciphertext diubah dihitung gagal" 1 "$(grep -c 'gagal decrypt/validasi: 1)' "$WORK/report2.md")"

printf '%s\n%s\n' "$PASSPHRASE" "$PASSPHRASE" | "$WORK/kotak-masukan" keygen --private-key "$WORK/other-key.json" --public-key-js "$WORK/other.js" >/dev/null
printf '%s\n' "$PASSPHRASE" | "$WORK/kotak-masukan" open --private-key "$WORK/other-key.json" --export "$WORK/export.json" --wrangler-toml "$WORK/past.toml" > "$WORK/report3.md" 2>&1 && rc=0 || rc=$?
check "private key lain tidak bisa decrypt" 1 "$(grep -c 'Jumlah isian: 0 (gagal decrypt/validasi: 3)' "$WORK/report3.md")"

check "server tidak menulis IP/isi ke log" 0 "$(grep -v 'Ready on' "$WORK/server.log" | grep -cE '127\.0\.0\.1|responsnya|X-Password|'"$PASSWORD" || true)"

# Server dijalankan ulang dengan CLOSES_AT lewat dan MAX_SUBMISSIONS = jumlah baris (3).
restart_server() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  printf 'PASSWORD_SHA256=%s\nCLOSES_AT=%s\nMAX_SUBMISSIONS=%s\n' "$PASSWORD_HASH" "$1" "$2" > .dev.vars
  npx wrangler pages dev public --port "$PORT" >>"$WORK/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 60); do
    if curl -s -o /dev/null "http://127.0.0.1:$PORT/api/status"; then break; fi
    sleep 0.5
  done
}
restart_server "2020-01-01T00:00:00+07:00" 500
check "pengisian sudah tutup" 410 "$(post "$PASSWORD" application/json "$WORK/c1.json")"
check "status closed=true" true "$(curl -s "http://127.0.0.1:$PORT/api/status" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).closed))')"
restart_server "2099-01-01T00:00:00+07:00" 3
check "database penuh" 507 "$(post "$PASSWORD" application/json "$WORK/c1.json")"
check "baris tetap 3 sesudah ditolak" 3 "$(npx wrangler d1 execute DB --local --json --command "SELECT COUNT(*) AS n FROM submissions" 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s)[0].results[0].n))')"

if [ "$FAILS" -ne 0 ]; then
  echo "TOTAL GAGAL: $FAILS"
  exit 1
fi
echo "SEMUA LULUS"
