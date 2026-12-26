#!/usr/bin/env bash
# Uji end-to-end di lokal: wrangler pages dev + D1 lokal. Semua kripto dijalankan dengan
# modul yang sama persis dengan halaman web, lewat Node:
#   - public/keygen.js  (halaman /setup.html)
#   - public/encrypt.js (halaman isi)
#   - public/decrypt.js (token kode isi/baca, halaman baca)
set -euo pipefail

cd "$(dirname "$0")/.."
PORT=8788
WORK="$(mktemp -d /tmp/kotak-masukan-test.XXXXXX)"
SETUP_TOKEN="uji-setup-$(openssl rand -hex 16)"
FILL_CODE="uji-kode-isi-$(openssl rand -hex 6)"
READ_CODE="uji-kode-baca-$(openssl rand -hex 8)"
SERVER_PID=""
FAILS=0

if lsof -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "port $PORT sudah dipakai, berhenti" >&2
  exit 1
fi

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -f .dev.vars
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

json_field() {
  # json_field <berkas> <ekspresi JS atas variabel d>
  node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));console.log(eval(process.argv[2]))' "$1" "$2"
}

d1() {
  # d1 <SQL> -> JSON hasil
  npx wrangler d1 execute DB --local --json --command "$1" 2>/dev/null
}

start_server() {
  # start_server <CLOSES_AT> <MAX_SUBMISSIONS>
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  {
    printf 'SETUP_TOKEN_SHA256=%s\n' "$(printf '%s' "$SETUP_TOKEN" | shasum -a 256 | cut -d' ' -f1)"
    printf 'CLOSES_AT=%s\n' "$1"
    printf 'MAX_SUBMISSIONS=%s\n' "$2"
  } > .dev.vars
  npx wrangler pages dev public --port "$PORT" >>"$WORK/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 60); do
    if curl -s -o /dev/null "http://127.0.0.1:$PORT/api/config"; then break; fi
    sleep 0.5
  done
}

BASE="http://127.0.0.1:$PORT"

rm -rf .wrangler/state
npx wrangler d1 execute DB --local --file schema.sql >/dev/null 2>&1
start_server "2099-01-01T00:00:00+07:00" 500

# --- sebelum setup ----------------------------------------------------------
curl -s "$BASE/api/config" > "$WORK/config0.json"
check "config: belum di-setup" "false null" "$(json_field "$WORK/config0.json" 'd.configured+" "+d.publicKey')"
check "submit sebelum setup" 503 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/submit" -H 'X-Fill-Token: '"$(printf '%064d' 0)" -H 'Content-Type: application/json' --data '{}')"
check "read sebelum setup" 503 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/read" -H 'X-Read-Token: '"$(printf '%064d' 0)")"

# --- setup ------------------------------------------------------------------
check "keygen: kode isi pendek ditolak" "kode isi minimal 12 karakter" "$(node test/setup-node.mjs "pendek" "$READ_CODE" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).error))')"
check "keygen: kode baca pendek ditolak" "kode baca minimal 16 karakter" "$(node test/setup-node.mjs "$FILL_CODE" "kode-baca-15-ch" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).error))')"
check "keygen: kode baca = kode isi ditolak" "kode baca wajib berbeda dari kode isi" "$(node test/setup-node.mjs "$READ_CODE" "$READ_CODE" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).error))')"

node test/setup-node.mjs "$FILL_CODE" "$READ_CODE" > "$WORK/setup.json"
check "payload setup tanpa kode isi polos" 0 "$(grep -c "$FILL_CODE" "$WORK/setup.json" || true)"
check "payload setup tanpa kode baca polos" 0 "$(grep -c "$READ_CODE" "$WORK/setup.json" || true)"

setup_post() {
  # setup_post <setup token> <berkas body> -> HTTP status
  curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/setup" -H "X-Setup-Token: $1" -H 'Content-Type: application/json' --data-binary "@$2"
}
check "setup token salah" 403 "$(setup_post "token-salah" "$WORK/setup.json")"
check "setup tanpa token" 403 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/setup" -H 'Content-Type: application/json' --data-binary "@$WORK/setup.json")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.extra=1;process.stdout.write(JSON.stringify(d))' "$WORK/setup.json" > "$WORK/setup-bad1.json"
check "setup field tambahan" 400 "$(setup_post "$SETUP_TOKEN" "$WORK/setup-bad1.json")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.readTokenSha256="xyz";process.stdout.write(JSON.stringify(d))' "$WORK/setup.json" > "$WORK/setup-bad2.json"
check "setup hash tidak valid" 400 "$(setup_post "$SETUP_TOKEN" "$WORK/setup-bad2.json")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.readTokenSalt=d.fillTokenSalt;process.stdout.write(JSON.stringify(d))' "$WORK/setup.json" > "$WORK/setup-bad3.json"
check "setup salt kembar" 400 "$(setup_post "$SETUP_TOKEN" "$WORK/setup-bad3.json")"
check "setting masih kosong sesudah setup gagal" 0 "$(d1 "SELECT COUNT(*) AS n FROM settings" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s)[0].results[0].n))')"
check "setup benar" 204 "$(setup_post "$SETUP_TOKEN" "$WORK/setup.json")"

node test/setup-node.mjs "uji-kode-isi-penyerobot" "uji-kode-baca-penyerobot-1" > "$WORK/setup2.json"
check "setup kedua ditolak walau token benar" 409 "$(setup_post "$SETUP_TOKEN" "$WORK/setup2.json")"
check "GET /api/setup ditolak" 405 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/setup")"

curl -s "$BASE/api/config" > "$WORK/config.json"
check "config: sudah di-setup, public key = hasil setup" "true $(json_field "$WORK/setup.json" 'd.publicKey')" "$(json_field "$WORK/config.json" 'd.configured+" "+d.publicKey')"
check "config: tidak membocorkan hash/private key" 0 "$(grep -cE 'Sha256|encrypted|sha256' "$WORK/config.json" || true)"
d1 "SELECT * FROM settings" > "$WORK/settings.json"
check "settings tanpa kode isi/baca polos" 0 "$(grep -cE "$FILL_CODE|$READ_CODE" "$WORK/settings.json" || true)"
check "settings tetap milik setup pertama" "$(json_field "$WORK/setup.json" 'd.publicKey')" "$(json_field "$WORK/settings.json" 'd[0].results[0].public_key')"

PUBLIC_KEY="$(json_field "$WORK/config.json" 'd.publicKey')"
FILL_TOKEN="$(node test/token-node.mjs "$FILL_CODE" "$(json_field "$WORK/config.json" 'd.fillTokenSalt')")"
READ_TOKEN="$(node test/token-node.mjs "$READ_CODE" "$(json_field "$WORK/config.json" 'd.readTokenSalt')")"
WRONG_FILL_TOKEN="$(node test/token-node.mjs "kode-isi-yang-salah" "$(json_field "$WORK/config.json" 'd.fillTokenSalt')")"
READ_CODE_AS_FILL="$(node test/token-node.mjs "$READ_CODE" "$(json_field "$WORK/config.json" 'd.fillTokenSalt')")"
WRONG_READ_TOKEN="$(node test/token-node.mjs "kode-baca-yang-salah" "$(json_field "$WORK/config.json" 'd.readTokenSalt')")"
FILL_CODE_AS_READ="$(node test/token-node.mjs "$FILL_CODE" "$(json_field "$WORK/config.json" 'd.readTokenSalt')")"

# --- isi ------------------------------------------------------------------
PLAIN_1='{"ratings":{"communication":4,"direction":null,"incident_response":5,"openness":2,"technical":5,"leadership":3,"attitude":4},"keep":"responsnya cepat","change":"rapat terlalu panjang","other":"semangat"}'
PLAIN_2='{"ratings":{"communication":2,"direction":3,"incident_response":null,"openness":null,"technical":null,"leadership":null,"attitude":null},"keep":"","change":"emoji 🙂 dan \"kutip\"","other":""}'
node test/encrypt-node.mjs "$PUBLIC_KEY" "$PLAIN_1" > "$WORK/c1.json"
node test/encrypt-node.mjs "$PUBLIC_KEY" "$PLAIN_2" > "$WORK/c2.json"

post() {
  # post <fill token> <content-type> <berkas body> -> HTTP status
  curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/submit" -H "X-Fill-Token: $1" -H "Content-Type: $2" --data-binary "@$3"
}

check "isian 1 kode isi benar" 204 "$(post "$FILL_TOKEN" application/json "$WORK/c1.json")"
check "isian 2 kode isi benar" 204 "$(post "$FILL_TOKEN" application/json "$WORK/c2.json")"
check "isian 1 dikirim ulang (boleh berkali-kali)" 204 "$(post "$FILL_TOKEN" application/json "$WORK/c1.json")"
check "kode isi salah" 403 "$(post "$WRONG_FILL_TOKEN" application/json "$WORK/c1.json")"
check "kode isi polos di header ditolak" 403 "$(post "$FILL_CODE" application/json "$WORK/c1.json")"
check "tanpa kode isi" 403 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/submit" -H 'Content-Type: application/json' --data-binary "@$WORK/c1.json")"
check "kode baca tidak bisa dipakai sebagai kode isi" 403 "$(post "$READ_CODE_AS_FILL" application/json "$WORK/c1.json")"
check "read token tidak bisa dipakai sebagai fill token" 403 "$(post "$READ_TOKEN" application/json "$WORK/c1.json")"
check "content-type salah" 415 "$(post "$FILL_TOKEN" text/plain "$WORK/c1.json")"
printf 'bukan json' > "$WORK/bad1"
check "body bukan JSON" 400 "$(post "$FILL_TOKEN" application/json "$WORK/bad1")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.extra="x";process.stdout.write(JSON.stringify(d))' "$WORK/c1.json" > "$WORK/bad2"
check "field tambahan" 400 "$(post "$FILL_TOKEN" application/json "$WORK/bad2")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.v=2;process.stdout.write(JSON.stringify(d))' "$WORK/c1.json" > "$WORK/bad3"
check "versi salah" 400 "$(post "$FILL_TOKEN" application/json "$WORK/bad3")"
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));d.ct="AAAA";process.stdout.write(JSON.stringify(d))' "$WORK/c1.json" > "$WORK/bad4"
check "ciphertext terlalu pendek" 400 "$(post "$FILL_TOKEN" application/json "$WORK/bad4")"
head -c 120000 /dev/zero | tr '\0' 'a' > "$WORK/bad5"
check "body terlalu besar" 413 "$(post "$FILL_TOKEN" application/json "$WORK/bad5")"
# Isian terpanjang yang bisa dibuat halaman: 3 kotak x 6000 karakter 3-byte UTF-8.
node -e 'const t="€".repeat(6000);process.stdout.write(JSON.stringify({ratings:{communication:null,direction:null,incident_response:null,openness:null,technical:null,leadership:null,attitude:null},keep:t,change:t,other:t}))' > "$WORK/long.txt"
node test/encrypt-node.mjs "$PUBLIC_KEY" "$(cat "$WORK/long.txt")" > "$WORK/long.json"
check "isian terpanjang (3 x 6000 karakter 3-byte) diterima" 204 "$(post "$FILL_TOKEN" application/json "$WORK/long.json")"
check "GET /api/submit ditolak" 405 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/submit")"

# Ciphertext yang diubah 1 karakter: server menerimanya (server tidak bisa decrypt),
# tapi decrypt di halaman baca wajib menghitungnya sebagai gagal.
node -e 'const d=JSON.parse(require("fs").readFileSync(process.argv[1]));const c=d.ct;d.ct=c.slice(0,10)+(c[10]==="A"?"B":"A")+c.slice(11);process.stdout.write(JSON.stringify(d))' "$WORK/c2.json" > "$WORK/tampered.json"
check "ciphertext diubah diterima server" 204 "$(post "$FILL_TOKEN" application/json "$WORK/tampered.json")"

d1 "SELECT payload FROM submissions" > "$WORK/export.json"
check "jumlah baris di D1" 5 "$(json_field "$WORK/export.json" 'd[0].results.length')"
check "kolom submissions hanya id,payload" "id,payload" "$(d1 "SELECT group_concat(name) AS c FROM pragma_table_info('submissions')" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s)[0].results[0].c))')"
check "plaintext tidak ada di D1" 0 "$(grep -c 'responsnya cepat' "$WORK/export.json" || true)"

# --- baca sebelum tutup ---------------------------------------------------
read_status() {
  # read_status <token atau kosong> -> HTTP status, body ke $WORK/read.json
  if [ -z "$1" ]; then
    curl -s -o "$WORK/read.json" -w '%{http_code}' -X POST "$BASE/api/read"
  else
    curl -s -o "$WORK/read.json" -w '%{http_code}' -X POST "$BASE/api/read" -H "X-Read-Token: $1"
  fi
}
check "baca tanpa token" 403 "$(read_status "")"
check "baca token salah" 403 "$(read_status "$WRONG_READ_TOKEN")"
check "baca dengan kode isi" 403 "$(read_status "$FILL_CODE_AS_READ")"
check "baca dengan fill token" 403 "$(read_status "$FILL_TOKEN")"
check "baca token bukan hex" 403 "$(read_status "zz$(printf '%062d' 0)")"
check "baca token benar sebelum tutup" 425 "$(read_status "$READ_TOKEN")"
check "sebelum tutup tidak ada ciphertext di jawaban" 0 "$(grep -c 'payloads' "$WORK/read.json" || true)"
check "GET /api/read ditolak" 405 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/read")"

# --- sesudah tutup ----------------------------------------------------------
start_server "2020-01-01T00:00:00+07:00" 500
check "pengisian sudah tutup" 410 "$(post "$FILL_TOKEN" application/json "$WORK/c1.json")"
check "config closed=true" true "$(curl -s "$BASE/api/config" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).closed))')"
check "baca token salah sesudah tutup" 403 "$(read_status "$WRONG_READ_TOKEN")"
check "baca dengan kode isi sesudah tutup" 403 "$(read_status "$FILL_CODE_AS_READ")"
check "baca token benar sesudah tutup" 200 "$(read_status "$READ_TOKEN")"
check "jawaban baca berisi 5 ciphertext" 5 "$(json_field "$WORK/read.json" 'd.payloads.length')"
check "jawaban baca tanpa plaintext" 0 "$(grep -c 'responsnya cepat' "$WORK/read.json" || true)"

node test/decrypt-node.mjs "$READ_CODE" "$WORK/read.json" "$PUBLIC_KEY" > "$WORK/opened.json"
check "decrypt.js: 4 isian terbuka, 1 gagal (diubah)" "4 1" "$(json_field "$WORK/opened.json" 'd.count+" "+d.failed')"
check "decrypt.js: isian 1 utuh (2x)" 2 "$(json_field "$WORK/opened.json" 'd.submissions.filter(s=>s.keep==="responsnya cepat"&&s.change==="rapat terlalu panjang"&&s.other==="semangat"&&s.ratings.communication===4&&s.ratings.direction===null).length')"
check "decrypt.js: isian terpanjang utuh" 1 "$(json_field "$WORK/opened.json" 'd.submissions.filter(s=>s.keep.length===6000&&s.change.length===6000&&s.other===s.keep&&s.keep==="€".repeat(6000)).length')"
check "decrypt.js: unicode utuh" 1 "$(json_field "$WORK/opened.json" 'd.submissions.filter(s=>s.change==="emoji 🙂 dan \"kutip\"").length')"
check "decrypt.js: kode baca salah ditolak" "kode baca salah" "$(node test/decrypt-node.mjs "kode-baca-yang-salah" "$WORK/read.json" "$PUBLIC_KEY" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).error))' || true)"
check "decrypt.js: kode isi tidak bisa membuka" "kode baca salah" "$(node test/decrypt-node.mjs "$FILL_CODE" "$WORK/read.json" "$PUBLIC_KEY" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).error))' || true)"

# Private key dari setup lain (kode baca sama) tidak bisa membuka isian ini.
node test/setup-node.mjs "$FILL_CODE" "$READ_CODE" > "$WORK/setup-other.json"
node -e 'const fs=require("fs");const d=JSON.parse(fs.readFileSync(process.argv[1]));d.encryptedKey=JSON.parse(fs.readFileSync(process.argv[2])).encryptedPrivateKey;process.stdout.write(JSON.stringify(d))' "$WORK/read.json" "$WORK/setup-other.json" > "$WORK/read-other.json"
node test/decrypt-node.mjs "$READ_CODE" "$WORK/read-other.json" "$(json_field "$WORK/setup-other.json" 'd.publicKey')" > "$WORK/opened-other.json" || true
check "private key lain tidak bisa decrypt" "0 5" "$(json_field "$WORK/opened-other.json" 'd.count+" "+d.failed')"

check "server tidak menulis IP/isi/kode/token ke log" 0 "$(grep -v 'Ready on' "$WORK/server.log" | grep -cE '127\.0\.0\.1|responsnya|X-Fill-Token|X-Read-Token|X-Setup-Token|'"$FILL_CODE|$READ_CODE|$FILL_TOKEN|$READ_TOKEN|$SETUP_TOKEN" || true)"

# --- penuh ------------------------------------------------------------------
start_server "2099-01-01T00:00:00+07:00" 5
check "database penuh" 507 "$(post "$FILL_TOKEN" application/json "$WORK/c1.json")"
check "baris tetap 5 sesudah ditolak" 5 "$(d1 "SELECT COUNT(*) AS n FROM submissions" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s)[0].results[0].n))')"

if [ "$FAILS" -ne 0 ]; then
  echo "TOTAL GAGAL: $FAILS"
  exit 1
fi
echo "SEMUA LULUS"
