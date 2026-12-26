#!/usr/bin/env bash
# Set sandi pengisi, deploy ulang, lalu buktikan sandi berlaku di URL produksi.
#
# Pakai (dari akar repository):
#   ./scripts/set-password.sh https://<project>.pages.dev
#
# Sandi diketik tanpa echo, dua kali. Yang dikirim ke Cloudflare hanya hash SHA-256-nya
# (secret PASSWORD_SHA256). Sandi tidak ditulis ke berkas, history, atau argumen proses:
# header uji dibaca curl dari berkas sementara mode 0600 yang langsung dihapus.
#
# Aturan sandi:
#   - minimal 12 karakter;
#   - hanya karakter ASCII yang bisa dicetak (huruf, angka, simbol, spasi di tengah).
#     Browser menolak header berisi karakter non-ASCII dan memangkas spasi di ujung,
#     jadi sandi seperti itu tidak akan pernah cocok.
set -euo pipefail

PROJECT="kotak-masukan"

if [ "$#" -ne 1 ]; then
  echo "pakai: $0 https://<project>.pages.dev" >&2
  exit 2
fi
URL="${1%/}"
if [[ ! "$URL" =~ ^https://[a-z0-9.-]+$ ]]; then
  echo "galat: URL wajib https://<host> tanpa path" >&2
  exit 2
fi

cd "$(dirname "$0")/.."

IFS= read -rsp "Sandi untuk pengisi: " PASSWORD
echo
IFS= read -rsp "Ulangi sandi: " PASSWORD_AGAIN
echo
if [ "$PASSWORD" != "$PASSWORD_AGAIN" ]; then
  echo "galat: sandi tidak sama" >&2
  exit 1
fi
if [ "${#PASSWORD}" -lt 12 ]; then
  echo "galat: sandi minimal 12 karakter" >&2
  exit 1
fi
if [[ ! "$PASSWORD" =~ ^[!-~]([\ -~]*[!-~])?$ ]]; then
  echo "galat: sandi hanya boleh karakter ASCII yang bisa dicetak, tanpa spasi di awal/akhir" >&2
  exit 1
fi
if [ "${#PASSWORD}" -gt 200 ]; then
  echo "galat: sandi maksimal 200 karakter" >&2
  exit 1
fi

HASH="$(printf '%s' "$PASSWORD" | shasum -a 256 | cut -d' ' -f1)"
if [[ ! "$HASH" =~ ^[0-9a-f]{64}$ ]]; then
  echo "galat: hash SHA-256 tidak valid" >&2
  exit 1
fi

echo "1/3 Set secret PASSWORD_SHA256 ..."
printf '%s' "$HASH" | npx wrangler pages secret put PASSWORD_SHA256 --project-name "$PROJECT"

echo "2/3 Deploy ulang supaya secret berlaku ..."
npx wrangler pages deploy public --project-name "$PROJECT" --branch main

echo "3/3 Cek sandi di $URL ..."
HEADERS="$(mktemp)"
chmod 600 "$HEADERS"
trap 'rm -f "$HEADERS"' EXIT
printf 'X-Password: %s\nContent-Type: application/json\n' "$PASSWORD" > "$HEADERS"

# Sandi benar + body tidak valid -> 400 (lolos cek sandi, ditolak validasi, TIDAK ada
# baris yang disimpan). Sandi salah -> 403.
for _ in $(seq 1 30); do
  WRONG="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/api/submit" -H 'X-Password: sandi-salah-untuk-cek' -H 'Content-Type: application/json' --data '{}')"
  RIGHT="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/api/submit" -H "@$HEADERS" --data '{}')"
  if [ "$WRONG" = "403" ] && [ "$RIGHT" = "400" ]; then
    echo "LULUS: sandi salah -> 403, sandi benar -> 400 (lolos cek sandi, tidak ada data tersimpan)"
    exit 0
  fi
  sleep 2
done
echo "GAGAL: sandi salah -> $WRONG (harus 403), sandi benar -> $RIGHT (harus 400)" >&2
exit 1
