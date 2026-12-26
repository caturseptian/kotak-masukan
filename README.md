# Kotak Masukan

Form anonim untuk memberi nilai, kritik, dan saran ke Tian. Satu sandi yang sama untuk semua pengisi, boleh mengisi berapa kali pun. Sebelum terkirim, pengisi melihat ringkasan dan wajib konfirmasi, karena isian yang sudah terkirim tidak bisa diedit atau dilihat lagi.

## Yang dijamin oleh kode di repository ini

1. **Isi di-encrypt di browser pengisi.** `public/encrypt.js` memakai WebCrypto bawaan browser (ECDH P-256 + HKDF-SHA256 + AES-256-GCM) dengan public key Tian di `public/public-key.js`. Yang dikirim ke server hanya ciphertext. Private key ada di laptop Tian saja, tidak pernah di server atau di repository, dan berkasnya di-encrypt dengan passphrase (PBKDF2-SHA256 600.000 iterasi + AES-256-GCM). Membuka isian butuh berkas private key DAN passphrase.
2. **Bisa dicek sendiri.** Halaman hanya memuat berkas dari domainnya sendiri (CSP `default-src 'none'`, tanpa CDN, font, analytics, atau pelacak). Buka "View Source" atau DevTools > Network, lalu bandingkan dengan berkas di `public/`.
3. **Server tidak menyimpan identitas.** `functions/api/submit.js` hanya menyimpan id acak (UUID) dan ciphertext. Tidak ada IP, jam kirim, user agent, cookie, atau sandi yang disimpan. Function itu tidak memanggil `console.log` sama sekali. Tabel D1 hanya punya dua kolom: `id` dan `payload` (`schema.sql`).
4. **Urutan masuk tidak terlihat.** Tabel `WITHOUT ROWID` dengan id acak, dan `kotak-masukan open` mengacak urutan tampilan isian dengan `crypto/rand`.
5. **Sandi tidak ada di repository.** Server hanya memegang hash SHA-256 sandi sebagai secret Cloudflare.
6. **Dibuka sesudah tutup.** `kotak-masukan open` menolak decrypt sebelum `CLOSES_AT` di `wrangler.toml`.

## Yang TIDAK bisa dijamin oleh kode

Supaya jujur:

- **Cloudflare** sebagai platform menerima IP setiap request, sama seperti website mana pun. Kalau ini masih mengganggu, isi lewat data seluler atau VPN.
- **Dashboard Cloudflare** menampilkan ke pemilik akun jumlah request per waktu (tanpa isi). Karena itu Tian berjanji membuka semua isian sekaligus sesudah tutup, dan semua orang boleh mengisi berkali-kali.
- **Kode server yang berjalan** tidak bisa dilihat langsung oleh pengisi. Yang bisa dilihat dan dicek adalah kode browser, dan kode browser itulah yang meng-encrypt isi sebelum dikirim. Jadi server tidak pernah bisa membaca isi, apa pun kode server-nya.
- **Gaya tulisan dan cerita yang spesifik** bisa membuat penulisnya ketahuan. Tulis dengan bahasa umum kalau mau aman.

## Untuk Tian: setup sekali

```sh
npm ci
go build -o kotak-masukan ./cmd/kotak-masukan

# 1. Key pair. Meminta passphrase dua kali (min. 12 karakter).
#    Private key terenkripsi -> ~/.local/share/kotak-masukan/private-key.json (0600).
#    Backup berkas itu dan ingat passphrase-nya; tanpa keduanya isian tidak bisa dibuka.
./kotak-masukan keygen

# 2. Atur CLOSES_AT di wrangler.toml.

# 3. Database D1, lalu isi database_id di wrangler.toml dengan id yang muncul.
npx wrangler d1 create kotak-masukan
npx wrangler d1 execute DB --remote --file schema.sql

# 4. Project Pages + deploy pertama.
# wrangler 4.170+: pembuatan project Pages klasik pertama kali butuh --force.
npx wrangler pages project create kotak-masukan --production-branch main --force
npx wrangler pages deploy public --project-name kotak-masukan --branch main

# 5. Sandi pengisi: diketik tanpa echo, hanya hash-nya yang dikirim ke Cloudflare,
#    lalu deploy ulang dan cek sandi berlaku (sandi salah -> 403, sandi benar -> 400
#    tanpa menyimpan data).
./scripts/set-password.sh https://kotak-masukan.pages.dev
```

## Membuka isian (sesudah CLOSES_AT)

```sh
npx wrangler d1 execute DB --remote --json --command "SELECT payload FROM submissions" > export.json
./kotak-masukan open --export export.json > hasil.md   # meminta passphrase
rm export.json
```

## Uji lokal

```sh
./test/e2e.sh
```

Script ini menjalankan `wrangler pages dev` dengan D1 lokal, meng-encrypt isian dengan `public/encrypt.js` yang sama dengan browser (lewat Node), lalu decrypt dengan CLI Go. Yang dicek: passphrase private key (benar/salah/tidak sama/pendek), sandi benar/salah, validasi bentuk kiriman, batas ukuran, method selain POST, pengisian sudah tutup, database penuh, ciphertext yang diubah, private key lain, dan log server tanpa IP.
