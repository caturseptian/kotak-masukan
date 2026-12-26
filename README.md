# Kotak Masukan

Form anonim untuk memberi kritik, saran, dan masukan ke Tian, utamanya dalam bentuk tulisan (kalimat dan paragraf), ditambah penilaian angka opsional.

- **Kode isi**: satu kode yang sama untuk semua pengisi, wajib diketik setiap kali mengirim. Boleh mengirim berkali-kali. Sebelum terkirim, pengisi melihat ringkasan dan wajib konfirmasi, karena isian yang sudah terkirim tidak bisa diedit atau dilihat lagi.
- **Kode baca**: hanya Tian yang tahu. Dipakai di `/read.html` sesudah pengisian ditutup.
- Kedua kode di-set Tian sendiri di `/setup.html` sesudah deploy pertama. Kedua kode tidak ada di repository, tidak dikirim ke server, dan tidak tersimpan di mana pun.

Halaman: `/` (isi), `/setup.html` (setup sekali), `/read.html` (baca).

## Yang dijamin oleh kode di repository ini

1. **Isian di-encrypt di browser pengisi.** `public/encrypt.js` memakai WebCrypto bawaan browser (ECDH P-256 + HKDF-SHA256 + AES-256-GCM) dengan public key hasil setup. Yang dikirim ke server hanya ciphertext.
2. **Kode isi dan kode baca tidak pernah dikirim.** Browser mengubah setiap kode menjadi token `hex(PBKDF2-SHA256(kode, salt, 600.000 iterasi))` (`public/decrypt.js`). Server hanya menyimpan SHA-256 dari token itu. Dari hash, token, dan salt, kode tidak bisa dihitung balik; satu-satunya cara adalah menebak, dengan biaya PBKDF2 600.000 iterasi per tebakan.
3. **Private key terkunci kode baca.** `/setup.html` (`public/keygen.js`) membuat key pair di browser Tian, lalu mengunci private key (PKCS#8) dengan AES-256-GCM, key-nya `PBKDF2-SHA256(kode baca, salt, 600.000)`. Server hanya menyimpan hasil terkunci itu. Private key polos tidak pernah keluar dari browser.
4. **Isian dibuka hanya di browser Tian.** `/api/read` hanya mengirim private key terkunci + ciphertext bila read token benar DAN pengisian sudah ditutup. Decrypt terjadi di browser (`public/read.js`). Server tidak pernah melihat isi tulisan.
5. **Server tidak menyimpan identitas.** Tabel `submissions` hanya punya `id` (UUID acak) dan `payload` (ciphertext). Tidak ada IP, jam kirim, user agent, atau cookie. Tidak ada `console.log` di Functions.
6. **Urutan masuk tidak terlihat.** Tabel `WITHOUT ROWID` dengan id acak, dan halaman baca mengacak urutan dengan `crypto.getRandomValues`.
7. **Setup hanya sekali.** `/api/setup` butuh setup token (Cloudflare hanya menyimpan SHA-256-nya di secret `SETUP_TOKEN_SHA256`) dan menolak selamanya sesudah baris `settings` ada.
8. **Tidak ada SQL injection.** Semua query teks tetap dengan parameter `?1, ?2, ...`.
9. **Bisa dicek sendiri.** Halaman hanya memuat berkas dari domainnya sendiri (CSP `default-src 'none'`, tanpa CDN, font, analytics, atau pelacak). Buka "View Source" atau DevTools > Network, lalu bandingkan dengan berkas di `public/`.

## Yang TIDAK bisa dijamin oleh kode

- **Cloudflare** sebagai platform menerima IP setiap request, sama seperti website mana pun. Kalau ini masih mengganggu, isi lewat data seluler atau VPN.
- **Dashboard Cloudflare** menampilkan ke pemilik akun jumlah request per waktu (tanpa isi). Karena itu semua orang boleh mengisi berkali-kali, dan isian baru bisa dibuka sesudah tutup.
- **Akun Cloudflare dan GitHub Tian.** Siapa pun yang menguasai akun itu bisa mengganti kode halaman. Akun wajib memakai 2FA.
- **Kode baca yang lemah** bisa ditebak oleh siapa pun yang memegang isi database. Kode baca minimal 16 karakter; pakai 4 sampai 5 kata acak.
- **Gaya tulisan dan cerita yang spesifik** bisa membuat penulisnya ketahuan. Tulis dengan bahasa umum kalau mau aman.

## Setup (sekali)

```sh
npm ci
npx wrangler d1 create kotak-masukan          # isi database_id di wrangler.toml
npx wrangler d1 execute DB --remote --file schema.sql
npx wrangler pages project create kotak-masukan --production-branch main --force   # wrangler 4.170+

# Setup token sekali pakai: disimpan di berkas 0600, hanya hash-nya ke Cloudflare.
install -d -m 700 ~/.local/share/kotak-masukan
openssl rand -hex 24 > ~/.local/share/kotak-masukan/setup-token.txt
chmod 600 ~/.local/share/kotak-masukan/setup-token.txt
tr -d '\n' < ~/.local/share/kotak-masukan/setup-token.txt | shasum -a 256 | cut -d' ' -f1 \
  | npx wrangler pages secret put SETUP_TOKEN_SHA256 --project-name kotak-masukan

npx wrangler pages deploy public --project-name kotak-masukan --branch main
```

Lalu Tian membuka `https://kotak-masukan.pages.dev/setup.html`, memasukkan setup token (isi berkas di atas), kode isi, dan kode baca. Sesudah setup, berkas setup token boleh dihapus.

Batas waktu ada di `wrangler.toml` (`CLOSES_AT`). Mengubahnya butuh deploy ulang.

## Uji lokal

```sh
./test/e2e.sh
```

Script ini menjalankan `wrangler pages dev` dengan D1 lokal dan memakai modul browser yang sama (`public/keygen.js`, `public/encrypt.js`, `public/decrypt.js`) lewat Node. Yang dicek antara lain: setup token salah/benar, setup kedua ditolak, kode isi dan kode baca tidak muncul di payload atau database, kode isi benar/salah, kode baca tidak bisa dipakai sebagai kode isi dan sebaliknya, validasi bentuk kiriman, isian terpanjang (3 × 6.000 karakter), baca sebelum tutup ditolak, decrypt isian utuh, ciphertext yang diubah gagal dibuka, private key lain gagal, log server tanpa IP/kode/token, dan database penuh.
