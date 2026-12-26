-- Isian: dua kolom. Tidak ada kolom waktu, IP, atau identitas.
-- WITHOUT ROWID + id UUID acak: urutan baris di disk mengikuti id acak,
-- bukan urutan masuk.
CREATE TABLE IF NOT EXISTS submissions (
  id      TEXT PRIMARY KEY NOT NULL,
  payload TEXT NOT NULL
) WITHOUT ROWID;

-- Hasil setup di /setup.html: tepat satu baris (id = 1), diisi sekali, tidak bisa ditimpa.
-- Tidak ada kode isi atau kode baca di sini, hanya hash token dan bahan terenkripsi.
CREATE TABLE IF NOT EXISTS settings (
  id                    INTEGER PRIMARY KEY CHECK (id = 1),
  public_key            TEXT NOT NULL,
  fill_token_salt       TEXT NOT NULL,
  fill_token_sha256     TEXT NOT NULL,
  read_token_salt       TEXT NOT NULL,
  read_token_sha256     TEXT NOT NULL,
  encrypted_private_key TEXT NOT NULL
);
