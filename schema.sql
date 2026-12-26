-- Satu tabel, dua kolom. Tidak ada kolom waktu, IP, atau identitas.
-- WITHOUT ROWID + id UUID acak: urutan baris di disk mengikuti id acak,
-- bukan urutan masuk.
CREATE TABLE IF NOT EXISTS submissions (
  id      TEXT PRIMARY KEY NOT NULL,
  payload TEXT NOT NULL
) WITHOUT ROWID;
