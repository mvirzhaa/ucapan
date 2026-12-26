CREATE TABLE IF NOT EXISTS ucapan (
  slug_hash    BYTEA PRIMARY KEY,          -- HMAC alamat; alamat asli tidak disimpan
  salt         BYTEA NOT NULL,             -- salt untuk penurunan kunci di browser
  auth_hash    BYTEA NOT NULL,             -- HMAC bukti kata sandi (butuh MASTER_KEY)
  share_enc    BYTEA NOT NULL,             -- separuh kunci, dibungkus MASTER_KEY
  iv           BYTEA NOT NULL,
  data         BYTEA,                      -- isi terenkripsi AES-256-GCM; NULL jika dihapus
  open_at      TIMESTAMPTZ NOT NULL,
  close_at     TIMESTAMPTZ,
  downloadable BOOLEAN NOT NULL,
  seal         BYTEA NOT NULL,             -- MAC atas aturan, agar tidak bisa diubah di database
  status       TEXT NOT NULL DEFAULT 'aktif' CHECK (status IN ('aktif','dikirim','habis')),
  claimed_at   TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
