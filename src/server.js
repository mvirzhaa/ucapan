'use strict';
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');

const MASTER = Buffer.from(process.env.MASTER_KEY || '', 'hex');
if (MASTER.length !== 32) {
  console.error('MASTER_KEY harus 64 karakter heksa. Buat dengan: npm run keygen');
  process.exit(1);
}
const MAX_MB = Number(process.env.MAX_MB || 50);
const MAX_BYTES = MAX_MB * 1024 * 1024;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
pool.on('error', (e) => console.error('PostgreSQL:', e.message));

// ---------- kriptografi sisi server ----------
const subKey = (label) => Buffer.from(crypto.hkdfSync('sha256', MASTER, 'ucapan-v1', label, 32));
const K_SLUG = subKey('slug'), K_AUTH = subKey('auth'), K_WRAP = subKey('wrap'),
  K_SEAL = subKey('seal'), K_FAKE = subKey('fake');
const mac = (key, ...parts) => crypto.createHmac('sha256', key).update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();

function wrap(plain, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', K_WRAP, iv).setAAD(Buffer.from(aad));
  const body = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]);
}
function unwrap(blob, aad) {
  const d = crypto.createDecipheriv('aes-256-gcm', K_WRAP, blob.subarray(0, 12))
    .setAAD(Buffer.from(aad)).setAuthTag(blob.subarray(12, 28));
  return Buffer.concat([d.update(blob.subarray(28)), d.final()]);
}
const seal = (r) => mac(K_SEAL, [
  r.slug_hash.toString('hex'), r.open_at.toISOString(),
  r.close_at ? r.close_at.toISOString() : '-', r.downloadable ? '1' : '0',
].join('|'));

// ---------- bantuan ----------
const SLUG_RE = /^[a-z0-9][a-z0-9-]{2,59}$/;
function slugHash(slug) {
  if (typeof slug !== 'string' || !SLUG_RE.test(slug)) throw fail(400, 'Alamat ucapan: 3-60 karakter, huruf kecil, angka, atau tanda hubung.');
  return mac(K_SLUG, slug);
}
function fail(status, message, extra) { return Object.assign(new Error(message), { status, extra }); }
function bytes(b64, len) {
  const b = Buffer.from(String(b64 || ''), 'base64');
  if (b.length !== len) throw fail(400, 'Data tidak lengkap.');
  return b;
}
const wrapAsync = (fn) => (req, res, next) => fn(req, res, next).catch(next);

// Pembatas percobaan sederhana (di memori; cukup untuk satu proses)
const hits = new Map();
function limit(key, max, windowMs) {
  const now = Date.now();
  let h = hits.get(key);
  if (!h || h.until < now) { h = { n: 0, until: now + windowMs }; hits.set(key, h); }
  if (++h.n > max) throw fail(429, `Terlalu banyak percobaan. Coba lagi ${Math.ceil((h.until - now) / 60000)} menit lagi.`);
}

const app = express();
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'self'; media-src 'self' blob:; frame-src https://www.youtube-nocookie.com; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
  });
  next();
});
app.use(express.static(path.join(__dirname, '..', 'public')));
app.get('/vendor/qrcode.js', (req, res) => res.sendFile(require.resolve('qrcode-generator')));
const json = express.json({ limit: '10kb' });

app.get('/api/config', (req, res) => res.json({ maxMb: MAX_MB }));

// Langkah 1 membuat: server menyiapkan separuh kunci + tiket bertanda tangan
app.post('/api/init', json, wrapAsync(async (req, res) => {
  limit(`init:${req.ip}`, 30, 3600e3);
  const hash = slugHash(req.body.slug);
  const used = await pool.query('SELECT 1 FROM ucapan WHERE slug_hash=$1', [hash]);
  if (used.rowCount) throw fail(409, 'Alamat ucapan sudah dipakai. Pilih yang lain.');
  const share = crypto.randomBytes(32);
  const exp = Buffer.alloc(8); exp.writeBigUInt64BE(BigInt(Date.now() + 3600e3));
  const ticket = wrap(Buffer.concat([hash, share, exp]), 'ticket');
  res.json({ share: share.toString('base64'), ticket: ticket.toString('base64') });
}));

// Langkah 2 membuat: terima isi yang SUDAH terenkripsi
app.post('/api/create',
  (req, res, next) => { try { limit(`create:${req.ip}`, 20, 3600e3); next(); } catch (e) { next(e); } },
  express.raw({ type: 'application/octet-stream', limit: MAX_BYTES + 1024 * 1024 }),
  wrapAsync(async (req, res) => {
    let meta, t;
    try {
      meta = JSON.parse(Buffer.from(req.get('x-meta') || '', 'base64').toString('utf8'));
      t = unwrap(Buffer.from(meta.ticket, 'base64'), 'ticket');
    } catch { throw fail(400, 'Permintaan tidak sah. Muat ulang halaman.'); }
    const hash = t.subarray(0, 32), share = t.subarray(32, 64);
    if (Number(t.readBigUInt64BE(64)) < Date.now()) throw fail(400, 'Sesi pembuatan kedaluwarsa. Coba lagi.');
    if (!Buffer.isBuffer(req.body) || req.body.length < 16) throw fail(400, 'Isi ucapan kosong.');

    const openAt = new Date(meta.openAt);
    const closeAt = meta.closeAt ? new Date(meta.closeAt) : null;
    if (isNaN(openAt)) throw fail(400, 'Tanggal buka tidak sah.');
    if (closeAt && (isNaN(closeAt) || closeAt <= openAt)) throw fail(400, 'Tanggal tutup harus setelah tanggal buka.');
    if (closeAt && closeAt <= new Date()) throw fail(400, 'Tanggal tutup sudah lewat.');

    const row = { slug_hash: hash, open_at: openAt, close_at: closeAt, downloadable: meta.downloadable === true };
    try {
      await pool.query(
        `INSERT INTO ucapan (slug_hash,salt,auth_hash,share_enc,iv,data,open_at,close_at,downloadable,seal)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [hash, bytes(meta.salt, 16), mac(K_AUTH, hash, bytes(meta.auth, 32)), wrap(share, hash), bytes(meta.iv, 12),
          req.body, openAt, closeAt, row.downloadable, seal(row)]);
    } catch (e) {
      if (e.code === '23505') throw fail(409, 'Alamat ucapan sudah dipakai.');
      throw e;
    }
    res.status(201).json({ ok: true });
  }));

// Membuka langkah 1: ambil salt. Alamat yang tidak ada diberi salt palsu yang konsisten.
app.post('/api/challenge', json, wrapAsync(async (req, res) => {
  limit(`challenge:${req.ip}`, 60, 900e3);
  const hash = slugHash(req.body.slug);
  const q = await pool.query('SELECT salt FROM ucapan WHERE slug_hash=$1', [hash]);
  const salt = q.rowCount ? q.rows[0].salt : mac(K_FAKE, hash).subarray(0, 16);
  res.json({ salt: salt.toString('base64') });
}));

// Membuka langkah 2: verifikasi sandi, lalu tanggal, baru serahkan isi + separuh kunci
app.post('/api/open', json, wrapAsync(async (req, res) => {
  const hash = slugHash(req.body.slug);
  const tryKey = `open:${req.ip}:${hash.toString('hex')}`;
  limit(tryKey, 8, 900e3);
  const proof = mac(K_AUTH, hash, bytes(req.body.auth, 32));
  const q = await pool.query(
    'SELECT slug_hash,auth_hash,open_at,close_at,downloadable,seal,status FROM ucapan WHERE slug_hash=$1', [hash]);
  const r = q.rows[0];
  if (!r || !crypto.timingSafeEqual(proof, r.auth_hash)) throw fail(401, 'Alamat ucapan atau kata sandi salah.');
  hits.delete(tryKey);
  if (!crypto.timingSafeEqual(seal(r), r.seal)) throw fail(409, 'Aturan ucapan ini telah diubah di luar aplikasi. Ucapan dikunci.');

  const now = new Date();
  if (now < r.open_at) throw fail(403, 'Belum waktunya dibuka.', { openAt: r.open_at });
  if (r.close_at && now > r.close_at) throw fail(410, 'Masa buka ucapan ini sudah berakhir.');
  if (r.status === 'habis') throw fail(410, 'Ucapan ini hanya bisa ditayangkan 1 kali dan sudah pernah dibuka.');

  // Ambil isi. Untuk sekali-tayang, klaim secara atomik agar dua orang tidak bisa membuka bersamaan.
  const sql = r.downloadable
    ? `SELECT share_enc,iv,data FROM ucapan WHERE slug_hash=$1`
    : `UPDATE ucapan SET status='dikirim', claimed_at=now()
        WHERE slug_hash=$1 AND (status='aktif' OR (status='dikirim' AND claimed_at < now() - interval '15 minutes'))
        RETURNING share_enc,iv,data`;
  const got = (await pool.query(sql, [hash])).rows[0];
  if (!got || !got.data) throw fail(409, 'Ucapan sedang dibuka di perangkat lain.');

  if (!r.downloadable) {
    let sent = false;
    res.on('finish', () => {
      sent = true;
      // Terkirim: hapus isi dari database untuk selamanya
      pool.query(`UPDATE ucapan SET status='habis', data=NULL WHERE slug_hash=$1`, [hash]).catch((e) => console.error(e.message));
    });
    res.on('close', () => {
      if (!sent) pool.query(`UPDATE ucapan SET status='aktif' WHERE slug_hash=$1 AND status='dikirim'`, [hash]).catch((e) => console.error(e.message));
    });
  }
  res.set({
    'Content-Type': 'application/octet-stream',
    'X-Share': unwrap(got.share_enc, hash).toString('base64'),
    'X-Iv': got.iv.toString('base64'),
    'X-Downloadable': r.downloadable ? '1' : '0',
  });
  res.send(got.data);
}));

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err.type === 'entity.too.large') return res.status(413).json({ error: `Ukuran melebihi ${MAX_MB} MB.` });
  if (!err.status || err.status >= 500) console.error(err.message);
  res.status(err.status || 500).json({ error: err.status && err.status < 500 ? err.message : 'Terjadi kesalahan server.', ...err.extra });
});

// Bersihkan isi yang masa bukanya sudah lewat, dan penghitung lama
async function cleanup() {
  const now = Date.now();
  for (const [k, v] of hits) if (v.until < now) hits.delete(k);
  await pool.query(`UPDATE ucapan SET data=NULL, status='habis' WHERE close_at < now() AND data IS NOT NULL`);
}

(async () => {
  await pool.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  await cleanup();
  setInterval(() => cleanup().catch((e) => console.error(e.message)), 3600e3).unref();
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => console.log(`Ucapan berjalan di http://localhost:${port}`));
})().catch((e) => { console.error('Gagal start:', e.message); process.exit(1); });
