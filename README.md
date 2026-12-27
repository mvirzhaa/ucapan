# Ucapan

Menyimpan tulisan, video, dan audio terenkripsi yang baru bisa dibuka pada waktu yang ditentukan.

## Versi 2
Tampilan hitam-merah, animasi amplop, surat di kertas, unduh QR, link YouTube, dan musik pengiring.

### Memperbarui dari versi 1
1. Cadangkan database. JANGAN ganti `.env`, terutama `MASTER_KEY`.
2. Timpa berkas aplikasi dengan isi versi 2.
3. Jalankan `npm install` (ada paket baru), lalu restart aplikasi.
4. Skema database tidak berubah, jadi ucapan lama tetap bisa dibuka.

### Catatan
- QR berisi `alamat-web/#alamat-ucapan`. Buat ucapan dari domain resmi (bukan localhost) agar QR bisa dipakai penerima.
- Ganti musik dengan menimpa `public/musik.mp3`.
- Huruf Playfair Display dan Caveat berlisensi SIL OFL (lihat `public/fonts`).
- Video yang paling aman: MP4 (H.264). YouTube bisa menolak diputar jika pemiliknya melarang penyematan.

## Menjalankan
Perlu Node.js 22.9+ dan PostgreSQL 13+.

    # 1. Buat database (sebagai user postgres)
    psql -c "CREATE USER ucapan WITH PASSWORD 'ganti_password';"
    psql -c "CREATE DATABASE ucapan OWNER ucapan;"

    # 2. Pasang dan atur
    npm install
    cp .env.example .env
    npm run keygen          # salin hasilnya ke MASTER_KEY di .env
    npm start               # tabel dibuat otomatis

Buka http://localhost:3000

## Di server (wajib HTTPS)
Enkripsi browser hanya berjalan di HTTPS atau localhost. Contoh Nginx:

    location /ucapan/ {
        proxy_pass http://127.0.0.1:3000/;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        client_max_body_size 60m;
    }

Setel TRUST_PROXY=1 di .env. Alamat harus diakses dengan garis miring di akhir (/ucapan/).

## Cara pengamanan
- Kata sandi diolah di browser (PBKDF2-SHA256, 600.000 iterasi) dan tidak pernah dikirim.
- Isi, tulisan, dan nama file dienkripsi AES-256-GCM di browser.
- Kunci isi butuh dua bahan: kata sandi dan separuh kunci milik server. Separuh kunci itu
  tersimpan terbungkus MASTER_KEY dan hanya diserahkan pada masa buka.
- Database yang diunduh tanpa MASTER_KEY tidak bisa didekripsi, bahkan dengan menebak kata sandi.
- Alamat ucapan disimpan sebagai HMAC. Aturan tanggal diberi segel agar perubahan terdeteksi.
- Yang tetap terbaca di database: tanggal buka/tutup, waktu dibuat, status, ukuran isi.

## Batasan
- Pemegang akses penuh server (database + MASTER_KEY) yang JUGA tahu kata sandi bisa membuka
  sebelum waktunya. Admin yang mengubah kode web bisa mencuri kata sandi saat diketik.
- "Sekali tayang" tidak bisa mencegah rekam layar, atau orang teknis menyimpan isi dari browsernya.
  Jika unduhan ke browser selesai lalu halaman tertutup, ucapan tetap dianggap sudah dibuka.
- Backup database lama masih menyimpan salinan terenkripsi dari ucapan yang sudah dihapus.
- Kata sandi lupa atau MASTER_KEY hilang berarti isi hilang permanen.
- Siapa pun yang mengakses situs bisa membuat ucapan (dibatasi 20 per jam per IP).
- Format video/audio yang aman diputar di semua perangkat: MP4 (H.264) dan MP3/M4A.
