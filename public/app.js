'use strict';
const $ = (s) => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
let maxMb = 50, sekaliAktif = false;

const tab = (nama) => {
  ['buka', 'buat', 'petunjuk'].forEach((id) => { $('#' + id).hidden = id !== nama; });
  $('#pintas').hidden = nama !== 'buka';
  $('#kembali').hidden = nama === 'buka';
  scrollTo(0, 0);
};
document.querySelectorAll('#pintas button').forEach((b) => b.addEventListener('click', () => tab(b.dataset.tab)));
$('#kembali').onclick = () => tab('buka');

// Alamat dari QR / tautan: .../#alamat
function isiDariTautan() {
  const slug = location.hash.slice(1).toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{2,59}$/.test(slug)) return;
  if (sekaliAktif) return;
  if (!$('#surat').hidden || !$('#amplop').hidden) tutupSurat();
  tab('buka'); $('#formBuka [name=slug]').value = slug;
}
window.addEventListener('hashchange', isiDariTautan);

// Ambil ID video dari berbagai bentuk link YouTube
function idYouTube(teks) {
  try {
    const u = new URL(teks.trim());
    const host = u.hostname.replace(/^(www|m|music)\./, '');
    let id = '';
    if (host === 'youtu.be') id = u.pathname.slice(1).split('/')[0];
    else if (host === 'youtube.com' || host === 'youtube-nocookie.com') {
      id = u.searchParams.get('v') || (u.pathname.match(/^\/(shorts|embed|live)\/([^/]+)/) || [])[2] || '';
    }
    return /^[A-Za-z0-9_-]{11}$/.test(id) ? id : null;
  } catch { return null; }
}

fetch('api/config').then((r) => r.json()).then((c) => { maxMb = c.maxMb; $('#batas').textContent = `total maks. ${maxMb} MB`; }).catch(() => {});

function status(id, text, kind = '') { const el = $(id); el.textContent = text; el.className = 'status ' + kind; }

async function api(url, body) {
  const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!res.ok) {
    const e = await res.json().catch(() => ({}));
    throw Object.assign(new Error(e.error || 'Gagal menghubungi server.'), { openAt: e.openAt });
  }
  return res;
}

// Kata sandi -> 512 bit: separuh bukti untuk server, separuh bahan kunci yang tidak pernah dikirim
async function turunkan(sandi, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(sandi.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, base, 512));
  return { auth: bits.slice(0, 32), rahasia: bits.slice(32) };
}
// Kunci isi = gabungan bahan dari kata sandi DAN separuh kunci milik server
async function kunciIsi(rahasia, share, pakai) {
  const base = await crypto.subtle.importKey('raw', rahasia, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: share, info: enc.encode('ucapan-isi-v1') },
    base, { name: 'AES-GCM', length: 256 }, false, [pakai]);
}

// ---------- membuat ----------
$('#formBuat').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target, btn = f.querySelector('.utama');
  const files = [...f.berkas.files], teks = f.teks.value;
  const penerima = f.penerima.value.trim(), pengirim = f.pengirim.value.trim(), link = f.youtube.value.trim();
  try {
    if (!window.crypto?.subtle) throw new Error('Browser memerlukan HTTPS (atau localhost) untuk enkripsi.');
    if (f.sandi.value !== f.sandi2.value) throw new Error('Kata sandi tidak sama.');
    const yt = link ? idYouTube(link) : null;
    if (link && !yt) throw new Error('Link YouTube tidak dikenali.');
    if (!teks.trim() && !files.length && !yt) throw new Error('Isi surat, link YouTube, atau lampirkan video/audio.');
    if (files.reduce((n, x) => n + x.size, 0) + enc.encode(teks).length > maxMb * 1048576) throw new Error(`Total ukuran melebihi ${maxMb} MB.`);
    const openAt = new Date(f.buka.value), closeAt = f.tutup.value ? new Date(f.tutup.value) : null;
    if (closeAt && closeAt <= openAt) throw new Error('Tanggal "sampai" harus setelah tanggal mulai.');
    const unduh = f.unduh.value === '1';

    btn.disabled = true;
    status('#statusBuat', 'Mengunci isi di perangkatmu...');
    const slug = f.slug.value.trim();
    const { share, ticket } = await (await api('api/init', { slug })).json();

    // Semua (tulisan, nama file, isi file) dibungkus jadi satu lalu dienkripsi
    const head = enc.encode(JSON.stringify({ teks, penerima, pengirim, yt, files: files.map((x) => ({ name: x.name, type: x.type, size: x.size })) }));
    const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, head.length);
    const plain = await new Blob([len, head, ...files]).arrayBuffer();

    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const { auth, rahasia } = await turunkan(f.sandi.value, salt);
    const key = await kunciIsi(rahasia, unb64(share), 'encrypt');
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);

    status('#statusBuat', 'Menyimpan...');
    const meta = { ticket, salt: b64(salt), iv: b64(iv), auth: b64(auth), openAt: openAt.toISOString(), closeAt: closeAt && closeAt.toISOString(), downloadable: unduh };
    const res = await fetch('api/create', { method: 'POST', headers: { 'Content-Type': 'application/octet-stream', 'X-Meta': b64(enc.encode(JSON.stringify(meta))) }, body: cipher });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Gagal menyimpan.');
    f.reset();
    await tampilkanQr(slug, openAt, closeAt);
    status('#statusBuat', '');
  } catch (e) {
    status('#statusBuat', e.message, 'err');
  } finally { btn.disabled = false; }
});

// ---------- kode QR ----------
let tautan = '', slugQr = '';
async function tampilkanQr(slug, openAt, closeAt) {
  slugQr = slug;
  tautan = `${location.origin}${location.pathname}#${slug}`;
  const q = qrcode(0, 'M'); q.addData(tautan); q.make();
  const c = $('#qr'), x = c.getContext('2d'), n = q.getModuleCount();
  const m = Math.floor(536 / n), tepi = Math.floor((600 - m * n) / 2);
  x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height);
  x.fillStyle = '#000';
  for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (q.isDark(r, k)) x.fillRect(tepi + k * m, tepi + r * m, m, m);
  await document.fonts.load('700 34px PF').catch(() => {});
  x.textAlign = 'center'; x.font = '700 34px PF, serif'; x.fillText(slug, 300, 638, 560);
  const t = (d) => d.toLocaleString('id-ID', { dateStyle: 'long', timeStyle: 'short' });
  $('#masaBuka').textContent = `Bisa dibuka mulai ${t(openAt)}${closeAt ? ' sampai ' + t(closeAt) : ''}`;
  $('#salin').textContent = 'Salin tautan';
  $('#formBuat').hidden = true; $('#tersegel').hidden = false; scrollTo(0, 0);
}
$('#unduhQr').onclick = () => {
  const a = document.createElement('a'); a.href = $('#qr').toDataURL('image/png'); a.download = `qr-${slugQr}.png`; a.click();
};
$('#salin').onclick = () => navigator.clipboard.writeText(tautan)
  .then(() => { $('#salin').textContent = 'Tautan disalin ✓'; })
  .catch(() => prompt('Salin tautan ini:', tautan));
$('#buatLagi').onclick = () => { $('#tersegel').hidden = true; $('#formBuat').hidden = false; };

// ---------- membuka ----------
const bgm = $('#bgm'), tombolMusik = $('#mus'), panggung = $('#panggung'), surat = $('#surat');
let urls = [], antrean = [], musikNyala = true, ytMain = false, timer = 0, pendengarYt = null;

const el = (tag, props = {}) => Object.assign(document.createElement(tag), props);

// Musik mengecil saat video/audio surat berbunyi (iPhone tidak bisa atur volume, jadi dijeda)
function aturMusik() {
  if (tombolMusik.hidden) return;
  const sibuk = ytMain || [...surat.querySelectorAll('video,audio')].some((m) => !m.paused && !m.muted);
  let jeda = !musikNyala;
  bgm.volume = sibuk ? 0.12 : 0.8;
  if (sibuk && bgm.volume > 0.2) jeda = true;
  if (jeda) bgm.pause(); else if (bgm.paused) bgm.play().catch(() => {});
  tombolMusik.textContent = musikNyala ? '♫ Musik: nyala' : '♫ Musik: mati';
}
tombolMusik.onclick = () => { musikNyala = !musikNyala; aturMusik(); };

function layar(nama) { // 'utama' | 'amplop' | 'surat'
  $('#kepala').hidden = nama === 'surat';
  $('#pintas').hidden = nama !== 'utama'; $('#kembali').hidden = true;
  $('#buka').hidden = nama !== 'utama'; $('#buat').hidden = true; $('#petunjuk').hidden = true;
  $('#amplop').hidden = nama !== 'amplop'; surat.hidden = nama !== 'surat';
  scrollTo(0, 0);
}

function tutupSurat() {
  clearTimeout(timer);
  if (pendengarYt) window.removeEventListener('message', pendengarYt);
  pendengarYt = null; ytMain = false; antrean = [];
  surat.querySelectorAll('video,audio').forEach((m) => { m.onpause = m.onplay = null; m.pause(); m.removeAttribute('src'); m.load(); });
  surat.replaceChildren(); surat.classList.remove('sekali');
  urls.forEach(URL.revokeObjectURL); urls = [];
  bgm.pause(); tombolMusik.hidden = true; panggung.classList.remove('terbuka');
  sekaliAktif = false;
  layar('utama');
}
window.addEventListener('beforeunload', (e) => { if (sekaliAktif) { e.preventDefault(); e.returnValue = ''; } });
surat.addEventListener('contextmenu', (e) => { if (sekaliAktif) e.preventDefault(); });

// Putar item berikutnya secara bergantian
function putarBerikut() { const item = antrean.shift(); if (item) item(); else aturMusik(); }

function pemutar(info, url, unduh) {
  const box = el('div', { className: 'media' });
  const isVideo = info.type.startsWith('video/');
  if (!isVideo && !info.type.startsWith('audio/')) return box;
  const m = el(isVideo ? 'video' : 'audio', { src: url, playsInline: true, preload: 'auto' });
  let tombol = null;
  if (unduh) {
    m.controls = true;
    box.append(m, el('a', { className: 'unduh', href: url, download: info.name, textContent: '⬇ Unduh ' + info.name }));
  } else {
    // Sekali tayang: tanpa unduh, geser, atau ulang
    m.disablePictureInPicture = true; m.disableRemotePlayback = true;
    tombol = el('button', { type: 'button', className: 'utama', textContent: '▶ Putar' });
    tombol.onclick = () => { if (m.paused) m.play().catch(gagalPutar); else m.pause(); };
    box.append(m, tombol);
  }
  const gagalPutar = () => box.append(el('p', { className: 'catatan', textContent: 'Ketuk putar. Jika tetap gagal, format ini tidak didukung browser.' }));
  m.onplay = () => { if (tombol) tombol.textContent = '❚❚ Jeda'; aturMusik(); };
  m.onpause = () => { if (tombol) tombol.textContent = '▶ Lanjutkan'; aturMusik(); };
  m.onended = () => {
    if (!unduh) { m.remove(); tombol.remove(); box.textContent = 'Tayangan selesai.'; }
    putarBerikut();
  };
  antrean.push(() => m.play().catch(() => { box.querySelector('.catatan') || gagalPutar(); }));
  return box;
}

// YouTube: dikendalikan lewat postMessage, tanpa memuat skrip pihak ketiga di halaman ini
function pemutarYouTube(id, unduh) {
  const box = el('div', { className: 'media' }), bingkai = el('div', { className: 'yt' });
  const f = el('iframe', { title: 'Video YouTube', allow: 'autoplay; encrypted-media; fullscreen', referrerPolicy: 'strict-origin-when-cross-origin' });
  const asal = 'https://www.youtube-nocookie.com';
  const q = new URLSearchParams({ enablejsapi: '1', playsinline: '1', rel: '0', origin: location.origin, controls: unduh ? '1' : '0' });
  if (!unduh) {
    q.set('disablekb', '1');
    f.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-presentation');
  }
  const kirim = (data) => f.contentWindow?.postMessage(JSON.stringify(data), asal);
  const perintah = (func) => kirim({ event: 'command', func, args: [] });
  bingkai.append(f); box.append(bingkai);
  let tirai = null, tombol = null;
  if (!unduh) {
    tombol = el('button', { type: 'button', className: 'utama', textContent: '❚❚ Jeda', hidden: true });
    tombol.onclick = () => perintah(ytMain ? 'pauseVideo' : 'playVideo');
    box.append(tombol);
  }
  let selesai = false;
  pendengarYt = (e) => {
    if (e.origin !== asal || e.source !== f.contentWindow) return;
    let d; try { d = JSON.parse(e.data); } catch { return; }
    const st = d.event === 'onStateChange' ? d.info : d.info?.playerState;
    if (typeof st !== 'number' || selesai) return;
    ytMain = st === 1 || st === 3;
    if (!unduh) {
      if (st === 1 && !tirai) { tirai = el('div', { className: 'tirai' }); bingkai.append(tirai); tombol.hidden = false; }
      tombol.textContent = ytMain ? '❚❚ Jeda' : '▶ Lanjutkan';
    }
    if (st === 0) {
      selesai = true;
      if (!unduh) box.textContent = 'Tayangan selesai.';
      putarBerikut();
    }
    aturMusik();
  };
  window.addEventListener('message', pendengarYt);
  f.onload = () => { kirim({ event: 'listening' }); kirim({ event: 'command', func: 'addEventListener', args: ['onStateChange'] }); };
  antrean.push(() => { q.set('autoplay', '1'); f.src = `${asal}/embed/${id}?${q}`; });
  // Jika video ini belum giliran, tampilkan dulu tanpa putar otomatis
  return { box, siapkan: () => { if (antrean.length > 1) f.src = `${asal}/embed/${id}?${q}`; } };
}

function susunSurat(head, plain, mulai, unduh) {
  const kertas = el('article', { className: 'lembar' });
  if (head.penerima) kertas.append(el('div', { className: 'salam', textContent: `Untuk ${head.penerima},` }));
  if (head.teks) kertas.append(el('div', { className: 'pesan', textContent: head.teks }));
  let pos = mulai;
  for (const info of head.files) {
    const url = URL.createObjectURL(new Blob([new Uint8Array(plain, pos, info.size)], { type: info.type })); urls.push(url);
    pos += info.size;
    kertas.append(pemutar(info, url, unduh));
  }
  let siapkanYt = null;
  if (head.yt && /^[A-Za-z0-9_-]{11}$/.test(head.yt)) {
    const y = pemutarYouTube(head.yt, unduh); kertas.append(y.box); siapkanYt = y.siapkan;
  }
  if (head.pengirim) kertas.append(el('div', { className: 'ttd', textContent: `— ${head.pengirim}` }));
  if (unduh && head.teks) {
    const u = URL.createObjectURL(new Blob([head.teks], { type: 'text/plain;charset=utf-8' })); urls.push(u);
    kertas.append(el('a', { className: 'unduh', href: u, download: 'ucapan.txt', textContent: '⬇ Unduh tulisan' }));
  }
  const tutup = el('button', { type: 'button', className: 'garis', textContent: 'Tutup surat' });
  tutup.onclick = () => { if (unduh || confirm('Ucapan tidak bisa dibuka lagi. Tutup sekarang?')) { tutupSurat(); status('#statusBuka', 'Surat ditutup.'); } };
  if (!unduh) { surat.classList.add('sekali'); surat.append(el('p', { className: 'peringatan', textContent: 'Ini tayangan satu-satunya. Jangan tutup atau muat ulang halaman sebelum selesai.' })); }
  surat.append(kertas, tutup);
  return siapkanYt;
}

let siapkanYt = null;
// Ketuk segel: mulai musik, "buka izin" pemutar (aturan browser), jalankan animasi
panggung.onclick = () => {
  if (panggung.classList.contains('terbuka')) return;
  panggung.classList.add('terbuka');
  $('#ket').textContent = 'Sebuah surat untukmu...';
  tombolMusik.hidden = false; musikNyala = true; bgm.currentTime = 0; aturMusik();
  surat.querySelectorAll('video,audio').forEach((m) => {
    m.muted = true;
    m.play().then(() => { m.pause(); m.currentTime = 0; m.muted = false; }).catch(() => { m.muted = false; });
  });
  const lama = matchMedia('(prefers-reduced-motion: reduce)').matches ? 300 : 3000;
  timer = setTimeout(() => { layar('surat'); putarBerikut(); siapkanYt?.(); }, lama);
};

$('#formBuka').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target, btn = f.querySelector('.utama');
  btn.disabled = true;
  try {
    if (!window.crypto?.subtle) throw new Error('Browser memerlukan HTTPS (atau localhost) untuk enkripsi.');
    status('#statusBuka', 'Memeriksa...');
    const slug = f.slug.value.trim().toLowerCase();
    const { salt } = await (await api('api/challenge', { slug })).json();
    const { auth, rahasia } = await turunkan(f.sandi.value, unb64(salt));
    const res = await api('api/open', { slug, auth: b64(auth) });
    const unduh = res.headers.get('X-Downloadable') === '1';
    if (!unduh) sekaliAktif = true;
    status('#statusBuka', 'Membuka kunci...');
    const key = await kunciIsi(rahasia, unb64(res.headers.get('X-Share')), 'decrypt');
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(res.headers.get('X-Iv')) }, key, await res.arrayBuffer());

    const n = new DataView(plain).getUint32(0);
    const head = JSON.parse(dec.decode(new Uint8Array(plain, 4, n)));
    siapkanYt = susunSurat(head, plain, 4 + n, unduh);
    const untuk = head.penerima ? `Untuk ${head.penerima},\n` : '';
    $('#cuplikan').textContent = `${untuk}ada yang ingin ${head.pengirim || 'seseorang'} sampaikan...`;
    $('#ket').textContent = 'Ketuk segel untuk membuka';
    $('#ingat').hidden = unduh;
    f.sandi.value = '';
    status('#statusBuka', '');
    layar('amplop');
    panggung.focus();
  } catch (e) {
    sekaliAktif = false;
    const kapan = e.openAt ? ` Bisa dibuka mulai ${new Date(e.openAt).toLocaleString('id-ID')}.` : '';
    status('#statusBuka', e.message + kapan, 'err');
  } finally { btn.disabled = false; }
});

isiDariTautan();
