'use strict';
const $ = (s) => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
let maxMb = 50, sekaliAktif = false;

document.querySelectorAll('nav button').forEach((b) => b.addEventListener('click', () => {
  if (sekaliAktif && !confirm('Pindah halaman akan menghapus tayangan sekali ini. Lanjutkan?')) return;
  if (sekaliAktif) tutupHasil();
  document.querySelectorAll('nav button').forEach((x) => x.classList.toggle('on', x === b));
  ['buka', 'buat', 'petunjuk'].forEach((id) => { $('#' + id).hidden = id !== b.dataset.tab; });
}));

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
  try {
    if (!window.crypto?.subtle) throw new Error('Browser memerlukan HTTPS (atau localhost) untuk enkripsi.');
    if (f.sandi.value !== f.sandi2.value) throw new Error('Kata sandi tidak sama.');
    if (!teks.trim() && !files.length) throw new Error('Isi tulisan atau lampirkan video/audio.');
    if (files.reduce((n, x) => n + x.size, 0) + enc.encode(teks).length > maxMb * 1048576) throw new Error(`Total ukuran melebihi ${maxMb} MB.`);
    const openAt = new Date(f.buka.value), closeAt = f.tutup.value ? new Date(f.tutup.value) : null;
    if (closeAt && closeAt <= openAt) throw new Error('Tanggal "sampai" harus setelah tanggal mulai.');
    const unduh = f.unduh.value === '1';

    btn.disabled = true;
    status('#statusBuat', 'Mengunci isi di perangkatmu...');
    const slug = f.slug.value.trim();
    const { share, ticket } = await (await api('api/init', { slug })).json();

    // Semua (tulisan, nama file, isi file) dibungkus jadi satu lalu dienkripsi
    const head = enc.encode(JSON.stringify({ teks, files: files.map((x) => ({ name: x.name, type: x.type, size: x.size })) }));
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
    status('#statusBuat', `Tersimpan! Beri penerima alamat "${slug}" dan kata sandinya. Bisa dibuka mulai ${openAt.toLocaleString('id-ID')}.`, 'ok');
  } catch (e) {
    status('#statusBuat', e.message, 'err');
  } finally { btn.disabled = false; }
});

// ---------- membuka ----------
let urls = [];
function tutupHasil() {
  const h = $('#hasil');
  h.querySelectorAll('video,audio').forEach((m) => { m.pause(); m.removeAttribute('src'); m.load(); });
  h.replaceChildren(); h.hidden = true; h.classList.remove('sekali');
  urls.forEach(URL.revokeObjectURL); urls = [];
  sekaliAktif = false;
}
window.addEventListener('beforeunload', (e) => { if (sekaliAktif) { e.preventDefault(); e.returnValue = ''; } });
$('#hasil').addEventListener('contextmenu', (e) => { if (sekaliAktif) e.preventDefault(); });

const el = (tag, props = {}) => Object.assign(document.createElement(tag), props);

function pemutar(info, url, unduh) {
  const box = el('div', { className: 'media' });
  const isVideo = info.type.startsWith('video/');
  if (!isVideo && !info.type.startsWith('audio/')) return box;
  const m = el(isVideo ? 'video' : 'audio', { src: url, playsInline: true });
  if (unduh) {
    m.controls = true;
    box.append(m, el('a', { className: 'unduh', href: url, download: info.name, textContent: '⬇ Unduh ' + info.name }));
  } else {
    // Tanpa kontrol bawaan: tidak ada unduh, geser, atau ulang
    m.disablePictureInPicture = true; m.disableRemotePlayback = true;
    const b = el('button', { type: 'button', className: 'utama', textContent: isVideo ? '▶ Putar video (1x)' : '▶ Putar audio (1x)' });
    b.onclick = () => { if (m.paused) m.play().catch(() => status('#statusBuka', 'Format ini tidak bisa diputar di browser ini.', 'err')); else m.pause(); };
    m.onplay = () => { b.textContent = '❚❚ Jeda'; };
    m.onpause = () => { b.textContent = '▶ Lanjutkan'; };
    m.onended = () => { m.remove(); b.remove(); box.textContent = 'Tayangan selesai.'; };
    box.append(m, b);
  }
  return box;
}

$('#formBuka').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target, btn = f.querySelector('.utama');
  if (sekaliAktif && !confirm('Tayangan sekali yang sedang terbuka akan hilang. Lanjutkan?')) return;
  tutupHasil();
  btn.disabled = true;
  try {
    if (!window.crypto?.subtle) throw new Error('Browser memerlukan HTTPS (atau localhost) untuk enkripsi.');
    status('#statusBuka', 'Memeriksa...');
    const slug = f.slug.value.trim().toLowerCase();
    const { salt } = await (await api('api/challenge', { slug })).json();
    const { auth, rahasia } = await turunkan(f.sandi.value, unb64(salt));
    const res = await api('api/open', { slug, auth: b64(auth) });
    const unduh = res.headers.get('X-Downloadable') === '1';
    status('#statusBuka', 'Membuka kunci...');
    const key = await kunciIsi(rahasia, unb64(res.headers.get('X-Share')), 'decrypt');
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(res.headers.get('X-Iv')) }, key, await res.arrayBuffer());

    const n = new DataView(plain).getUint32(0);
    const head = JSON.parse(dec.decode(new Uint8Array(plain, 4, n)));
    const h = $('#hasil');
    if (!unduh) {
      sekaliAktif = true; h.classList.add('sekali');
      h.append(el('p', { className: 'peringatan', textContent: 'Ini tayangan satu-satunya. Jangan tutup atau muat ulang halaman sebelum selesai.' }));
    }
    if (head.teks) {
      h.append(el('div', { className: 'pesan', textContent: head.teks }));
      if (unduh) {
        const u = URL.createObjectURL(new Blob([head.teks], { type: 'text/plain;charset=utf-8' })); urls.push(u);
        h.append(el('a', { className: 'unduh', href: u, download: 'ucapan.txt', textContent: '⬇ Unduh tulisan' }));
      }
    }
    let pos = 4 + n;
    for (const info of head.files) {
      const url = URL.createObjectURL(new Blob([new Uint8Array(plain, pos, info.size)], { type: info.type })); urls.push(url);
      pos += info.size;
      h.append(pemutar(info, url, unduh));
    }
    if (!unduh) {
      const t = el('button', { type: 'button', className: 'utama', textContent: 'Selesai, tutup ucapan' });
      t.onclick = () => { if (confirm('Ucapan tidak bisa dibuka lagi. Tutup sekarang?')) { tutupHasil(); status('#statusBuka', 'Ucapan sudah ditutup.'); } };
      h.append(t);
    }
    h.hidden = false;
    f.sandi.value = '';
    status('#statusBuka', 'Terbuka.', 'ok');
  } catch (e) {
    const kapan = e.openAt ? ` Bisa dibuka mulai ${new Date(e.openAt).toLocaleString('id-ID')}.` : '';
    status('#statusBuka', e.message + kapan, 'err');
  } finally { btn.disabled = false; }
});
