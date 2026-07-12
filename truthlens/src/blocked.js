// TruthLens — blocked.js (external script, fixes CSP inline-script violation)
(function () {
  const params = new URLSearchParams(location.search);
  const domain = params.get('domain') || 'unknown';
  const cat    = params.get('cat')    || '—';
  const sig    = params.get('sig')    || '—';

  document.getElementById('domain-txt').textContent  = domain;
  document.getElementById('cat-txt').textContent     = cat;
  document.getElementById('sig-txt').textContent     = sig;
  document.getElementById('blocked-time').textContent = new Date().toLocaleString('id-ID');

  // Sesuaikan tampilan berdasarkan kategori
  const catLower = cat.toLowerCase();
  const shield   = document.querySelector('.shield');
  const badge    = document.querySelector('.badge');
  const h1       = document.querySelector('h1');
  const descEl   = document.querySelector('.desc');

  if (catLower.includes('porno')) {
    shield.textContent = '';
    badge.textContent  = 'Konten Dewasa';
    h1.textContent     = 'Konten Dewasa Diblokir';
    descEl.innerHTML   = 'Halaman ini mengandung konten dewasa/<strong>pornografi</strong> dan telah diblokir oleh TruthLens IPS untuk melindungi pengguna.';
  } else if (catLower.includes('judi')) {
    shield.textContent = '';
    badge.textContent  = 'Judi Online';
    h1.textContent     = 'Situs Judi Online Diblokir';
    descEl.innerHTML   = 'Halaman ini terdeteksi sebagai <strong>situs judi online</strong> yang ilegal dan berbahaya. Akses telah diblokir oleh TruthLens IPS.';
  } else if (catLower.includes('phishing')) {
    shield.textContent = '';
    badge.textContent  = 'Phishing';
    h1.textContent     = 'Situs Phishing Diblokir';
    descEl.innerHTML   = 'Halaman ini terdeteksi sebagai <strong>situs phishing</strong> yang berusaha mencuri data Anda. Akses telah diblokir oleh TruthLens IPS.';
  }
  // Default (ancaman NIDS lain) → tampilan merah sudah default dari CSS

  document.getElementById('btn-unblock').addEventListener('click', () => {
    if (!domain || domain === 'unknown') return;
    if (confirm('Hapus blokir untuk "' + domain + '"? Domain ini sebelumnya terdeteksi berbahaya.')) {
      chrome.runtime.sendMessage({ type: 'UNBLOCK_DOMAIN', domain }, () => {
        history.back();
      });
    }
  });

  // Tombol kembali
  const btnBack = document.getElementById('btn-back');
  if (btnBack) btnBack.addEventListener('click', () => history.back());
})();
