// TruthLens v2.6.3 — Content Script
(function () {
  'use strict';
  if (window.__truthlensLoaded) return;
  window.__truthlensLoaded = true;

  let isAnalyzing = false, panel = null, fab = null;

  // ── PLATFORM DETECTION ─────────────────────────────────────────────────
  function detectPlatform() {
    const h = location.hostname;
    if (h.includes('youtube.com')) return 'youtube';
    if (h.includes('tiktok.com')) return 'tiktok';
    if (h.includes('twitter.com') || h.includes('x.com')) return 'twitter';
    if (h.includes('instagram.com')) return 'instagram';
    if (h.includes('facebook.com') || h.includes('fb.com')) return 'facebook';
    if (h.includes('reddit.com')) return 'reddit';
    return 'article';
  }

  const PLATFORM_META = {
    youtube:   { label: 'YouTube',    color: '#ff0000', isVideo: true  },
    tiktok:    { label: 'TikTok',     color: '#69c9d0', isVideo: true  },
    twitter:   { label: 'X / Twitter',color: '#1d9bf0', isVideo: false },
    instagram: { label: 'Instagram',  color: '#e1306c', isVideo: true  },
    facebook:  { label: 'Facebook',   color: '#1877f2', isVideo: false },
    reddit:    { label: 'Reddit',     color: '#ff4500', isVideo: false },
    article:   { label: 'Artikel',    color: '#64b4ff', isVideo: false },
  };

  // ── CONTENT EXTRACTORS ─────────────────────────────────────────────────
  function extractContent(platform) {
    switch (platform) {
      case 'youtube':   return extractYouTube();
      case 'tiktok':    return extractTikTok();
      case 'twitter':   return extractTwitter();
      case 'instagram': return extractInstagram();
      case 'facebook':  return extractFacebook();
      case 'reddit':    return extractReddit();
      default:          return extractArticle();
    }
  }

  function extractYouTube() {
    const title = document.querySelector('h1.ytd-video-primary-info-renderer yt-formatted-string')?.textContent?.trim()
      || document.querySelector('h1 yt-formatted-string')?.textContent?.trim()
      || document.title.replace(/ [-–] YouTube$/, '').trim();
    const channel = document.querySelector('ytd-channel-name yt-formatted-string a')?.textContent?.trim()
      || document.querySelector('#channel-name a')?.textContent?.trim() || '';
    const desc = document.querySelector('ytd-text-inline-expander #description-text')?.textContent?.trim()
      || document.querySelector('#description')?.textContent?.trim() || '';
    const comments = Array.from(document.querySelectorAll('ytd-comment-thread-renderer #content-text')).slice(0, 5).map(c => c.textContent?.trim()).join(' | ');
    return `PLATFORM: YouTube\nURL: ${location.href}\nJUDUL: ${title}\nCHANNEL: ${channel}\nDESKRIPSI:\n${desc.substring(0, 2000)}\nKOMENTAR:\n${comments}`;
  }
  function extractTikTok() {
    const caption = document.querySelector('[data-e2e="browse-video-desc"], .video-meta-caption')?.textContent?.trim() || document.title;
    const username = document.querySelector('[data-e2e="browse-username"]')?.textContent?.trim() || '';
    return `PLATFORM: TikTok\nUSER: @${username}\nKAPSI: ${caption}`;
  }
  function extractTwitter() {
    const tweets = Array.from(document.querySelectorAll('[data-testid="tweetText"]')).slice(0, 3).map(t => t.textContent?.trim()).join('\n---\n');
    const username = document.querySelector('[data-testid="User-Name"] span')?.textContent?.trim() || '';
    return `PLATFORM: X/Twitter\nUSER: ${username}\nTWEET:\n${tweets || document.title}`;
  }
  function extractInstagram() {
    const caption = document.querySelector('article div[class*="Caption"] span')?.textContent?.trim() || document.title;
    const username = document.querySelector('article header a')?.textContent?.trim() || '';
    return `PLATFORM: Instagram\nUSER: @${username}\nKAPSI:\n${caption}`;
  }
  function extractFacebook() {
    const post = Array.from(document.querySelectorAll('[data-testid="post_message"]')).slice(0,3).map(e=>e.textContent?.trim()).join('\n');
    return `PLATFORM: Facebook\nKONTEN:\n${post || document.title}`;
  }
  function extractReddit() {
    const title = document.querySelector('h1')?.textContent?.trim() || document.title;
    const body  = document.querySelector('.RichTextJSON-root')?.textContent?.trim()?.substring(0, 2000) || '';
    return `PLATFORM: Reddit\nJUDUL: ${title}\nISI:\n${body}`;
  }
  function extractArticle() {
    const selectors = ['article','[class*="article-body"]','[class*="post-content"]','[class*="entry-content"]','[class*="article-content"]','.content-body','main'];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && el.innerText.trim().length > 200) return el.innerText.trim().substring(0, 4000);
    }
    return Array.from(document.querySelectorAll('p')).map(p => p.innerText).join(' ').substring(0, 4000);
  }
  function extractImageUrls() {
    return Array.from(document.querySelectorAll('article img, .content img, main img')).slice(0,3).map(i=>i.src).filter(s=>s.startsWith('http'));
  }
  function detectLanguage(text) {
    const idKW = ['yang','dan','ini','itu','dengan','untuk','dari','ke','di','tidak','ada','adalah','juga','saya','kami'];
    return text.toLowerCase().split(/\s+/).filter(w=>idKW.includes(w)).length > 5 ? 'ID' : 'EN';
  }
  function getPageData() {
    const platform = detectPlatform();
    const text     = extractContent(platform);
    const lang     = detectLanguage(text);
    const imageUrls= extractImageUrls();
    const meta     = PLATFORM_META[platform] || PLATFORM_META.article;
    return { text, title: document.title, url: location.href, platform, platformMeta: meta, lang, imageUrls };
  }

  // ── VERDICT STYLES ─────────────────────────────────────────────────────
  const VS = {
    HOAX:       { color:'#ff4d4d', bg:'rgba(255,77,77,0.08)',   border:'rgba(255,77,77,0.3)',   label:'HOAX'         },
    CLICKBAIT:  { color:'#ff9500', bg:'rgba(255,149,0,0.08)',   border:'rgba(255,149,0,0.3)',   label:'CLICKBAIT'    },
    MISLEADING: { color:'#ffd60a', bg:'rgba(255,214,10,0.08)',  border:'rgba(255,214,10,0.3)',  label:'MENYESATKAN'  },
    CREDIBLE:   { color:'#30d158', bg:'rgba(48,209,88,0.08)',   border:'rgba(48,209,88,0.3)',   label:'KREDIBEL'     },
    UNCERTAIN:  { color:'#98989e', bg:'rgba(152,152,158,0.08)', border:'rgba(152,152,158,0.3)', label:'TIDAK PASTI'  },
  };

  // ══════════════════════════════════════════════════════════════════════
  // SISTEM PROTEKSI — 3 LAYER TERPISAH
  //
  // ┌─ IPS/IDS (Content Analysis) ─────────────────────────────────────┐
  // │  Objek: Menganalisis TEKS/VISUAL halaman (Hoax, Clickbait, Judi, │
  // │         Porno). Dikendalikan oleh toggle IPS di popup.           │
  // │  IPS ON  → Blur + popup kecil (hoax/clickbait skor<50)          │
  // │            Redirect blocked.html (porno/judi)                    │
  // │  IDS OFF → Tidak ada intervensi visual, hanya analisis tampil    │
  // └──────────────────────────────────────────────────────────────────┘
  // ┌─ NIDS (Network Intrusion Detection) ─────────────────────────────┐
  // │  Objek: Menganalisis LALU LINTAS JARINGAN/URL secara background   │
  // │         (SQL Injection, XSS, Path Traversal, dll). Regex/Sig.    │
  // │  NIDS ON + IPS ON  → Redirect blocked.html untuk HIGH            │
  // │  NIDS ON + IPS OFF → Warning overlay saja (tidak redirect)       │
  // │  NIDS OFF          → Tidak ada scanning jaringan sama sekali     │
  // └──────────────────────────────────────────────────────────────────┘
  // ══════════════════════════════════════════════════════════════════════

  // Keyword deteksi porno & judi — dicek di URL + title + konten awal
  const PORNO_PATTERNS = [
    /\b(porn|bokep|xxx|xvideos|xnxx|pornhub|redtube|youporn|brazzers|onlyfans.?leak|situs.?dewasa|video.?mesum|konten.?18\+)\b/i,
  ];
  const JUDI_PATTERNS = [
    /\b(slot.?gacor|togel|sbobet|poker.?online|bandar.?judi|agen.?slot|casino.?online|maxwin|scatter.?hitam|daftar.?slot|link.?slot|judi.?bola)\b/i,
  ];

  function isPornoOrJudi() {
    const checkStr = (location.href + ' ' + document.title + ' ' + (document.body?.innerText?.substring(0, 1500) || '')).toLowerCase();
    return PORNO_PATTERNS.some(p => p.test(checkStr)) || JUDI_PATTERNS.some(p => p.test(checkStr));
  }

  // ── TIER 2: Blur halaman + popup kecil tengah ─────────────────────────
  function applyBlurPopup(reason, score, redFlags, summary) {
    if (document.getElementById('tl-blur-overlay')) return;

    // Tentukan warna & teks berdasarkan reason
    const isPJ      = reason === 'PORNO_JUDI';
    const isHoax    = reason === 'HOAX';

    let icon, title, desc, color;
    if (isPJ) {
      icon = ''; color = '#7c3aed';
      title = PORNO_PATTERNS.some(p => p.test((location.href + ' ' + document.title).toLowerCase()))
        ? 'Konten Dewasa Terdeteksi' : 'Konten Judi Online Terdeteksi';
      desc = 'Halaman ini mengandung konten yang tidak pantas. Lanjutkan dengan risiko sendiri.';
    } else if (isHoax) {
      icon = ''; color = '#ef4444';
      title = 'Konten Hoaks Terdeteksi';
      desc = summary || 'Konten ini memiliki kredibilitas rendah dan berpotensi menyesatkan.';
    } else {
      icon = ''; color = '#f59e0b';
      title = 'Konten Menyesatkan';
      desc = summary || 'Judul konten ini dirancang untuk memancing klik. Baca dengan kritis.';
    }

    // ── Layer 1: Blur overlay (posisi fixed, nutup seluruh halaman, blur via backdrop-filter)
    // Menggunakan backdrop-filter agar blur hanya pada konten di bawah overlay,
    // BUKAN pada popup itu sendiri — ini fix utama bug "popup di belakang blur"
    const overlay = document.createElement('div');
    overlay.id = 'tl-blur-overlay';
    overlay.style.cssText = [
      'position:fixed', 'inset:0', 'z-index:2147483640',
      'backdrop-filter:blur(8px)', '-webkit-backdrop-filter:blur(8px)',
      'background:rgba(0,0,0,0.55)',
      'pointer-events:none',  // overlay sendiri tidak intercept — popup yang intercept
    ].join(';');
    document.body.appendChild(overlay);
    document.body.style.overflow = 'hidden';

    const scoreBar = (!isPJ && score != null) ? `
      <div style="background:rgba(255,255,255,0.06);border-radius:8px;padding:8px 12px;margin-bottom:12px;text-align:left">
        <div style="display:flex;justify-content:space-between;margin-bottom:5px">
          <span style="font-size:10px;color:rgba(255,255,255,0.45);font-weight:600;letter-spacing:1px">SKOR KREDIBILITAS</span>
          <span style="font-size:14px;font-weight:800;color:${color}">${score}/100</span>
        </div>
        <div style="height:5px;background:rgba(255,255,255,0.1);border-radius:3px;overflow:hidden">
          <div style="height:100%;width:${score}%;background:${color};border-radius:3px"></div>
        </div>
      </div>` : '';

    const flagsHTML = (redFlags||[]).length ? `
      <div style="display:flex;flex-wrap:wrap;gap:5px;justify-content:center;margin-bottom:12px">
        ${redFlags.slice(0,3).map(f=>`
          <span style="background:rgba(255,255,255,0.06);border:1px solid rgba(255,255,255,0.12);
            border-radius:5px;padding:2px 8px;font-size:10px;color:#aaa">${f}</span>
        `).join('')}
      </div>` : '';

    // ── Layer 2: Popup — append ke body, z-index DI ATAS overlay
    const popup = document.createElement('div');
    popup.id = 'tl-blur-popup';
    popup.style.cssText = [
      'position:fixed',
      'top:50%', 'left:50%',
      'transform:translate(-50%,-50%)',
      'z-index:2147483647',          // selalu paling atas
      'width:min(380px,88vw)',
      'background:#111827',
      `border:1.5px solid ${color}55`,
      'border-radius:14px',
      'padding:22px 20px 18px',
      'font-family:-apple-system,BlinkMacSystemFont,Inter,sans-serif',
      `box-shadow:0 16px 48px rgba(0,0,0,0.85),0 0 0 1px ${color}22`,
      'pointer-events:all',          // popup sendiri clickable
      'text-align:center',
    ].join(';');

    popup.innerHTML = `
      <div style="font-size:44px;margin-bottom:8px;line-height:1">${icon}</div>
      <div style="font-size:10px;font-weight:700;letter-spacing:2px;color:${color};text-transform:uppercase;margin-bottom:5px">
        TruthLens — Peringatan
      </div>
      <div style="font-size:18px;font-weight:800;color:#fff;margin-bottom:8px">${title}</div>
      ${scoreBar}
      <div style="font-size:12px;color:rgba(255,255,255,0.6);line-height:1.6;margin-bottom:12px">${desc}</div>
      ${flagsHTML}
      <div style="display:flex;gap:8px;justify-content:center">
        <button id="tl-popup-back" style="
          flex:1;background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.15);
          color:#fff;padding:10px 12px;border-radius:8px;font-size:12px;font-weight:600;cursor:pointer;
        ">← Kembali</button>
        <button id="tl-popup-proceed" style="
          flex:1;background:${color}18;border:1px solid ${color}44;
          color:${color};padding:10px 12px;border-radius:8px;font-size:12px;font-weight:600;cursor:pointer;
        ">Tetap Lihat</button>
      </div>
      <div style="font-size:9px;color:rgba(255,255,255,0.18);margin-top:10px">
        TruthLens IPS · Matikan IPS di popup untuk menonaktifkan
      </div>
    `;
    document.body.appendChild(popup);   // ← body, BUKAN documentElement

    document.getElementById('tl-popup-back').addEventListener('click', () => {
      history.back();
      removeBlurPopup();
    });
    document.getElementById('tl-popup-proceed').addEventListener('click', removeBlurPopup);
  }

  function removeBlurPopup() {
    document.getElementById('tl-blur-overlay')?.remove();
    document.getElementById('tl-blur-popup')?.remove();
    document.body.style.overflow = '';
  }

  // ── Fungsi lama (tetap ada untuk kompatibilitas NIDS overlay) ─────────
  function applyIpsBlock(result) { applyBlurPopup('HOAX', result.credibilityScore, result.redFlags, result.summary); }
  function applyWarningBanner(result) { applyBlurPopup(result.verdict, result.credibilityScore, result.redFlags, result.summary); }
  function removeIpsBlock() { removeBlurPopup(); }

  // ── UI CREATION ────────────────────────────────────────────────────────
  function createUI() {
    if (document.getElementById('tl-fab')) return;

    fab = document.createElement('div');
    fab.id = 'tl-fab';
    fab.innerHTML = `<div class="tl-fab-ring"></div><span class="tl-fab-icon">TL</span>`;
    document.body.appendChild(fab);

    panel = document.createElement('div');
    panel.id = 'tl-panel';
    const platform = detectPlatform();
    const meta     = PLATFORM_META[platform] || PLATFORM_META.article;

    panel.innerHTML = `
      <div class="tl-panel-header">
        <div class="tl-panel-title"><span class="tl-brand">TruthLens</span></div>
        <div class="tl-platform-badge" style="color:${meta.color}">${meta.label}</div>
        <button class="tl-close" id="tl-close">&#x2715;</button>
      </div>
      <div id="tl-panel-body">
        <div id="tl-idle">
          <div class="tl-idle-hero">
            <div class="tl-idle-title">Siap Mendeteksi</div>
            <div class="tl-idle-sub">${meta.isVideo ? 'Analisis video & konten sosial media' : 'Deteksi hoax, clickbait & konten menyesatkan'}</div>
          </div>
          <button class="tl-btn-analyze" id="tl-analyze-btn">Analisis Sekarang</button>
        </div>
        <div id="tl-loading" style="display:none">
          <div class="tl-loading-wrap">
            <div class="tl-loader"></div>
            <div class="tl-steps" id="tl-steps">
              <div class="tl-step active" id="step-extract">Mengekstrak konten...</div>
              <div class="tl-step" id="step-analyze">Menganalisis dengan AI...</div>
              <div class="tl-step" id="step-verify">Memverifikasi klaim...</div>
            </div>
          </div>
        </div>
        <div id="tl-result" style="display:none"></div>
        <div id="tl-error" style="display:none">
          <div class="tl-error-wrap">
            <div class="tl-error-title">Analisis Gagal</div>
            <div class="tl-error-msg" id="tl-error-msg"></div>
            <button class="tl-btn-retry" id="tl-retry">Coba Lagi</button>
          </div>
        </div>
      </div>`;

    document.body.appendChild(panel);
    fab.addEventListener('click', togglePanel);
    document.getElementById('tl-close').addEventListener('click', closePanel);
    document.getElementById('tl-analyze-btn').addEventListener('click', startAnalysis);
    document.getElementById('tl-retry').addEventListener('click', startAnalysis);
  }

  function togglePanel() { panel.classList.toggle('tl-panel-open'); fab.classList.toggle('tl-fab-active'); }
  function closePanel()  { panel.classList.remove('tl-panel-open'); fab.classList.remove('tl-fab-active'); }
  function showState(s)  { ['idle','loading','result','error'].forEach(x=>{ const el=document.getElementById(`tl-${x}`); if(el) el.style.display=x===s?'block':'none'; }); }

  function animateSteps() {
    const steps = ['step-extract','step-analyze','step-verify'];
    let i = 0;
    const iv = setInterval(() => {
      document.querySelectorAll('.tl-step').forEach(s=>s.classList.remove('active'));
      if (i < steps.length) { document.getElementById(steps[i])?.classList.add('active'); i++; }
      else clearInterval(iv);
    }, 1200);
    return iv;
  }

  async function startAnalysis() {
    if (isAnalyzing) return;
    isAnalyzing = true;
    showState('loading');
    const iv   = animateSteps();
    const data = getPageData();
    const txt  = `TITLE: ${data.title}\nURL: ${data.url}\nPLATFORM: ${data.platform.toUpperCase()}\n\n${data.text}`;

    chrome.runtime.sendMessage(
      { type:'ANALYZE_TEXT', text:txt, lang:data.lang, imageUrls:data.imageUrls, url:data.url, title:data.title, platform:data.platform },
      (response) => {
        clearInterval(iv);
        isAnalyzing = false;
        if (chrome.runtime.lastError) { showError('Koneksi ke background gagal. Reload halaman.'); return; }
        if (response?.success) {
          showResult(response.result, response.mode, data.platformMeta);
          const result = response.result;

          chrome.storage.local.get('ipsMode', ({ ipsMode }) => {
            // IDS mode (ipsMode = false): tampilkan hasil analisis di panel TANPA intervensi visual
            if (!ipsMode) return;

            // ── IPS mode aktif: ambil tindakan berdasarkan hasil ──
            const score = result.credibilityScore ?? 100;

            // TIER 1: Porno / Judi → redirect ke blocked.html via background
            if (isPornoOrJudi()) {
              const isPorno = PORNO_PATTERNS.some(p => p.test((location.href + ' ' + document.title + ' ' + (document.body?.innerText?.substring(0,500)||'')).toLowerCase()));
              const cat = isPorno ? 'Konten Porno' : 'Judi Online';
              const sig = isPorno ? 'SIG-013' : 'SIG-011';
              chrome.runtime.sendMessage({
                type: 'IPS_REDIRECT_BLOCKED',
                domain: location.hostname,
                cat, sig
              });
              return;
            }

            // TIER 2: Hoaks / Clickbait / Misleading dengan skor < 50 → blur + popup kecil
            const burukVerdicts = ['HOAX', 'CLICKBAIT', 'MISLEADING'];
            if (burukVerdicts.includes(result.verdict) && score < 50) {
              applyBlurPopup(result.verdict, score, result.redFlags, result.summary);
              return;
            }

            // TIER 3: Kredibel (skor ≥ 50) → tidak ada intervensi sama sekali
          });
        } else {
          showError(response?.error || 'Analisis gagal. Cek API Key di popup.');
        }
      }
    );
  }

  function showResult(data, mode, platformMeta) {
    const s    = VS[data.verdict] || VS.UNCERTAIN;
    const el   = document.getElementById('tl-result');
    const score= data.credibilityScore ?? 50;

    const rfHTML = (data.redFlags||[]).length
      ? `<div class="tl-section"><div class="tl-section-label">Red Flags</div><div class="tl-tags">${data.redFlags.map(f=>`<span class="tl-tag-red">${f}</span>`).join('')}</div></div>` : '';
    const imgHTML= data.imageAnalysis
      ? `<div class="tl-section"><div class="tl-section-label">Analisis Gambar</div><div class="tl-summary-text">${data.imageAnalysis}</div></div>` : '';
    const srcHTML= (data.webSources||[]).length
      ? `<div class="tl-section"><div class="tl-section-label">Sumber Referensi</div>${data.webSources.map(src=>`<div class="tl-reason-item">${src}</div>`).join('')}</div>` : '';
    const ambHTML= data.ambiguityNote
      ? `<div class="tl-ambiguity">${data.ambiguityNote}</div>` : '';

    el.innerHTML = `
      <div class="tl-result-card" style="background:${s.bg};border-color:${s.border}">
        <div class="tl-verdict-row">
          <div class="tl-verdict-info">
            <div class="tl-verdict-label" style="color:${s.color}">${s.label}</div>
            <div class="tl-verdict-conf">Keyakinan ${data.confidence}%</div>
          </div>
          <div class="tl-score-ring" style="--ring-color:${s.color}">
            <div class="tl-score-num" style="color:${s.color}">${score}</div>
            <div class="tl-score-sub">/ 100</div>
          </div>
        </div>
        <div class="tl-bar-wrap"><div class="tl-bar-fill" style="width:${score}%;background:${s.color}"></div></div>
        <div class="tl-bar-hint">Skor Kredibilitas</div>
      </div>
      ${ambHTML}
      <div class="tl-section"><div class="tl-section-label">Ringkasan</div><div class="tl-summary-text">${data.summary}</div></div>
      <div class="tl-section"><div class="tl-section-label">Alasan</div>${(data.reasons||[]).map(r=>`<div class="tl-reason-item">${r}</div>`).join('')}</div>
      ${rfHTML}${imgHTML}${srcHTML}
      <div class="tl-footer-badges">
        <span class="tl-badge" style="color:${platformMeta?.color||'#64b4ff'}">${platformMeta?.label||'Web'}</span>
        <span class="tl-badge">${data.language==='ID'?'Indonesia':'English'}</span>
        <span class="tl-badge tl-badge-mode">${mode==='AI'||mode==='AI_WEB'?'Claude AI':'Offline'}</span>
      </div>
      <button class="tl-btn-reanalyze" id="tl-reanalyze">Analisis Ulang</button>`;

    showState('result');
    document.getElementById('tl-reanalyze')?.addEventListener('click', () => {
      showState('idle');
      fab.querySelector('.tl-fab-ring').style.borderColor = '';
      fab.querySelector('.tl-fab-ring').style.boxShadow   = '';
    });
    fab.querySelector('.tl-fab-ring').style.borderColor = s.color;
    fab.querySelector('.tl-fab-ring').style.boxShadow   = `0 0 12px ${s.color}80`;
  }

  function showError(msg) {
    const el = document.getElementById('tl-error-msg');
    if (el) el.textContent = msg;
    showState('error');
  }

  // ── MESSAGE LISTENER ───────────────────────────────────────────────────
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === 'PING')           { sendResponse({ ok:true }); return false; }
    if (msg.type === 'GET_PAGE_CONTENT') { sendResponse(getPageData()); return false; }
    if (msg.type === 'TOGGLE_SIDEBAR') { togglePanel(); sendResponse({ ok:true }); return false; }
    if (msg.type === 'IPS_MODE_CHANGED') {
      if (!msg.ipsMode) removeIpsBlock();
      sendResponse({ ok:true }); return false;
    }
    if (msg.type === 'START_ANALYSIS') {
      if (!panel?.classList.contains('tl-panel-open')) togglePanel();
      startAnalysis();
      sendResponse({ ok:true }); return false;
    }
    if (msg.type === 'REDIRECT_BLOCKED') {
      sendResponse({ ok:true }); return false;
    }
  });

  // ── PRE-BLOCK: Block instan dari URL/title SEBELUM konten sempat tampil ──
  // Porno & judi → block visual segera via visibility:hidden, lalu redirect (IPS) atau popup (IDS)
  const PREBLUR_URL_PATTERNS = [
    /\b(porn|bokep|xxx|xvideos|xnxx|pornhub|redtube|youporn|brazzers|onlyfans)\b/i,
    /\b(slot.?gacor|togel|sbobet|poker.?online|bandar.?judi|agen.?slot|casino.?online|maxwin|scatter.?hitam|daftar.?slot|link.?slot)\b/i,
  ];

  function checkPreBlur() {
    const checkStr = (location.href + ' ' + document.title).toLowerCase();
    if (!PREBLUR_URL_PATTERNS.some(p => p.test(checkStr))) return false;

    // Sembunyikan body segera — TIDAK pakai filter:blur di <html> karena
    // filter CSS pada parent element akan ikut mem-blur semua child (termasuk popup)
    const style = document.createElement('style');
    style.id = 'tl-preblur-style';
    style.textContent = 'body{visibility:hidden!important;overflow:hidden!important}';
    (document.head || document.documentElement).appendChild(style);

    const doAction = () => {
      // Hapus visibility hidden — diganti dengan overlay + popup/redirect
      document.getElementById('tl-preblur-style')?.remove();
      document.body.style.visibility = '';

      const isPorno = PREBLUR_URL_PATTERNS[0].test(checkStr);
      const cat = isPorno ? 'Konten Porno' : 'Judi Online';
      const sig = isPorno ? 'SIG-013' : 'SIG-011';

      chrome.storage.local.get('ipsMode', ({ ipsMode }) => {
        if (ipsMode === false) {
          // IDS mode: popup peringatan + blur overlay (tidak redirect)
          applyBlurPopup('PORNO_JUDI', null, [], '');
        } else {
          // IPS mode: pasang overlay hitam dulu agar konten tidak flash, lalu redirect via background
          const ov = document.createElement('div');
          ov.style.cssText = 'position:fixed;inset:0;z-index:2147483646;background:#0f1117;pointer-events:all';
          document.body.appendChild(ov);
          chrome.runtime.sendMessage({ type: 'IPS_REDIRECT_BLOCKED', domain: location.hostname, cat, sig });
        }
      });
    };

    if (document.body) doAction();
    else document.addEventListener('DOMContentLoaded', doAction);

    return true;
  }

  // ── AUTO-ANALYZE: Analisis otomatis saat halaman dimuat ───────────────
  function autoAnalyze() {
    chrome.storage.local.get(['ipsMode', 'autoAnalyze'], ({ ipsMode, autoAnalyze: aa }) => {
      // Auto-analyze aktif jika:
      // - ipsMode ON (IPS/IDS perlu data analisis konten untuk bereaksi), ATAU
      // - autoAnalyze ON (user minta analisis otomatis)
      // Mode IDS juga butuh auto-analyze agar panel terbuka otomatis dgn hasil
      if (!ipsMode && !aa) return;

      // Tunggu konten halaman siap (terutama TikTok yang SPA)
      const platform = detectPlatform();
      const delay = ['tiktok','instagram','twitter','youtube'].includes(platform) ? 2500 : 1000;

      setTimeout(() => {
        if (isAnalyzing) return;
        const data = getPageData();
        // Minimal ada konten cukup untuk dianalisis
        if (data.text.split(/\s+/).length < 10) return;

        // Buka panel otomatis
        if (panel && !panel.classList.contains('tl-panel-open')) {
          panel.classList.add('tl-panel-open');
          fab?.classList.add('tl-fab-active');
        }
        startAnalysis();
      }, delay);
    });
  }

  // ── INIT ───────────────────────────────────────────────────────────────
  // 1. Pre-blur instan (cek URL sebelum DOM siap)
  const isPreBlurred = checkPreBlur();

  // 2. Saat DOM siap → buat UI + auto-analyze
  function onReady() {
    createUI();
    autoAnalyze();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', onReady);
  else onReady();
})();
