// TruthLens v2.2 — Popup Script

const VERDICT_COLORS = {
  HOAX: '#ef4444', CLICKBAIT: '#f59e0b', MISLEADING: '#eab308',
  CREDIBLE: '#10b981', UNCERTAIN: '#94a3b8'
};
const VERDICT_LABELS = {
  HOAX: 'HOAX', CLICKBAIT: 'CLICKBAIT', MISLEADING: 'MENYESATKAN',
  CREDIBLE: 'KREDIBEL', UNCERTAIN: 'TIDAK PASTI'
};
const VERDICT_BG = {
  HOAX: 'rgba(239,68,68,0.08)', CLICKBAIT: 'rgba(245,158,11,0.08)',
  MISLEADING: 'rgba(234,179,8,0.08)', CREDIBLE: 'rgba(16,185,129,0.08)',
  UNCERTAIN: 'rgba(148,163,184,0.08)'
};
const VERDICT_BORDER = {
  HOAX: 'rgba(239,68,68,0.3)', CLICKBAIT: 'rgba(245,158,11,0.3)',
  MISLEADING: 'rgba(234,179,8,0.3)', CREDIBLE: 'rgba(16,185,129,0.3)',
  UNCERTAIN: 'rgba(148,163,184,0.2)'
};
const PLATFORM_COLORS = {
  youtube: '#ff0000', tiktok: '#69c9d0', twitter: '#1d9bf0',
  instagram: '#e1306c', facebook: '#1877f2', reddit: '#ff4500',
  linkedin: '#0a66c2', article: '#3b82f6'
};
const PLATFORM_LABELS = {
  youtube: 'YouTube · Video', tiktok: 'TikTok · Video', twitter: 'X / Twitter',
  instagram: 'Instagram', facebook: 'Facebook', reddit: 'Reddit',
  linkedin: 'LinkedIn', article: 'Artikel Web'
};

let isAnalyzing = false;
let currentPlatform = 'article';

document.addEventListener('DOMContentLoaded', () => {

  // ── TABS ─────────────────────────────────────────────────────────────
  document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach(c => c.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById('tab-' + tab.dataset.tab).classList.add('active');
      if (tab.dataset.tab === 'history') loadHistory();
      if (tab.dataset.tab === 'dashboard') loadDashboard();
      if (tab.dataset.tab === 'nids') { if (window.__loadNids) window.__loadNids(); }
    });
  });

  // ── LOAD SETTINGS ─────────────────────────────────────────────────────
  chrome.storage.local.get(['apiKey', 'analysisCount', 'detectedHoax', 'ipsMode'], (data) => {
    if (data.apiKey) document.getElementById('api-key-input').value = data.apiKey;
    document.getElementById('stat-total').textContent = data.analysisCount || 0;
    document.getElementById('stat-hoax').textContent = data.detectedHoax || 0;
    updateModeBadge(data.apiKey);
    // Load IPS mode state — default true (IPS aktif sejak awal)
    const ipsMode = data.ipsMode !== false; // undefined → true, false → false, true → true
    document.getElementById('ips-toggle').checked = ipsMode;
    updateIpsBadge(ipsMode);
  });

  // ── IDS / IPS TOGGLE ─────────────────────────────────────────────────
  function updateIpsBadge(ipsMode) {
    const badge = document.getElementById('ips-badge');
    const desc  = document.getElementById('ips-desc');
    if (ipsMode) {
      badge.textContent = 'IPS';
      badge.className = 'mode-badge ips';
      desc.textContent = 'konten berbahaya dikunci';
    } else {
      badge.textContent = 'IDS';
      badge.className = 'mode-badge ids';
      desc.textContent = 'Hanya memantau & memberi peringatan';
    }
  }

  document.getElementById('ips-toggle').addEventListener('change', (e) => {
    const ipsMode = e.target.checked;
    chrome.storage.local.set({ ipsMode }, () => {
      updateIpsBadge(ipsMode);
      // Notify active tab so it can apply/remove blocking immediately
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs[0]?.id) {
          chrome.tabs.sendMessage(tabs[0].id, { type: 'IPS_MODE_CHANGED', ipsMode });
        }
      });
    });
  });

  function updateModeBadge(apiKey) {
    const hasKey = apiKey && apiKey.trim().startsWith('sk-ant');
    const dot = document.getElementById('mode-dot');
    const lbl = document.getElementById('mode-label');
    const tip = document.getElementById('offline-tip');
    const apiStatus = document.getElementById('api-status-text');
    dot.className = 'mode-dot ' + (hasKey ? 'ai' : 'offline');
    lbl.textContent = hasKey ? 'Claude AI' : 'Offline';
    lbl.style.color = hasKey ? '#10b981' : '#f59e0b';
    if (tip) tip.style.display = hasKey ? 'none' : 'block';
    if (apiStatus) {
      apiStatus.textContent = hasKey ? '· AI Aktif' : '· Offline';
      apiStatus.style.color = hasKey ? '#10b981' : '#f59e0b';
    }
  }

  // ── API SECTION TOGGLE ────────────────────────────────────────────────
  document.getElementById('api-toggle')?.addEventListener('click', () => {
    document.getElementById('api-section').classList.toggle('open');
  });

  // ── SAVE API KEY ──────────────────────────────────────────────────────
  document.getElementById('save-btn').addEventListener('click', () => {
    const key = document.getElementById('api-key-input').value.trim();
    chrome.storage.local.set({ apiKey: key }, () => {
      const msg = document.getElementById('saved-msg');
      msg.style.display = 'block';
      setTimeout(() => { msg.style.display = 'none'; }, 2500);
      updateModeBadge(key);
    });
  });

  // ── DETECT PLATFORM ───────────────────────────────────────────────────
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs[0]) return;
    const url = tabs[0].url || '';
    let hostname = '';
    try { hostname = new URL(url.startsWith('http') ? url : 'https://unknown').hostname; } catch (e) {}

    let platform = 'article';
    if (hostname.includes('youtube.com')) platform = 'youtube';
    else if (hostname.includes('tiktok.com')) platform = 'tiktok';
    else if (hostname.includes('twitter.com') || hostname.includes('x.com')) platform = 'twitter';
    else if (hostname.includes('instagram.com')) platform = 'instagram';
    else if (hostname.includes('facebook.com')) platform = 'facebook';
    else if (hostname.includes('reddit.com')) platform = 'reddit';
    else if (hostname.includes('linkedin.com')) platform = 'linkedin';

    currentPlatform = platform;
    const color = PLATFORM_COLORS[platform] || '#3b82f6';
    const label = PLATFORM_LABELS[platform] || 'Artikel Web';

    const dot = document.getElementById('platform-dot');
    const text = document.getElementById('platform-text');
    dot.style.background = color;
    dot.style.boxShadow = `0 0 6px ${color}`;
    text.textContent = label;
    text.style.color = color;

    const isAnalyzable = url.startsWith('http://') || url.startsWith('https://');
    if (!isAnalyzable) {
      const btn = document.getElementById('btn-analyze');
      btn.disabled = true;
      text.textContent = 'Halaman tidak dapat dianalisis';
      text.style.color = '#f59e0b';
    }
  });

  // ── HOME STATE MANAGER ─────────────────────────────────────────────────
  function showHomeState(state) {
    const analyzeSection = document.querySelector('.analyze-section');
    const loading = document.getElementById('home-loading');
    const result = document.getElementById('home-result');
    const error = document.getElementById('home-error');

    if (analyzeSection) analyzeSection.style.display = state === 'idle' ? 'block' : 'none';
    if (loading) loading.style.display = state === 'loading' ? 'block' : 'none';
    if (result) result.style.display = state === 'result' ? 'block' : 'none';
    if (error) error.style.display = state === 'error' ? 'block' : 'none';
  }

  function animateLoadingSteps(hasApiKey) {
    const steps = hasApiKey
      ? ['lstep-1', 'lstep-2', 'lstep-3', 'lstep-4']
      : ['lstep-1', 'lstep-2', 'lstep-4'];

    document.querySelectorAll('.loading-step').forEach(s => s.classList.remove('active', 'done'));

    const lstep3 = document.getElementById('lstep-3');
    if (lstep3) lstep3.style.display = hasApiKey ? 'flex' : 'none';

    let i = 0;
    const interval = setInterval(() => {
      if (i < steps.length) {
        document.querySelectorAll('.loading-step').forEach(s => s.classList.remove('active'));
        if (i > 0) {
          const prevEl = document.getElementById(steps[i - 1]);
          if (prevEl) prevEl.classList.add('done');
        }
        const el = document.getElementById(steps[i]);
        if (el) el.classList.add('active');
        i++;
      } else {
        clearInterval(interval);
      }
    }, 900);
    return interval;
  }

  // ── INJECT CONTENT SCRIPT IF NEEDED ──────────────────────────────────
  // Injects content script + CSS into a tab if not already present.
  function ensureContentScript(tabId) {
    return new Promise((resolve) => {
      chrome.tabs.sendMessage(tabId, { type: 'PING' }, (response) => {
        if (chrome.runtime.lastError || !response) {
          // Not injected yet — inject programmatically
          chrome.scripting.insertCSS({ target: { tabId }, files: ['src/sidebar.css'] }, () => {
            if (chrome.runtime.lastError) { /* ignore */ }
            chrome.scripting.executeScript({ target: { tabId }, files: ['src/content.js'] }, () => {
              if (chrome.runtime.lastError) { /* ignore */ }
              // Small delay for script to initialize
              setTimeout(resolve, 300);
            });
          });
        } else {
          resolve();
        }
      });
    });
  }

  // ── ANALYZE BUTTON ────────────────────────────────────────────────────
  document.getElementById('btn-analyze').addEventListener('click', () => {
    if (isAnalyzing) return;
    isAnalyzing = true;
    showHomeState('loading');

    chrome.storage.local.get('apiKey', ({ apiKey }) => {
      const hasKey = apiKey && apiKey.trim().startsWith('sk-ant');
      const stepInterval = animateLoadingSteps(hasKey);

      chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
        if (!tabs[0]) {
          clearInterval(stepInterval);
          isAnalyzing = false;
          showHomeError('Tidak dapat mengakses tab aktif.');
          return;
        }

        const tabId = tabs[0].id;

        // Ensure content script is loaded (inject if missing)
        await ensureContentScript(tabId);

        chrome.tabs.sendMessage(tabId, { type: 'GET_PAGE_CONTENT' }, (pageData) => {
          // Consume lastError to suppress Chrome's unchecked error warning
          void chrome.runtime.lastError;

          if (!pageData) {
            clearInterval(stepInterval);
            isAnalyzing = false;
            showHomeError('Tidak dapat membaca konten halaman. Coba reload halaman terlebih dahulu.');
            return;
          }

          const fullText = `TITLE: ${pageData.title}\nURL: ${pageData.url}\nPLATFORM: ${(pageData.platform || 'article').toUpperCase()}\n\n${pageData.text}`;

          chrome.runtime.sendMessage({
            type: 'ANALYZE_TEXT',
            text: fullText,
            lang: pageData.lang || 'ID',
            imageUrls: pageData.imageUrls || [],
            url: pageData.url,
            title: pageData.title,
            platform: pageData.platform || currentPlatform
          }, (response) => {
            clearInterval(stepInterval);
            isAnalyzing = false;
            void chrome.runtime.lastError;
            if (response?.success) {
              renderResult(response.result, response.mode, pageData.platformMeta);
            } else {
              showHomeError(response?.error || 'Analisis gagal. Pastikan halaman memiliki cukup konten.');
            }
          });
        });
      });
    });
  });

  document.getElementById('btn-retry').addEventListener('click', () => {
    showHomeState('idle');
  });

  document.getElementById('btn-toggle').addEventListener('click', () => {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      if (tabs[0]) {
        await ensureContentScript(tabs[0].id);
        chrome.tabs.sendMessage(tabs[0].id, { type: 'TOGGLE_SIDEBAR' }, () => {
          void chrome.runtime.lastError;
        });
      }
      window.close();
    });
  });

  function showHomeError(msg) {
    document.getElementById('home-error-msg').textContent = msg;
    showHomeState('error');
  }

  // ── RENDER RESULT ─────────────────────────────────────────────────────
  function renderResult(data, mode, platformMeta) {
    const verdict = data.verdict || 'UNCERTAIN';
    const color = VERDICT_COLORS[verdict] || '#94a3b8';
    const bg = VERDICT_BG[verdict] || 'rgba(148,163,184,0.08)';
    const border = VERDICT_BORDER[verdict] || 'rgba(148,163,184,0.2)';
    const score = data.credibilityScore ?? 50;
    const verdictLabel = VERDICT_LABELS[verdict] || verdict;
    const pm = platformMeta || { label: 'Web', color: '#3b82f6', isVideo: false };

    const redFlagsHTML = (data.redFlags || []).length
      ? `<div class="result-section">
           <div class="section-label">Red Flags</div>
           <div class="tags-wrap">${data.redFlags.map(f => `<span class="tag-red">${f}</span>`).join('')}</div>
         </div>` : '';

    const webSourcesHTML = (data.webSources || []).length
      ? `<div class="result-section">
           <div class="section-label">Verifikasi Web</div>
           <div class="tags-wrap">${data.webSources.map(s => `<span class="tag-web">${s}</span>`).join('')}</div>
         </div>` : '';

    const ambiguityHTML = data.ambiguityNote
      ? `<div class="ambiguity-box">${data.ambiguityNote}</div>` : '';

    const videoHTML = pm.isVideo
      ? `<div class="video-notice">Konten Video &middot; ${pm.label}</div>` : '';

    const imgHTML = data.imageAnalysis
      ? `<div class="result-section">
           <div class="section-label">Analisis Gambar</div>
           <div class="summary-text">${data.imageAnalysis}</div>
         </div>` : '';

    const modeLabel = (mode === 'AI' || mode === 'AI_WEB') ? 'Claude AI' : 'Offline';

    const el = document.getElementById('home-result');
    el.innerHTML = `
      <div style="padding:12px 0 6px">
        <div class="verdict-card" style="background:${bg};border-color:${border}">
          <div class="verdict-top">
            <div class="verdict-info">
              <div class="verdict-label" style="color:${color}">${verdictLabel}</div>
              <div class="verdict-conf">Keyakinan ${data.confidence}%</div>
            </div>
            <div class="score-ring">
              <div class="score-big" style="color:${color}">${score}</div>
              <div class="score-small">/ 100</div>
            </div>
          </div>
          <div class="bar-wrap">
            <div class="bar-fill" style="background:${color}" id="score-bar"></div>
          </div>
          <div class="bar-label">Skor Kredibilitas</div>
        </div>

        ${videoHTML}
        ${ambiguityHTML}

        <div class="result-section">
          <div class="section-label">Ringkasan</div>
          <div class="summary-text">${data.summary}</div>
        </div>

        <div class="result-section">
          <div class="section-label">Alasan Analisis</div>
          ${(data.reasons || []).map(r => `<div class="reason-item">${r}</div>`).join('')}
        </div>

        ${redFlagsHTML}${imgHTML}${webSourcesHTML}

        <div class="badges-row">
          <span class="badge" style="color:${pm.color || '#3b82f6'}">${pm.label || 'Web'}</span>
          <span class="badge">${data.language === 'ID' ? 'Indonesia' : 'English'}</span>
          <span class="badge badge-mode">${modeLabel}</span>
        </div>
        <button class="btn-reanalyze" id="btn-reanalyze">Analisis Ulang</button>
      </div>`;

    showHomeState('result');

    // BUG FIX: animate score bar AFTER element is in DOM
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        const bar = document.getElementById('score-bar');
        if (bar) {
          bar.style.transition = 'width 0.8s ease';
          bar.style.width = score + '%';
        }
      });
    });

    chrome.storage.local.get(['analysisCount', 'detectedHoax'], (d) => {
      document.getElementById('stat-total').textContent = d.analysisCount || 0;
      document.getElementById('stat-hoax').textContent = d.detectedHoax || 0;
    });

    document.getElementById('btn-reanalyze')?.addEventListener('click', () => {
      showHomeState('idle');
    });
  }

  // ── HISTORY ───────────────────────────────────────────────────────────
  let allHistory = [];

  function loadHistory() {
    chrome.runtime.sendMessage({ type: 'GET_HISTORY' }, (history) => {
      if (chrome.runtime.lastError) return;
      allHistory = history || [];
      renderHistory(allHistory);
    });
  }

  function renderHistory(items) {
    const el = document.getElementById('history-list');
    if (!items.length) {
      el.innerHTML = '<div class="history-empty">Belum ada riwayat analisis</div>';
      return;
    }
    el.innerHTML = items.map(h => {
      const color = VERDICT_COLORS[h.verdict] || '#94a3b8';
      const label = VERDICT_LABELS[h.verdict] || h.verdict;
      const time = new Date(h.timestamp).toLocaleString('id-ID', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
      return `<div class="history-item" style="border-left-color:${color}" data-url="${h.url || ''}">
        <div class="hi-top">
          <span class="hi-verdict" style="color:${color}">${label}</span>
          <span class="hi-score" style="color:${color}">${h.credibilityScore}/100</span>
        </div>
        <div class="hi-title">${h.title || 'Untitled'}</div>
        <div class="hi-time">${time}</div>
      </div>`;
    }).join('');

    el.querySelectorAll('.history-item').forEach(item => {
      item.addEventListener('click', () => {
        if (item.dataset.url) chrome.tabs.create({ url: item.dataset.url });
      });
    });
  }

  function filterHistory() {
    const q = document.getElementById('history-search').value.toLowerCase();
    const v = document.getElementById('history-filter').value;
    renderHistory(allHistory.filter(h =>
      (!q || (h.title || '').toLowerCase().includes(q) || (h.url || '').toLowerCase().includes(q))
      && (!v || h.verdict === v)
    ));
  }

  document.getElementById('history-search').addEventListener('input', filterHistory);
  document.getElementById('history-filter').addEventListener('change', filterHistory);

  document.getElementById('export-csv').addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'EXPORT_CSV' }, ({ csv }) => {
      if (chrome.runtime.lastError) return;
      const blob = new Blob([csv], { type: 'text/csv' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `truthlens-${Date.now()}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    });
  });

  document.getElementById('clear-history').addEventListener('click', () => {
    if (confirm('Hapus semua riwayat analisis?')) {
      chrome.runtime.sendMessage({ type: 'CLEAR_HISTORY' }, () => {
        allHistory = [];
        renderHistory([]);
      });
    }
  });

  // ── DASHBOARD ─────────────────────────────────────────────────────────
  function loadDashboard() {
    chrome.runtime.sendMessage({ type: 'GET_STATS' }, (data) => {
      if (chrome.runtime.lastError || !data) return;
      const history = data.history || [];
      const counts = { HOAX: 0, CLICKBAIT: 0, MISLEADING: 0, CREDIBLE: 0, UNCERTAIN: 0 };
      history.forEach(h => { if (counts[h.verdict] !== undefined) counts[h.verdict]++; });

      document.getElementById('verdict-grid').innerHTML = Object.entries(counts).map(([v, c]) =>
        `<div class="vb-item">
          <div class="vb-dot" style="background:${VERDICT_COLORS[v]};box-shadow:0 0 5px ${VERDICT_COLORS[v]}60"></div>
          <div class="vb-lbl">${VERDICT_LABELS[v]}</div>
          <div class="vb-num" style="color:${VERDICT_COLORS[v]}">${c}</div>
        </div>`
      ).join('');

      const days = Array.from({ length: 7 }, (_, i) => {
        const d = new Date();
        d.setDate(d.getDate() - (6 - i));
        return d.toISOString().split('T')[0];
      });
      const dayCounts = Object.fromEntries(days.map(d => [d, 0]));
      history.forEach(h => {
        const d = (h.timestamp || '').split('T')[0];
        if (dayCounts[d] !== undefined) dayCounts[d]++;
      });
      const vals = days.map(d => dayCounts[d]);
      const maxVal = Math.max(...vals, 1);
      const dayLabels = ['Min', 'Sen', 'Sel', 'Rab', 'Kam', 'Jum', 'Sab'];

      document.getElementById('week-chart').innerHTML = vals.map((v, i) => {
        const h = Math.max(4, Math.round((v / maxVal) * 68));
        const dn = dayLabels[new Date(days[i]).getDay()];
        return `<div class="bar-col">
          <div class="bar-v">${v || ''}</div>
          <div class="week-bar" style="height:${h}px;background:${v > 0 ? 'linear-gradient(to top,#3b82f6,#8b5cf6)' : 'rgba(255,255,255,0.05)'}"></div>
          <div class="bar-l">${dn}</div>
        </div>`;
      }).join('');

      const total = data.analysisCount || 0;
      const problematic = data.detectedHoax || 0;
      const safe = total - problematic;
      const safeRate = total > 0 ? Math.round((safe / total) * 100) : 0;

      document.getElementById('summary-stats').innerHTML = `
        <div class="summary-row"><span class="summary-lbl">Total Analisis</span><span style="color:#e2e8f0;font-weight:600">${total}</span></div>
        <div class="summary-row"><span class="summary-lbl">Konten Bermasalah</span><span style="color:#ef4444;font-weight:600">${problematic}</span></div>
        <div class="summary-row"><span class="summary-lbl">Konten Aman</span><span style="color:#10b981;font-weight:600">${safe}</span></div>
        <div class="summary-row"><span class="summary-lbl">Tingkat Keamanan</span><span style="color:#60a5fa;font-weight:600">${safeRate}%</span></div>`;
    });
  }
});

// ── NIDS/IPS TAB ──────────────────────────────────────────────────────────────
(function () {
  const toggle      = document.getElementById('nids-toggle');
  const ipsToggle   = document.getElementById('nids-ips-toggle');
  const ipsRow      = document.getElementById('nids-ips-row');
  const dot         = document.getElementById('nids-dot');
  const statusTxt   = document.getElementById('nids-status-txt');
  const countBadge  = document.getElementById('nids-count-badge');
  const alertList   = document.getElementById('nids-alert-list');
  const statsRow    = document.getElementById('nids-stats-row');
  const filterSev   = document.getElementById('nids-filter-sev');
  const filterCat   = document.getElementById('nids-filter-cat');
  const blockedWrap = document.getElementById('nids-blocked-wrap');
  const blockedList = document.getElementById('nids-blocked-list');

  let allAlerts = [];
  let blockedDomains = [];

  function setNidsUi(enabled, ipsMode) {
    if (enabled) {
      dot.classList.add('active');
      statusTxt.textContent = ipsMode ? 'NIDS/IPS Aktif  Deteksi dan Pencegahan' : 'NIDS Aktif Monitoring...';
      statusTxt.style.color = ipsMode ? '#a78bfa' : '#22c55e';
      ipsRow.style.display = 'flex';
    } else {
      dot.classList.remove('active');
      statusTxt.textContent = 'NIDS Nonaktif';
      statusTxt.style.color = '';
      ipsRow.style.display = 'none';
    }
  }

  function renderBlockedDomains(domains) {
    if (!domains || domains.length === 0) {
      blockedWrap.style.display = 'none';
      return;
    }
    blockedWrap.style.display = 'block';
    blockedList.innerHTML = domains.map(d => `
      <div class="nids-blocked-item">
        <span class="nids-blocked-domain">🚫 ${d}</span>
        <button class="nids-unblock-btn" data-domain="${d}">Hapus Blokir</button>
      </div>`).join('');

    blockedList.querySelectorAll('.nids-unblock-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const domain = btn.dataset.domain;
        chrome.runtime.sendMessage({ type: 'UNBLOCK_DOMAIN', domain }, () => {
          blockedDomains = blockedDomains.filter(d => d !== domain);
          renderBlockedDomains(blockedDomains);
        });
      });
    });
  }

  function renderAlerts(alerts) {
    const sevF = filterSev.value;
    const catF = filterCat.value;
    const filtered = alerts.filter(a =>
      (!sevF || a.severity === sevF) &&
      (!catF || a.category === catF)
    );

    const high = alerts.filter(a => a.severity === 'HIGH').length;
    const med  = alerts.filter(a => a.severity === 'MEDIUM').length;
    const low  = alerts.filter(a => a.severity === 'LOW').length;

    document.getElementById('nids-stat-high').textContent = high;
    document.getElementById('nids-stat-med').textContent  = med;
    document.getElementById('nids-stat-low').textContent  = low;

    if (alerts.length > 0) {
      statsRow.style.display = 'flex';
      countBadge.style.display = 'inline-block';
      countBadge.textContent = alerts.length + ' alert';
    } else {
      statsRow.style.display = 'none';
      countBadge.style.display = 'none';
    }

    if (filtered.length === 0) {
      alertList.innerHTML = `<div class="nids-empty">${alerts.length ? 'Tidak ada alert untuk filter ini' : 'Belum ada alert terdeteksi'}</div>`;
      return;
    }

    const actionLabel = { HIGH: 'Tab ditutup & Domain diblokir', MEDIUM: 'Warning page ditampilkan', LOW: 'Dicatat saja' };
    alertList.innerHTML = filtered.slice(0, 100).map(a => {
      const time = new Date(a.timestamp).toLocaleTimeString('id-ID');
      const date = new Date(a.timestamp).toLocaleDateString('id-ID', { day: '2-digit', month: 'short' });
      return `<div class="nids-alert-item">
        <div class="nids-alert-row1">
          <span class="nids-sev sev-${a.severity}">${a.severity}</span>
          <span class="nids-cat">${a.category}</span>
          <span class="nids-sig">${a.sigId}</span>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span class="nids-domain">${a.domain}</span>
          <span class="nids-time">${date} ${time}</span>
        </div>
        <div class="nids-url" title="${a.url}">${a.url}</div>
        <div style="font-size:9px;color:var(--text3);margin-top:3px">${actionLabel[a.severity] || ''}</div>
      </div>`;
    }).join('');
  }

  function loadNids() {
    chrome.runtime.sendMessage({ type: 'GET_NIDS_ALERTS' }, (data) => {
      if (chrome.runtime.lastError) return;
      toggle.checked = !!data.nidsEnabled;
      ipsToggle.checked = !!data.nidsIpsMode;
      setNidsUi(!!data.nidsEnabled, !!data.nidsIpsMode);
      allAlerts = data.nidsAlerts || [];
      blockedDomains = data.ipsBlockedDomains || [];
      renderAlerts(allAlerts);
      renderBlockedDomains(blockedDomains);
    });
  }

  // Toggle NIDS on/off
  toggle && toggle.addEventListener('change', () => {
    const enabled = toggle.checked;
    chrome.runtime.sendMessage({ type: 'TOGGLE_NIDS', enabled }, () => {
      setNidsUi(enabled, ipsToggle.checked);
      if (!enabled) { allAlerts = []; renderAlerts([]); }
    });
  });

  // Toggle IPS mode
  ipsToggle && ipsToggle.addEventListener('change', () => {
    const enabled = ipsToggle.checked;
    chrome.runtime.sendMessage({ type: 'TOGGLE_NIDS_IPS', enabled }, () => {
      setNidsUi(toggle.checked, enabled);
    });
  });

  filterSev && filterSev.addEventListener('change', () => renderAlerts(allAlerts));
  filterCat && filterCat.addEventListener('change', () => renderAlerts(allAlerts));

  document.getElementById('nids-clear')?.addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'CLEAR_NIDS_ALERTS' }, () => {
      allAlerts = [];
      renderAlerts([]);
    });
  });

  document.getElementById('nids-export')?.addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'EXPORT_NIDS_CSV' }, ({ csv }) => {
      const blob = new Blob([csv], { type: 'text/csv' });
      const url  = URL.createObjectURL(blob);
      const a    = document.createElement('a');
      a.href = url;
      a.download = `nids-alerts-${Date.now()}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    });
  });

  setInterval(() => {
    const nidsPane = document.getElementById('tab-nids');
    if (nidsPane && nidsPane.classList.contains('active')) loadNids();
  }, 3000);

  window.__loadNids = loadNids;
})();
