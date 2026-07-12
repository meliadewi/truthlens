// TruthLens v2.5.3 — Background Service Worker

chrome.runtime.onInstalled.addListener((details) => {
  const defaults = {
    analysisCount: 0,
    detectedHoax: 0,
    apiKey: '',
    history: [],
    weeklyStats: {},
    ipsMode: true,
    autoAnalyze: true,
    nidsEnabled: true,
    nidsIpsMode: true,
    nidsAlerts: [],
    // Reset blockedDomains setiap install/update — cegah domain lama yang salah blokir
    ipsBlockedDomains: [],
  };
  if (details.reason === 'install') {
    chrome.storage.local.set(defaults);
  } else if (details.reason === 'update') {
    // Saat update, hanya reset blockedDomains & alerts — jaga apiKey & history user
    chrome.storage.local.set({ ipsBlockedDomains: [], nidsAlerts: [] });
  }
});

// ── NIDS: Network-based Intrusion Detection ───────────────────────────────

// Signature rules — mirip Snort rules tapi versi browser
const NIDS_SIGNATURES = [
  // SQL Injection
  { id: 'SIG-001', severity: 'HIGH',   category: 'SQL Injection',      pattern: /(\bunion\b.{0,20}\bselect\b|\bselect\b.{0,30}\bfrom\b|\bdrop\b.{0,10}\btable\b|--|%27|%3D|1%3D1)/i },
  // XSS
  { id: 'SIG-002', severity: 'HIGH',   category: 'XSS',                pattern: /(<script[\s>]|javascript:|onerror\s*=|onload\s*=|%3Cscript|alert\s*\(|document\.cookie)/i },
  // Path Traversal
  { id: 'SIG-003', severity: 'MEDIUM', category: 'Path Traversal',     pattern: /(\.\.\/|\.\.\\|%2e%2e%2f|%252e%252e)/i },
  // Command Injection — ketat: hindari false positive dari ; di CSS font URL atau query string biasa
  { id: 'SIG-004', severity: 'HIGH',   category: 'Command Injection',  pattern: /(\|\s*\w+\s*(rm|wget|curl|cat|bash|sh|python|perl|php)|\$\(|\`\s*(rm|wget|curl|bash|sh)|\bshell_exec\s*\(|\bsystem\s*\(|%60|cmd=|exec=)/i },
  // Suspicious User-Agent
  { id: 'SIG-005', severity: 'MEDIUM', category: 'Suspicious Scanner', pattern: /(sqlmap|nikto|nmap|masscan|nessus|burpsuite|metasploit|hydra|acunetix)/i },
  // Sensitive file access
  { id: 'SIG-006', severity: 'MEDIUM', category: 'Sensitive File',     pattern: /(\/etc\/passwd|\/etc\/shadow|web\.config|\.env|phpinfo\.php|wp-config\.php)/i },
  // Open Redirect — diperketat: hanya flag jika parameter redirect mengarah ke domain yang bukan dari request yang sama
  // Pola umum pada CMS berita (redirect=http) diabaikan jika dari domain terpercaya (sudah difilter isTrustedDomain)
  { id: 'SIG-007', severity: 'LOW',    category: 'Open Redirect',      pattern: /([\?&](redirect|url|next|return|goto|destination)=https?:\/\/[^&'"]{10,})/i },
  // Crypto Mining / Malvertising
  { id: 'SIG-008', severity: 'MEDIUM', category: 'Crypto Mining',      pattern: /(coinhive|cryptoloot|coin-hive|mining\.js|miner\.start)/i },
  // Data Exfiltration pattern — diperketat, hindari false positive analytics normal di website berita
  // Hanya cocok jika ada literal string cookie yang digabung ke URL eksternal mencurigakan
  { id: 'SIG-009', severity: 'HIGH',   category: 'Data Exfiltration',  pattern: /document\.cookie\s*\+.{0,50}(fetch|XMLHttpRequest|sendBeacon)\s*\(\s*['"]https?:\/\/[^'"]{5,}/i },
  // Phishing indicators
  // Phishing — HIGH agar langsung redirect ke blocked.html
  { id: 'SIG-010', severity: 'HIGH',   category: 'Phishing URL',       pattern: /(paypa1|g00gle|faceb00k|amaz0n|secure-login|verify-account|update-billing)/i },
  // Judi Online — HIGH, redirect ke blocked.html
  // Pattern 1: frasa judol di URL/path
  { id: 'SIG-011', severity: 'HIGH', category: 'Judi Online',
    pattern: /(slot.{0,15}(gacor|maxwin|scatter|pragmatic|zeus|olympus|mahjong|bonanza|777|88|99|138|168|365)|togel.{0,10}(online|hari|sgp|hk|sdy)|sbobet|idn.?poker|idn.?play|idn.?slot|poker.{0,10}(online|uang)|bandar.{0,10}(bola|judi|togel)|agen.{0,10}(slot|casino|judi)|daftar.{0,10}(slot|togel|judi)|login.{0,10}slot|link.{0,10}(slot|alternatif)|rtp.{0,10}slot|bocoran.{0,10}slot|demo.{0,10}(slot|pragmatic)|deposit.{0,10}(slot|pulsa|dana|gopay)|withdraw|jackpot.{0,10}slot)/i },
  // Pattern 2: nama brand situs judol Indonesia yang umum di hostname/URL
  { id: 'SIG-014', severity: 'HIGH', category: 'Judi Online',
    pattern: /(slot(77+|88+|99+|168|138|189|369|777|888|999)|zeus\d{2,}|mahjong.?ways|wild.?bandito|starlight.?princess|gates.?of.?olympus|sweet.?bonanza|pragmatic.?play.*slot|pg.?soft.*slot|habanero.*slot|joker.*gaming|cq9.*slot|nextspin|playstar|spadegaming|onetouch|mancala|jili.*slot|skywind|playtech.*slot|live22|pussy888|kiss918|mega888|xe88|ace333)/i },
  // Porno — HIGH, redirect ke blocked.html
  { id: 'SIG-013', severity: 'HIGH',   category: 'Konten Porno',       pattern: /(porn|bokep|xxx|xvideos|xnxx|pornhub|redtube|youporn|brazzers|onlyfans[\-_]?leak|situs[\-_]?dewasa|video[\-_]?mesum|konten[\-_]?18\+)/i },
  { id: 'SIG-012', severity: 'HIGH',   category: 'Konten Berbahaya',   pattern: /(beli.*(narkoba|sabu|ganja|kokain)|jual.*(senjata|pistol|narkotika)|cara.*(rakit bom|buat bom)|hack.*akun|carding|skimming.*atm)/i },
];

const SEVERITY_SCORE = { HIGH: 3, MEDIUM: 2, LOW: 1 };

// ── TRUSTED DOMAIN WHITELIST (skip NIDS scan) ────────────────────────────
// Domain CDN, API resmi, dan platform besar yang sering false-positive
const TRUSTED_DOMAINS = [
  // Google
  'fonts.googleapis.com', 'fonts.gstatic.com', 'gstatic.com',
  'googleapis.com', 'accounts.google.com', 'google.com',
  'googletagmanager.com', 'googlesyndication.com', 'doubleclick.net',
  // TikTok
  'tiktok.com', 'tiktokv.com', 'tiktokcdn.com', 'tiktokcdn-us.com',
  'byteoversea.com', 'ibytedtos.com', 'musical.ly',
  // Meta / Facebook / Instagram
  'facebook.com', 'fbcdn.net', 'instagram.com', 'cdninstagram.com',
  // Twitter / X
  'twitter.com', 'x.com', 'twimg.com', 't.co',
  // YouTube
  'youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com',
  // CDN umum
  'cdn.jsdelivr.net', 'cdnjs.cloudflare.com', 'unpkg.com',
  'cloudflare.com', 'fastly.net', 'akamaized.net', 'akamai.net',
  // Analytics & tracking (sudah umum, bukan ancaman)
  'analytics.google.com', 'hotjar.com', 'mixpanel.com', 'segment.io',
  // Microsoft
  'microsoft.com', 'microsoftonline.com', 'office.com', 'live.com',
  // Apple
  'apple.com', 'icloud.com',
  // Shopee, Tokopedia, Lazada (e-commerce ID)
  'shopee.co.id', 'shopeecdn.com', 'tokopedia.com', 'lazada.co.id',
  // AWS / Azure / GCP
  'amazonaws.com', 'azure.com', 'azurewebsites.net', 'cloudfront.net',
  // Media berita Indonesia terpercaya — cegah false positive IPS
  'kumparan.com', 'kumparannews.com', 'kumparan.id',
  'kompas.com', 'kompas.id', 'kompasiana.com', 'grid.id',
  'detik.com', 'detiknetwork.com',
  'liputan6.com', 'sctv.co.id', 'indosiar.com',
  'cnnindonesia.com', 'cnbcindonesia.com',
  'republika.co.id', 'antaranews.com',
  'tempo.co', 'koran-tempo.com',
  'tribunnews.com', 'tribun-timur.com',
  'okezone.com', 'sindonews.com',
  'medcom.id', 'metrotvnews.com',
  'suara.com', 'merdeka.com',
  'bisnis.com', 'kontan.co.id',
  // Lainnya
  'jquery.com', 'bootstrapcdn.com', 'wp.com', 'wordpress.com',
];

function isTrustedDomain(hostname) {
  return TRUSTED_DOMAINS.some(trusted =>
    hostname === trusted || hostname.endsWith('.' + trusted)
  );
}

function analyzeRequest(details) {
  const url = details.url || '';
  const urlObj = (() => { try { return new URL(url); } catch { return null; } })()
  if (!urlObj) return null;

  // Skip browser-internal & extension URLs
  if (['chrome:', 'chrome-extension:', 'about:', 'data:'].includes(urlObj.protocol)) return null;

  // Skip trusted domains — cegah false positive pada CDN & API resmi
  if (isTrustedDomain(urlObj.hostname)) return null;

  // ── FIX: scan hostname + path + query secara terpisah
  // Situs judol biasanya pakai hostname seperti "slot777.xyz" atau path "/slot-gacor/"
  // Jika hanya scan full URL string, pattern bisa miss karena ada noise di antara kata kunci
  const hostname  = urlObj.hostname.toLowerCase();
  const pathname  = urlObj.pathname.toLowerCase();
  const search    = urlObj.search.toLowerCase();
  const scanStr   = hostname + ' ' + pathname + ' ' + search + ' '
    + (details.requestHeaders || []).map(h => `${h.name}:${h.value}`).join(' ');

  const alerts = [];

  // ── QUICK CHECK: hostname judol yang sangat jelas (tangkap slot777, zeus222, dll)
  const JUDOL_HOSTNAME = /^(slot|togel|judi|poker|casino|betting|taruhan|sbobet|bola|parlay|live22|idn|rtp|gacor|scatter|maxwin|olympus|mahjong|zeus|bonanza|pragmatic|pg[-.]?soft|jackpot|777|888|99|138|168|365)/i;
  const JUDOL_KEYWORD_IN_HOST = /(slot\d{2,}|zeus\d{2,}|togel\d{2,}|judi\d{2,}|poker\d{2,}|\d{3,}slot|\d{3,}togel|gacor|maxwin|jackpot|rtp.?live|scatter.?hitam)/i;

  if (JUDOL_HOSTNAME.test(hostname) || JUDOL_KEYWORD_IN_HOST.test(hostname)) {
    alerts.push({
      sigId: 'SIG-011',
      severity: 'HIGH',
      category: 'Judi Online',
      url: url.substring(0, 200),
      domain: urlObj.hostname,
      method: details.method || 'GET',
      timestamp: new Date().toISOString(),
      type: details.type || 'unknown'
    });
    return alerts; // langsung return, tidak perlu scan lanjutan
  }

  for (const sig of NIDS_SIGNATURES) {
    if (sig.pattern.test(scanStr)) {
      alerts.push({
        sigId: sig.id,
        severity: sig.severity,
        category: sig.category,
        url: url.substring(0, 200),
        domain: urlObj.hostname,
        method: details.method || 'GET',
        timestamp: new Date().toISOString(),
        type: details.type || 'unknown'
      });
    }
  }

  return alerts.length ? alerts : null;
}

// ── IPS ACTION ENGINE ────────────────────────────────────────────────────

// Domains blocked by IPS (persisted in storage)
let blockedDomains = new Set();

function loadBlockedDomains() {
  chrome.storage.local.get('ipsBlockedDomains', ({ ipsBlockedDomains = [] }) => {
    blockedDomains = new Set(ipsBlockedDomains);
  });
}

function addBlockedDomain(domain) {
  blockedDomains.add(domain);
  chrome.storage.local.get('ipsBlockedDomains', ({ ipsBlockedDomains = [] }) => {
    const updated = [...new Set([...ipsBlockedDomains, domain])];
    chrome.storage.local.set({ ipsBlockedDomains: updated });
  });
}

function removeBlockedDomain(domain) {
  blockedDomains.delete(domain);
  chrome.storage.local.get('ipsBlockedDomains', ({ ipsBlockedDomains = [] }) => {
    chrome.storage.local.set({ ipsBlockedDomains: ipsBlockedDomains.filter(d => d !== domain) });
  });
}

// Inject warning page into a tab (NIDS medium severity)
function injectWarningPage(tabId, alertData) {
  chrome.scripting.executeScript({
    target: { tabId },
    func: (sev, cat, sig, domain) => {
      if (document.getElementById('tl-nids-overlay')) return;
      const sevColor = sev === 'HIGH' ? '#ef4444' : sev === 'MEDIUM' ? '#f59e0b' : '#3b82f6';

      // Layer 1: Blur overlay (pointer-events:none agar tidak block popup)
      const overlayEl = document.createElement('div');
      overlayEl.id = 'tl-nids-overlay';
      overlayEl.style.cssText = [
        'position:fixed', 'inset:0', 'z-index:2147483640',
        'backdrop-filter:blur(8px)', '-webkit-backdrop-filter:blur(8px)',
        'background:rgba(0,0,0,0.82)',
        'pointer-events:none',
      ].join(';');
      document.body.appendChild(overlayEl);
      document.body.style.overflow = 'hidden';

      // Layer 2: Popup (z-index di atas overlay, pointer-events:all)
      const popup = document.createElement('div');
      popup.id = 'tl-nids-warning';
      popup.style.cssText = [
        'position:fixed',
        'top:50%', 'left:50%',
        'transform:translate(-50%,-50%)',
        'z-index:2147483647',
        'max-width:420px', 'width:88vw',
        'text-align:center',
        'font-family:-apple-system,BlinkMacSystemFont,Inter,sans-serif',
        'padding:24px',
        'pointer-events:all',
        'background:#1a1d27',
        `border:1.5px solid ${sevColor}44`,
        'border-radius:16px',
        `box-shadow:0 20px 60px rgba(0,0,0,0.9),0 0 0 1px ${sevColor}22`,
      ].join(';');
      popup.innerHTML = `
        <div style="font-size:48px;margin-bottom:12px">⚠️</div>
        <div style="font-size:10px;font-weight:700;letter-spacing:2px;color:${sevColor};text-transform:uppercase;margin-bottom:8px">TruthLens NIDS — Ancaman Terdeteksi</div>
        <div style="font-size:22px;font-weight:800;color:#fff;margin-bottom:6px">${cat}</div>
        <div style="font-size:12px;color:rgba(255,255,255,0.45);margin-bottom:4px">Signature: ${sig} · Severity: <span style="color:${sevColor};font-weight:700">${sev}</span></div>
        <div style="font-size:13px;color:rgba(255,255,255,0.6);line-height:1.6;margin:12px 0 20px">Domain <strong style="color:#fff">${domain}</strong> terdeteksi mengirimkan request mencurigakan yang cocok dengan pola serangan <strong style="color:${sevColor}">${cat}</strong>.</div>
        <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap">
          <button id="tl-nids-back" style="background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.18);color:#fff;padding:10px 22px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer">← Kembali</button>
          <button id="tl-nids-proceed" style="background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.35);color:#f87171;padding:10px 22px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer">Lanjutkan (Risiko Sendiri)</button>
        </div>
        <div style="font-size:10px;color:rgba(255,255,255,0.18);margin-top:16px">TruthLens NIDS · Mode aktif</div>`;
      document.body.appendChild(popup);

      const cleanup = () => {
        document.getElementById('tl-nids-overlay')?.remove();
        document.getElementById('tl-nids-warning')?.remove();
        document.body.style.overflow = '';
      };
      document.getElementById('tl-nids-back').onclick = () => { history.back(); cleanup(); };
      document.getElementById('tl-nids-proceed').onclick = cleanup;
    },
    args: [alertData.severity, alertData.category, alertData.sigId, alertData.domain]
  }).catch(() => {});
}

// Take IPS action based on severity and settings
function takeIpsAction(alerts, tabId, nidsIpsMode) {
  for (const alert of alerts) {
    if (alert.severity === 'HIGH') {
      if (nidsIpsMode) {
        // NIDS + IPS ON → blokir domain + redirect ke blocked.html
        addBlockedDomain(alert.domain);
        if (tabId && tabId > 0) {
          chrome.tabs.update(tabId, {
            url: chrome.runtime.getURL('src/blocked.html')
              + '?domain=' + encodeURIComponent(alert.domain)
              + '&cat='    + encodeURIComponent(alert.category)
              + '&sig='    + encodeURIComponent(alert.sigId)
          });
        }
      } else {
        // NIDS + IDS (IPS OFF) → hanya warning overlay, tidak redirect, tidak blokir
        if (tabId && tabId > 0) {
          setTimeout(() => injectWarningPage(tabId, alert), 300);
        }
      }
    } else if (alert.severity === 'MEDIUM') {
      // MEDIUM → selalu warning overlay saja (baik IPS maupun IDS)
      if (tabId && tabId > 0) {
        setTimeout(() => injectWarningPage(tabId, alert), 300);
      }
    }
    // LOW → hanya log, tidak ada intervensi
  }
}

// Listen to web requests when NIDS is enabled
let nidsListenerActive = false;

function activateNIDS() {
  if (nidsListenerActive) return;
  nidsListenerActive = true;
  loadBlockedDomains();

  chrome.webRequest.onBeforeSendHeaders.addListener(
    (details) => {
      chrome.storage.local.get(['nidsEnabled', 'nidsIpsMode'], ({ nidsEnabled, nidsIpsMode }) => {
        if (!nidsEnabled) return;

        const urlObj = (() => { try { return new URL(details.url); } catch { return null; } })();
        if (!urlObj) return;

        // ══ RULE 1: Whitelist selalu menang — trusted domain tidak pernah diblokir ══
        if (isTrustedDomain(urlObj.hostname)) return;

        // ══ RULE 2: Hanya redirect tab navigasi UTAMA (main_frame) ══
        // Sub-resource (script, image, xhr, dll) TIDAK redirect → cukup log
        const isMainFrame = details.type === 'main_frame';

        // ══ RULE 3: Cek blocklist hanya untuk main_frame ══
        if (isMainFrame && blockedDomains.has(urlObj.hostname)) {
          if (details.tabId && details.tabId > 0) {
            chrome.tabs.update(details.tabId, {
              url: chrome.runtime.getURL('src/blocked.html') + '?domain=' + encodeURIComponent(urlObj.hostname) + '&cat=Blocked+Domain&sig=IPS-BL'
            });
          }
          return;
        }

        // ══ RULE 4: Scan NIDS hanya untuk main_frame ══
        // Sub-resource (iklan, CDN, tracker) hanya di-log, tidak pernah memicu redirect/block
        if (!isMainFrame) return;

        const alerts = analyzeRequest(details);
        if (!alerts) return;

        chrome.storage.local.get('nidsAlerts', ({ nidsAlerts = [] }) => {
          const updated = [...alerts, ...nidsAlerts].slice(0, 200);
          chrome.storage.local.set({ nidsAlerts: updated });

          // Update badge
          const high = updated.filter(a => a.severity === 'HIGH').length;
          chrome.action.setBadgeText({ text: high > 0 ? (high > 99 ? '99+' : String(high)) : '' });
          if (high > 0) chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });

          // IPS: take action (hanya main_frame yang sampai sini)
          if (nidsIpsMode && details.tabId && details.tabId > 0) {
            takeIpsAction(alerts, details.tabId, nidsIpsMode);
          }
        });
      });
    },
    { urls: ['<all_urls>'] },
    ['requestHeaders']
  );
}

// Auto-aktif NIDS + IPS saat browser/extension startup — selalu nyala
chrome.storage.local.get(['nidsEnabled', 'ipsMode', 'ipsBlockedDomains'], ({ nidsEnabled, ipsMode, ipsBlockedDomains = [] }) => {
  blockedDomains = new Set(ipsBlockedDomains);
  // Jika belum pernah set (fresh install sebelum onInstalled fire) → aktifkan semua
  if (nidsEnabled === undefined || nidsEnabled === true) {
    chrome.storage.local.set({ nidsEnabled: true, nidsIpsMode: true, ipsMode: true });
    activateNIDS();
  } else {
    // Pastikan ipsMode selalu tersimpan sebagai true jika belum di-set
    if (ipsMode === undefined) chrome.storage.local.set({ ipsMode: true });
    if (nidsEnabled) activateNIDS();
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'ANALYZE_TEXT') {
    chrome.storage.local.get('apiKey', async ({ apiKey }) => {
      try {
        const hasKey = apiKey && apiKey.trim().startsWith('sk-ant');
        const result = hasKey
          ? await analyzeWithClaude(message.text, message.lang, message.imageUrls || [], apiKey, message.platform || 'article')
          : analyzeOffline(message.text, message.lang, message.platform || 'article');
        await saveToHistory(result, message.url, message.title);
        await updateStats(result);
        sendResponse({ success: true, result, mode: hasKey ? 'AI_WEB' : 'OFFLINE' });
      } catch (err) {
        console.error('TruthLens analysis error:', err);
        try {
          const result = analyzeOffline(message.text, message.lang, message.platform || 'article');
          await saveToHistory(result, message.url, message.title);
          await updateStats(result);
          sendResponse({ success: true, result, mode: 'OFFLINE_FALLBACK' });
        } catch (e) {
          sendResponse({ success: false, error: err.message });
        }
      }
    });
    return true;
  }

  if (message.type === 'GET_STATS') {
    chrome.storage.local.get(['analysisCount', 'detectedHoax', 'history', 'weeklyStats'], sendResponse);
    return true;
  }
  if (message.type === 'GET_HISTORY') {
    chrome.storage.local.get('history', ({ history }) => sendResponse(history || []));
    return true;
  }
  if (message.type === 'CLEAR_HISTORY') {
    chrome.storage.local.set({ history: [] }, () => sendResponse({ ok: true }));
    return true;
  }
  if (message.type === 'EXPORT_CSV') {
    chrome.storage.local.get('history', ({ history }) => sendResponse({ csv: buildCSV(history || []) }));
    return true;
  }
  // ── NIDS handlers ──
  if (message.type === 'IPS_REDIRECT_BLOCKED') {
    // Content script tidak bisa pakai chrome.runtime.getURL yang valid di semua konteks
    // Background punya akses penuh — redirect tab pengirim ke blocked.html
    const tabId = sender?.tab?.id;
    if (tabId && tabId > 0) {
      const url = chrome.runtime.getURL('src/blocked.html')
        + '?domain=' + encodeURIComponent(message.domain || 'unknown')
        + '&cat='    + encodeURIComponent(message.cat    || 'Konten Berbahaya')
        + '&sig='    + encodeURIComponent(message.sig    || 'IPS');
      chrome.tabs.update(tabId, { url });
    }
    sendResponse({ ok: true });
    return true;
  }
  if (message.type === 'TOGGLE_NIDS') {
    const enabled = message.enabled;
    chrome.storage.local.set({ nidsEnabled: enabled }, () => {
      if (enabled) activateNIDS();
      else chrome.action.setBadgeText({ text: '' });
      sendResponse({ ok: true });
    });
    return true;
  }
  if (message.type === 'TOGGLE_NIDS_IPS') {
    chrome.storage.local.set({ nidsIpsMode: message.enabled }, () => sendResponse({ ok: true }));
    return true;
  }
  if (message.type === 'GET_NIDS_ALERTS') {
    chrome.storage.local.get(['nidsAlerts', 'nidsEnabled', 'nidsIpsMode', 'ipsBlockedDomains'], (data) => sendResponse(data));
    return true;
  }
  if (message.type === 'UNBLOCK_DOMAIN') {
    removeBlockedDomain(message.domain);
    sendResponse({ ok: true });
    return true;
  }
  if (message.type === 'CLEAR_NIDS_ALERTS') {
    chrome.storage.local.set({ nidsAlerts: [] }, () => {
      chrome.action.setBadgeText({ text: '' });
      sendResponse({ ok: true });
    });
    return true;
  }
  if (message.type === 'EXPORT_NIDS_CSV') {
    chrome.storage.local.get('nidsAlerts', ({ nidsAlerts }) => {
      sendResponse({ csv: buildNidsCSV(nidsAlerts || []) });
    });
    return true;
  }
});

// ── SAVE & STATS ─────────────────────────────────────────────────────────

async function saveToHistory(result, url, title) {
  const { history = [] } = await chrome.storage.local.get('history');
  const updated = [{
    id: Date.now(),
    url: url || '',
    title: title || 'Untitled',
    verdict: result.verdict,
    credibilityScore: result.credibilityScore,
    confidence: result.confidence,
    summary: result.summary,
    timestamp: new Date().toISOString()
  }, ...history].slice(0, 50);
  await chrome.storage.local.set({ history: updated });
}

async function updateStats(result) {
  const data = await chrome.storage.local.get(['analysisCount', 'detectedHoax', 'weeklyStats']);
  const week = getWeekKey();
  const ws = data.weeklyStats || {};
  if (!ws[week]) ws[week] = { total: 0, hoax: 0, clickbait: 0, credible: 0, misleading: 0, uncertain: 0 };
  ws[week].total++;
  const v = (result.verdict || '').toLowerCase();
  if (ws[week][v] !== undefined) ws[week][v]++;
  await chrome.storage.local.set({
    analysisCount: (data.analysisCount || 0) + 1,
    detectedHoax: (data.detectedHoax || 0) + (result.verdict !== 'CREDIBLE' ? 1 : 0),
    weeklyStats: ws
  });
}

function getWeekKey() {
  const d = new Date(), jan1 = new Date(d.getFullYear(), 0, 1);
  return `${d.getFullYear()}-W${Math.ceil(((d - jan1) / 86400000 + jan1.getDay() + 1) / 7)}`;
}

function buildCSV(history) {
  const headers = ['Timestamp', 'Title', 'URL', 'Verdict', 'Score', 'Confidence', 'Summary'];
  const rows = history.map(h => [
    h.timestamp,
    `"${(h.title || '').replace(/"/g, '""')}"`,
    `"${(h.url || '').replace(/"/g, '""')}"`,
    h.verdict,
    h.credibilityScore,
    h.confidence,
    `"${(h.summary || '').replace(/"/g, '""')}"`
  ].join(','));
  return [headers.join(','), ...rows].join('\n');
}

// ── CLAUDE AI ANALYSIS ──────────────────────────────────────────────────

async function analyzeWithClaude(text, lang, imageUrls, apiKey, platform) {
  const platformContext = {
    youtube:   'YouTube video — analisis judul, deskripsi, dan channel untuk misinformasi.',
    tiktok:    'TikTok video — konten viral pendek, periksa klaim yang mungkin menyesatkan.',
    twitter:   'Postingan X/Twitter — periksa klaim, konteks, dan potensi manipulasi informasi.',
    instagram: 'Postingan Instagram — periksa caption, klaim visual, dan konteks.',
    facebook:  'Postingan Facebook — platform penyebaran hoax umum, periksa klaim dan sumber.',
    reddit:    'Postingan Reddit — periksa klaim dan konteks diskusi.',
    article:   'Artikel web — analisis penuh termasuk sumber, data, dan kredibilitas.',
  }[platform] || 'Konten web umum.';

  const systemPrompt = `Kamu adalah TruthLens, sistem fact-checker AI. HANYA kembalikan JSON valid tanpa markdown, tanpa penjelasan tambahan.

Format response WAJIB (JSON saja):
{
  "verdict": "HOAX"|"CLICKBAIT"|"MISLEADING"|"CREDIBLE"|"UNCERTAIN",
  "confidence": 0-100,
  "language": "ID"|"EN",
  "reasons": ["alasan1","alasan2","alasan3"],
  "redFlags": ["flag1","flag2"],
  "summary": "Ringkasan 2-3 kalimat yang jelas",
  "credibilityScore": 0-100,
  "imageAnalysis": "analisis konsistensi gambar-teks atau null",
  "webSources": ["nama sumber yang ditemukan"],
  "ambiguityNote": "penjelasan jika konten ambigu atau null"
}

Panduan verdict:
- HOAX: klaim palsu yang bisa diverifikasi, informasi yang sengaja dipalsukan
- CLICKBAIT: judul sensasional tidak sesuai isi, manipulasi emosi untuk klik
- MISLEADING: fakta benar tapi konteks sengaja dipotong atau diputarbalikkan
- CREDIBLE: informasi dapat diverifikasi, sumber jelas, bahasa faktual
- UNCERTAIN: bukti tidak cukup, perlu verifikasi lebih lanjut

Konteks platform: ${platformContext}

Red flags Indonesia: "SHARE SEBELUM DIHAPUS", "PEMERINTAH MENYEMBUNYIKAN", huruf kapital berlebihan, "katanya", "konon", banyak tanda seru.
Andalkan pengetahuan kamu untuk menilai klaim berdasarkan fakta yang kamu ketahui.`;

  const userContent = [{
    type: 'text',
    text: `Analisis konten ${lang === 'ID' ? 'Bahasa Indonesia' : 'English'} ini:\n\n${text.substring(0, 3500)}`
  }];

  const requestBody = {
    model: 'claude-sonnet-4-6',
    max_tokens: 2000,
    system: systemPrompt,
    messages: [{ role: 'user', content: userContent }]
    // ── CATATAN: web_search tool DIHAPUS —
    // Tool ini tidak bisa dipakai langsung dari Chrome extension background SW.
    // Fetch dari SW sudah berjalan server-side tanpa batasan CORS, tidak perlu
    // header 'anthropic-dangerous-direct-browser-access'.
  };

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01'
      // ── DIHAPUS: 'anthropic-dangerous-direct-browser-access' — hanya untuk content script/tab
      // ── DIHAPUS: 'anthropic-beta': 'web-search-2025-03-05' — tidak relevan tanpa web_search tool
    },
    body: JSON.stringify(requestBody)
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`API ${res.status}: ${errText}`);
  }

  const data = await res.json();

  // FIX: Tidak ada while loop — web_search dijalankan server-side oleh Anthropic.
  // Response sudah final (stop_reason: 'end_turn') dengan hasil pencarian yang sudah diproses.

  // Ekstrak teks & sumber dari semua block response
  let finalText = '';
  const webSources = [];

  for (const block of (data.content || [])) {
    if (block.type === 'text') {
      finalText += block.text;
    }
    // Ambil judul/url dari hasil web search (jika ada di tool_result block)
    if (block.type === 'tool_result') {
      try {
        const r = typeof block.content === 'string' ? JSON.parse(block.content) : block.content;
        if (r && r.results) {
          r.results.slice(0, 3).forEach(s => {
            if (s.title || s.url) webSources.push(s.title || s.url);
          });
        }
      } catch (e) { /* ignore parse errors */ }
    }
  }

  if (!finalText.trim()) {
    throw new Error('Tidak ada respons teks dari Claude. Coba lagi.');
  }

  // Parse JSON — strip markdown fences if present
  const cleaned = finalText.replace(/```json\s*/gi, '').replace(/```\s*/g, '').trim();

  let parsed;
  try {
    parsed = JSON.parse(cleaned);
  } catch (e) {
    // Try to extract JSON object from response
    const match = cleaned.match(/\{[\s\S]*\}/);
    if (match) {
      parsed = JSON.parse(match[0]);
    } else {
      throw new Error('Format respons tidak valid dari Claude.');
    }
  }

  // Merge web sources
  if (webSources.length) {
    parsed.webSources = [...(parsed.webSources || []), ...webSources].slice(0, 4);
  }

  // Validate required fields
  if (!parsed.verdict || !['HOAX', 'CLICKBAIT', 'MISLEADING', 'CREDIBLE', 'UNCERTAIN'].includes(parsed.verdict)) {
    parsed.verdict = 'UNCERTAIN';
  }
  if (typeof parsed.confidence !== 'number') parsed.confidence = 50;
  if (typeof parsed.credibilityScore !== 'number') parsed.credibilityScore = 50;
  if (!Array.isArray(parsed.reasons)) parsed.reasons = [];
  if (!Array.isArray(parsed.redFlags)) parsed.redFlags = [];

  return parsed;
}

// ── OFFLINE MULTI-LAYER ANALYSIS ─────────────────────────────────────────

function analyzeOffline(text, lang, platform) {
  const lower = text.toLowerCase();
  const wordCount = text.split(/\s+/).length;

  if (wordCount < 30) return {
    verdict: 'UNCERTAIN',
    confidence: 35,
    language: lang,
    credibilityScore: 50,
    reasons: ['Konten terlalu singkat untuk dianalisis dengan akurat'],
    redFlags: [],
    summary: 'Teks terlalu pendek. Buka halaman artikel lengkap untuk analisis yang lebih baik.',
    imageAnalysis: null,
    webSources: [],
    ambiguityNote: 'Butuh minimal 30 kata untuk analisis.'
  };

  const HOAX_ID = ['share sebelum dihapus', 'akan dihapus', 'pemerintah menyembunyikan', 'konspirasi besar', 'vaksin berbahaya', 'chip microchip', 'obat corona', 'akhir dunia', 'media berbohong', 'terbukti bohong', 'info penting jangan sampai', 'rahasia yang disembunyikan', 'mereka tidak mau', 'dokter benci', 'satu trik ajaib'];
  const HOAX_EN = ['government hiding', "they don't want you to know", 'share before removed', 'big conspiracy', 'vaccine kills', 'microchip', 'deep state', 'wake up sheeple', 'media lies', 'doctors hate', 'one weird trick', 'secret they hide', 'banned by', 'censored truth'];
  const CLICK_ID = ['anda tidak akan percaya', 'mengejutkan', 'viral', 'heboh', 'geger', 'rahasia terungkap', 'wajib tahu', 'bikin tercengang', 'syok', '100% terbukti', 'terhebat', 'terparah', 'menggemparkan', 'fenomenal'];
  const CLICK_EN = ["you won't believe", 'shocking', 'must see', 'secret revealed', 'mind blowing', 'guaranteed', '#1 in the world', 'this will shock', 'incredible', 'viral sensation', 'unbelievable'];
  const MISLEAD_ID = ['katanya', 'konon', 'diduga', 'dikabarkan', 'beredar kabar', 'tanpa konfirmasi', 'menurut sumber anonim', 'kabar tidak resmi', 'belum dikonfirmasi', 'ada yang bilang', 'mungkin saja', 'bisa jadi'];
  const MISLEAD_EN = ['allegedly', 'reportedly', 'unconfirmed', 'sources say', 'rumored', 'some say', 'may have', 'supposedly', 'claims to'];
  const CRED_ID = ['berdasarkan data', 'studi menunjukkan', 'penelitian terbaru', 'laporan resmi', 'kementerian', 'universitas', 'dilansir dari', 'menurut ahli', 'jurnal ilmiah', 'bukti menunjukkan', 'data menunjukkan'];
  const CRED_EN = ['according to', 'based on data', 'study shows', 'research', 'percent', 'official report', 'university', 'published in', 'experts say', 'peer reviewed', 'evidence shows', 'data indicates'];

  const SOCIAL_VIRAL = ['share this', 'sebarkan', 'bagikan ke semua', 'tag teman', 'repost', 'rt jika', 'follow untuk', 'subscribe', 'like dan share'];
  const VIDEO_BAIT = ['part 1', 'watch full', 'link di bio', 'baca caption', 'cek pinned', 'klik link', 'swipe untuk', 'lihat selengkapnya di'];

  let scores = { HOAX: 0, CLICKBAIT: 0, MISLEADING: 0, CREDIBLE: 0 };
  const redFlags = [];
  const reasons = [];

  (lang === 'ID' ? HOAX_ID : HOAX_EN).forEach(k => {
    if (lower.includes(k)) { scores.HOAX += 3; redFlags.push(`Indikator hoax: "${k}"`); }
  });
  (lang === 'ID' ? CLICK_ID : CLICK_EN).forEach(k => {
    if (lower.includes(k)) { scores.CLICKBAIT += 2; redFlags.push(`Clickbait: "${k}"`); }
  });
  (lang === 'ID' ? MISLEAD_ID : MISLEAD_EN).forEach(k => {
    if (lower.includes(k)) scores.MISLEADING += 1.5;
  });
  (lang === 'ID' ? CRED_ID : CRED_EN).forEach(k => {
    if (lower.includes(k)) scores.CREDIBLE += 1;
  });

  if (['youtube', 'tiktok', 'instagram', 'facebook', 'twitter'].includes(platform)) {
    SOCIAL_VIRAL.forEach(k => {
      if (lower.includes(k)) { scores.CLICKBAIT += 1.5; redFlags.push(`Taktik viral: "${k}"`); }
    });
    VIDEO_BAIT.forEach(k => {
      if (lower.includes(k)) scores.CLICKBAIT += 1;
    });
  }

  const capsRatio = (text.match(/[A-Z]/g) || []).length / Math.max(text.length, 1);
  const exclCount = (text.match(/!/g) || []).length;
  const linkCount = (text.match(/https?:\/\//g) || []).length;
  const numCount = (text.match(/\d+(%|persen|ribu|juta)?/g) || []).length;

  if (capsRatio > 0.3) { scores.CLICKBAIT += 3; redFlags.push(`Terlalu banyak huruf kapital (${Math.round(capsRatio * 100)}%)`); }
  else if (capsRatio > 0.15) { scores.CLICKBAIT += 1.5; redFlags.push('Banyak huruf kapital'); }

  if (exclCount > 5) { scores.CLICKBAIT += 2; redFlags.push(`${exclCount} tanda seru berlebihan`); }
  else if (exclCount > 2) scores.CLICKBAIT += 1;

  if (linkCount > 1) scores.CREDIBLE += 2;
  if (numCount > 3) scores.CREDIBLE += 1;

  const url = lower;
  const CREDIBLE_DOMAINS = ['kompas.com', 'detik.com', 'republika.co.id', 'cnnindonesia.com', 'bbc.com', 'reuters.com', 'ap.org', 'kemkes.go.id', 'who.int', 'kemenkes', 'kemdikbud', 'kemlu.go.id', 'antaranews.com', 'liputan6.com'];
  const SUSPECT_DOMAINS = ['sebarkan.info', 'infonews', 'faktanews', 'beritaviral', 'kabarviral'];
  if (CREDIBLE_DOMAINS.some(d => url.includes(d))) { scores.CREDIBLE += 4; reasons.push('Berasal dari domain media terpercaya'); }
  if (SUSPECT_DOMAINS.some(d => url.includes(d))) { scores.HOAX += 2; redFlags.push('Domain berpotensi tidak terpercaya'); }

  const extremeWords = ['terkejam', 'terburuk', 'terhebat', 'paling gila', 'gila-gilaan', 'luar biasa', 'dahsyat', 'mengerikan sekali'];
  const extremeCount = extremeWords.filter(w => lower.includes(w)).length;
  if (extremeCount >= 2) { scores.CLICKBAIT += 2; redFlags.push('Bahasa hiperbola berlebihan'); }

  const qCount = (text.match(/\?/g) || []).length;
  if (qCount > 3 && wordCount < 200) scores.MISLEADING += 1;

  const total = Object.values(scores).reduce((a, b) => a + b, 0) || 1;
  const maxScore = Math.max(...Object.values(scores));
  const sortedVerdicts = Object.entries(scores).sort((a, b) => b[1] - a[1]);
  const topVerdict = sortedVerdicts[0];
  const secondVerdict = sortedVerdicts[1];

  let verdict, confidence, ambiguityNote = null;
  const isAmbiguous = maxScore > 0 && secondVerdict[1] > 0 && (secondVerdict[1] / Math.max(topVerdict[1], 1)) > 0.6;

  if (maxScore === 0) {
    verdict = 'UNCERTAIN'; confidence = 40;
    ambiguityNote = 'Tidak ditemukan sinyal yang jelas. Verifikasi manual di Turnbackhoax.id atau Cekfakta.com.';
  } else if (isAmbiguous) {
    verdict = 'UNCERTAIN'; confidence = 45;
    ambiguityNote = `Sinyal campuran: indikator ${topVerdict[0]} dan ${secondVerdict[0]} ditemukan bersamaan. Perlu verifikasi lebih lanjut.`;
  } else {
    verdict = topVerdict[0];
    confidence = Math.min(88, 45 + maxScore * 6);
  }

  if (scores.HOAX > 0) reasons.push(`Ditemukan ${redFlags.filter(f => f.includes('hoax') || f.includes('Indikator')).length} indikator hoax`);
  if (scores.CLICKBAIT > 0) reasons.push(`${Math.floor(scores.CLICKBAIT / 2)} teknik clickbait terdeteksi`);
  if (scores.MISLEADING > 0) reasons.push('Bahasa tidak pasti tanpa sumber yang jelas');
  if (scores.CREDIBLE > 0) reasons.push('Terdapat referensi data yang dapat diverifikasi');
  if (!reasons.length) reasons.push('Tidak ditemukan sinyal mencurigakan yang signifikan');

  const credibilityScore = Math.min(100, Math.max(0, Math.round(
    50 + (scores.CREDIBLE * 8) - (scores.HOAX * 10) - (scores.CLICKBAIT * 4) - (scores.MISLEADING * 3)
  )));

  const summaryMap = {
    HOAX: 'Konten ini mengandung beberapa indikator hoax. Sangat disarankan untuk memverifikasi ke sumber resmi sebelum menyebarkan.',
    CLICKBAIT: 'Konten ini menggunakan teknik clickbait untuk menarik perhatian. Baca dengan kritis dan cek sumber aslinya.',
    MISLEADING: 'Konten ini berpotensi menyesatkan — menggunakan bahasa ambigu atau konteks yang tidak lengkap. Cari informasi dari sumber terpercaya.',
    CREDIBLE: 'Berdasarkan analisis offline, konten ini tampak kredibel. Tetap lakukan verifikasi mandiri untuk memastikan.',
    UNCERTAIN: 'Analisis offline tidak dapat menentukan kredibilitas dengan pasti. Tambahkan API Key Claude untuk analisis AI yang lebih akurat.',
  };

  return {
    verdict, confidence, language: lang,
    reasons: reasons.slice(0, 4),
    redFlags: redFlags.slice(0, 5),
    summary: summaryMap[verdict],
    credibilityScore,
    imageAnalysis: null,
    webSources: [],
    ambiguityNote
  };
}

function buildNidsCSV(alerts) {
  const headers = ['Timestamp', 'Sig ID', 'Severity', 'Category', 'Method', 'Domain', 'URL', 'Type'];
  const rows = alerts.map(a => [
    a.timestamp,
    a.sigId,
    a.severity,
    a.category,
    a.method,
    a.domain,
    `"${(a.url || '').replace(/"/g, '""')}"`,
    a.type
  ].join(','));
  return [headers.join(','), ...rows].join('\n');
}
