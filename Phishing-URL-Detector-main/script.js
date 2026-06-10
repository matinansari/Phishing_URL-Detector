/* ============================================================
   PhishGuard — script.js
   Phishing URL Detector | CSE Final Year Project
   Ramgovind Institute of Technology
   ============================================================ */

'use strict';

/* ── MODULE-LEVEL STATE ── */
let selectedFile = null;


/* ============================================================
   FEATURE EXTRACTION
   Parses a URL string and returns a flat feature object
   used by the scoring engine.
   ============================================================ */
function extractFeatures(url) {
  const f = {};

  try {
    const raw      = url.trim();
    const hasProto = /^https?:\/\//i.test(raw);
    const full     = hasProto ? raw : 'http://' + raw;
    const u        = new URL(full);
    const host     = u.hostname.toLowerCase();
    const path     = u.pathname + u.search;

    f.url_length      = raw.length;
    f.has_ip          = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    f.has_https       = raw.startsWith('https://');
    f.subdomain_count = host.split('.').length - 2;
    f.has_at          = raw.includes('@');
    f.double_slash    = (raw.match(/\/\//g) || []).length > 1;
    f.dash_in_domain  = host.includes('-');
    f.path_depth      = (u.pathname.match(/\//g) || []).length - 1;
    f.special_chars   = (path.match(/[%#!~*'();]/g) || []).length;
    f.long_path       = path.length > 120;

    f.suspicious_tlds = /\.(tk|ml|ga|cf|gq|xyz|top|click|link|online|site|club|info|biz)$/i.test(host);
    f.url_shortener   = /\b(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|is\.gd|buff\.ly|short\.io|rb\.gy)\b/i.test(host);
    f.brand_spoofing  = countBrandMatches(host);
    f.punycode        = host.startsWith('xn--');
    f.hex_encoding    = /%[0-9a-f]{2}/i.test(raw);
    f.suspicious_words = countSuspiciousWords(raw);

    f.tld      = host.split('.').pop();
    f.domain   = host;
    f.port     = u.port ? parseInt(u.port, 10) : (f.has_https ? 443 : 80);
    f.non_std_port = ![80, 443, 8080, 8443].includes(f.port);

  } catch (err) {
    // URL could not be parsed — mark as error and use minimal features
    f.parse_error      = true;
    f.url_length       = url.length;
    f.suspicious_words = countSuspiciousWords(url);
  }

  return f;
}

/**
 * Counts how many known brand names appear in the hostname.
 * Multiple hits indicate impersonation risk.
 */
function countBrandMatches(host) {
  const brands = [
    'paypal', 'amazon', 'apple', 'google', 'microsoft',
    'facebook', 'netflix', 'instagram', 'bank', 'secure',
    'verify', 'account', 'update', 'login', 'signin',
    'wallet', 'chase', 'wellsfargo', 'citibank', 'ebay'
  ];
  return brands.reduce((count, brand) => count + (host.includes(brand) ? 1 : 0), 0);
}

/**
 * Counts phishing-related keywords found anywhere in the full URL string.
 */
function countSuspiciousWords(url) {
  const keywords = [
    'login', 'signin', 'verify', 'secure', 'update',
    'account', 'banking', 'alert', 'confirm', 'password',
    'click', 'free', 'win', 'prize', 'urgent',
    'suspend', 'unusual', 'activity', 'claim', 'reset'
  ];
  const lower = url.toLowerCase();
  return keywords.reduce((count, word) => count + (lower.includes(word) ? 1 : 0), 0);
}


/* ============================================================
   RISK SCORING ENGINE
   Returns a numeric score (0–100) and a threat level string.
   ============================================================ */
function computeScore(features) {
  if (features.parse_error) {
    return { score: 45, level: 'suspicious' };
  }

  let risk = 0;

  // High-weight signals
  if (features.has_ip)               risk += 35;
  if (features.has_at)               risk += 25;
  if (!features.has_https)           risk += 15;
  if (features.brand_spoofing > 0)   risk += features.brand_spoofing * 18;
  if (features.suspicious_tlds)      risk += 20;
  if (features.url_shortener)        risk += 18;
  if (features.punycode)             risk += 22;

  // Medium-weight signals
  if (features.hex_encoding)         risk += 12;
  if (features.non_std_port)         risk += 15;
  if (features.subdomain_count > 2)  risk += (features.subdomain_count - 2) * 10;
  if (features.suspicious_words > 0) risk += features.suspicious_words * 8;

  // Lower-weight signals
  if (features.url_length > 150)     risk += 12;
  if (features.url_length > 100)     risk += 8;
  if (features.special_chars > 5)    risk += 8;
  if (features.path_depth > 4)       risk += 8;
  if (features.dash_in_domain)       risk += 8;
  if (features.double_slash)         risk += 10;
  if (features.long_path)            risk += 8;

  // Trusted-domain allowlist — cap risk for known-safe TLDs
  const trustedDomains = [
    'google.com', 'gmail.com', 'microsoft.com', 'github.com',
    'stackoverflow.com', 'wikipedia.org', 'youtube.com',
    'facebook.com', 'twitter.com', 'amazon.com',
    'apple.com', 'linkedin.com', 'reddit.com', 'cloudflare.com'
  ];
  const domain = features.domain || '';
  if (trustedDomains.some(d => domain.endsWith(d))) {
    risk = Math.min(risk, 8);
  }

  risk = Math.max(0, Math.min(100, risk));

  let level;
  if      (risk >= 55) level = 'phishing';
  else if (risk >= 25) level = 'suspicious';
  else                 level = 'safe';

  return { score: risk, level };
}


/* ============================================================
   SIGNAL BUILDER
   Converts feature object into an array of human-readable
   signal descriptors for the result card.
   ============================================================ */
function buildSignals(features) {
  if (features.parse_error) {
    return [{ type: 'warn', icon: 'fa-triangle-exclamation', label: 'URL Format', val: 'Unparseable' }];
  }

  const signals = [
    {
      type:  features.has_https ? 'ok' : 'bad',
      icon:  features.has_https ? 'fa-lock' : 'fa-lock-open',
      label: 'Protocol',
      val:   features.has_https ? 'HTTPS (Encrypted)' : 'HTTP — Insecure'
    },
    {
      type:  features.has_ip ? 'bad' : 'ok',
      icon:  'fa-network-wired',
      label: 'Domain Type',
      val:   features.has_ip ? 'Raw IP Address' : 'Named Domain'
    },
    {
      type:  features.suspicious_tlds ? 'bad' : 'ok',
      icon:  'fa-earth-americas',
      label: 'TLD Risk',
      val:   features.suspicious_tlds ? `.${features.tld} (High Risk)` : `.${features.tld} (Normal)`
    },
    {
      type:  features.suspicious_words > 1 ? 'bad' : features.suspicious_words === 1 ? 'warn' : 'ok',
      icon:  'fa-font',
      label: 'Phish Keywords',
      val:   `${features.suspicious_words} detected`
    },
    {
      type:  features.url_length > 150 ? 'bad' : features.url_length > 80 ? 'warn' : 'ok',
      icon:  'fa-ruler-horizontal',
      label: 'URL Length',
      val:   `${features.url_length} chars`
    },
    {
      type:  features.brand_spoofing > 0 ? 'bad' : 'ok',
      icon:  'fa-tag',
      label: 'Brand Mimicry',
      val:   features.brand_spoofing > 0 ? `${features.brand_spoofing} brand(s)` : 'None detected'
    }
  ];

  // Conditional signals — only added when triggered
  if (features.url_shortener) {
    signals.push({ type: 'warn', icon: 'fa-link',   label: 'URL Shortener', val: 'Masked destination'  });
  }
  if (features.punycode) {
    signals.push({ type: 'bad',  icon: 'fa-globe',  label: 'Punycode',      val: 'Unicode spoof risk'  });
  }
  if (features.non_std_port) {
    signals.push({ type: 'warn', icon: 'fa-plug',   label: 'Port',          val: `Non-standard: ${features.port}` });
  }

  return signals;
}


/* ============================================================
   MAIN SCAN HANDLER
   Orchestrates input → features → score → render pipeline.
   ============================================================ */
async function checkURL() {
  const url = document.getElementById('urlInput').value.trim();

  if (!url) {
    shakeInput();
    return;
  }

  setScanState(true);
  await animateProgress(800);

  const features               = extractFeatures(url);
  const { score, level }       = computeScore(features);
  const signals                = buildSignals(features);
  const confidence             = Math.min(99, 72 + Math.abs(score - 50) * 0.5);

  setScanState(false);
  renderResult(url, level, score, confidence, signals);
}

/* Toggle scanning / idle UI state */
function setScanState(isLoading) {
  const btn     = document.getElementById('scanBtn');
  const icon    = document.getElementById('scanIcon');
  const spinner = document.getElementById('scanSpinner');
  const text    = document.getElementById('scanBtnText');
  const prog    = document.getElementById('scanProgress');

  btn.disabled            = isLoading;
  icon.style.display      = isLoading ? 'none'  : 'inline';
  spinner.style.display   = isLoading ? 'block' : 'none';
  text.textContent        = isLoading ? 'Analyzing...' : 'Analyze Link';
  prog.style.display      = isLoading ? 'block' : 'none';

  if (!isLoading) {
    document.getElementById('scanBar').style.width = '0';
  }
}

/* Animates the progress bar over `duration` ms, resolves when done */
function animateProgress(duration) {
  return new Promise(resolve => {
    const bar  = document.getElementById('scanBar');
    let start  = null;

    function step(timestamp) {
      if (!start) start = timestamp;
      const pct = Math.min(((timestamp - start) / duration) * 100, 98);
      bar.style.width = pct + '%';

      if (pct < 98) {
        requestAnimationFrame(step);
      } else {
        bar.style.width = '100%';
        setTimeout(resolve, 80);
      }
    }

    requestAnimationFrame(step);
  });
}


/* ============================================================
   RESULT CARD RENDERER
   Injects dynamic HTML into #resultContainer.
   ============================================================ */
function renderResult(url, level, score, confidence, signals) {
  const container = document.getElementById('resultContainer');
  container.style.display = 'block';

  const verdictConfig = {
    safe: {
      icon:      'fa-shield-check',
      title:     'URL Appears Safe',
      desc:      'No significant threat indicators detected',
      badge:     'SAFE',
      confLabel: 'Safe confidence'
    },
    suspicious: {
      icon:      'fa-triangle-exclamation',
      title:     'Suspicious URL',
      desc:      'Multiple risk indicators — proceed with caution',
      badge:     'SUSPICIOUS',
      confLabel: 'Risk confidence'
    },
    phishing: {
      icon:      'fa-skull-crossbones',
      title:     'Likely Phishing',
      desc:      'High-risk indicators match known phishing patterns',
      badge:     'PHISHING',
      confLabel: 'Threat confidence'
    }
  };

  const v = verdictConfig[level];

  /* Build signal cards HTML */
  const signalsHTML = signals.map(s => `
    <div class="signal sig-${s.type === 'bad' ? 'bad' : s.type === 'warn' ? 'warn' : 'ok'}">
      <div class="signal-icon"><i class="fa-solid ${s.icon}"></i></div>
      <div>
        <div class="signal-label">${s.label}</div>
        <div class="signal-val">${s.val}</div>
      </div>
    </div>
  `).join('');

  /* Truncate long URLs for display */
  const displayUrl = url.length > 72 ? url.slice(0, 72) + '…' : url;
  const proto      = url.startsWith('https') ? '<span>https</span>'
                   : url.startsWith('http')  ? '<span>http</span>'
                   : '';
  const urlDisplay = proto
    ? displayUrl.replace(/^https?/i, proto)
    : `<span>${displayUrl}</span>`;

  container.innerHTML = `
    <div class="result-card ${level}">
      <div class="result-header">
        <div class="verdict-icon"><i class="fa-solid ${v.icon}"></i></div>
        <div class="verdict-text">
          <h2>${v.title}</h2>
          <p>${v.desc}</p>
        </div>
        <div class="verdict-badge">${v.badge}</div>
      </div>
      <div class="result-body">
        <div class="url-display">${urlDisplay}</div>
        <div class="signals-grid">${signalsHTML}</div>
        <div class="confidence-row">
          <span class="conf-label">${v.confLabel}</span>
          <div class="conf-bar-track">
            <div class="conf-bar" id="confBar"></div>
          </div>
          <span class="conf-pct" id="confPct">0%</span>
        </div>
      </div>
    </div>
  `;

  /* Animate the confidence bar + counter after paint */
  requestAnimationFrame(() => {
    const bar = document.getElementById('confBar');
    const pct = document.getElementById('confPct');

    if (bar) {
      setTimeout(() => {
        bar.style.width = confidence.toFixed(0) + '%';
        animateCounter(pct, 0, Math.round(confidence), 900, n => n + '%');
      }, 100);
    }
  });

  container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/**
 * Animates a numeric text element from `from` to `to` over `duration` ms.
 * @param {HTMLElement} el       - Target element
 * @param {number}      from     - Start value
 * @param {number}      to       - End value
 * @param {number}      duration - Animation duration in ms
 * @param {Function}    format   - Formatter fn, e.g. n => n + '%'
 */
function animateCounter(el, from, to, duration, format) {
  let start = null;

  function step(timestamp) {
    if (!start) start = timestamp;
    const progress = Math.min((timestamp - start) / duration, 1);
    const ease     = 1 - Math.pow(1 - progress, 3); // ease-out-cubic
    el.textContent = format(Math.round(from + (to - from) * ease));
    if (progress < 1) requestAnimationFrame(step);
  }

  requestAnimationFrame(step);
}

/* Shake the URL input to signal empty submission */
function shakeInput() {
  const input = document.getElementById('urlInput');
  input.style.animation = 'none';
  void input.offsetHeight;               // force reflow
  input.style.animation = 'shake 0.4s ease';
  input.focus();
  setTimeout(() => { input.style.animation = ''; }, 400);
}


/* ============================================================
   FILE UPLOAD & DRAG-AND-DROP HANDLERS
   ============================================================ */
function handleDragOver(event) {
  event.preventDefault();
  document.getElementById('dropZone').classList.add('dragover');
}

function handleDragLeave() {
  document.getElementById('dropZone').classList.remove('dragover');
}

function handleDrop(event) {
  event.preventDefault();
  document.getElementById('dropZone').classList.remove('dragover');
  const file = event.dataTransfer.files[0];
  if (file) setFile(file);
}

function handleFileSelect(event) {
  const file = event.target.files[0];
  if (file) setFile(file);
}

/** Stores the file reference and updates the UI file-preview strip. */
function setFile(file) {
  selectedFile = file;

  document.getElementById('fileName').textContent      = file.name;
  document.getElementById('fileSize').textContent      = formatBytes(file.size);
  document.getElementById('filePreview').style.display = 'flex';
  document.getElementById('batchRunBtn').style.display = 'flex';
}

/** Clears file selection and hides related UI. */
function removeFile() {
  selectedFile = null;
  document.getElementById('filePreview').style.display       = 'none';
  document.getElementById('batchRunBtn').style.display       = 'none';
  document.getElementById('csvFileInput').value              = '';
  document.getElementById('bulkResultContainer').style.display = 'none';
}

/** Converts a byte count into a human-readable size string. */
function formatBytes(bytes) {
  if (bytes < 1024)        return bytes + ' B';
  if (bytes < 1_048_576)   return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / 1_048_576).toFixed(1) + ' MB';
}


/* ============================================================
   BATCH / BULK SCAN
   Reads the uploaded file, parses URLs, runs analysis on each,
   and renders a summary table.
   ============================================================ */
async function uploadCSVFile() {
  if (!selectedFile) return;

  const btn = document.getElementById('batchRunBtn');
  btn.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i> Scanning...';
  btn.disabled  = true;

  /* Parse file: split on newlines, then on commas */
  const rawText = await selectedFile.text();
  const lines   = rawText
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#'));

  const urls = lines
    .flatMap(l => l.split(',').map(x => x.trim()))
    .filter(x => x.length > 3)
    .slice(0, 100);             // safety cap: max 100 URLs per batch

  if (urls.length === 0) {
    btn.innerHTML = '<i class="fa-solid fa-play"></i> Run Batch Scan';
    btn.disabled  = false;
    return;
  }

  /* Small artificial delay so the spinner is visible */
  await new Promise(r => setTimeout(r, 600));

  const results = urls.map(url => {
    const features       = extractFeatures(url);
    const { score, level } = computeScore(features);
    return { url, score, level };
  });

  renderBulkResults(results);

  btn.innerHTML = '<i class="fa-solid fa-play"></i> Run Batch Scan';
  btn.disabled  = false;
}

/** Renders the bulk-scan summary stats and per-URL table. */
function renderBulkResults(results) {
  const container = document.getElementById('bulkResultContainer');
  container.style.display = 'block';

  // Tally verdicts
  const counts = { safe: 0, suspicious: 0, phishing: 0 };
  results.forEach(r => counts[r.level]++);

  // Build table rows
  const rowsHTML = results.map((r, i) => {
    const pillClass = r.level === 'safe'     ? 'pill-safe'
                    : r.level === 'phishing' ? 'pill-phish'
                    : 'pill-susp';
    const label  = r.level.charAt(0).toUpperCase() + r.level.slice(1);
    const short  = r.url.length > 60 ? r.url.slice(0, 60) + '…' : r.url;

    return `
      <tr>
        <td style="color:var(--text3); width:36px">${i + 1}</td>
        <td title="${escapeHtml(r.url)}">${escapeHtml(short)}</td>
        <td><span class="pill ${pillClass}">${label}</span></td>
        <td style="text-align:right">${r.score}</td>
      </tr>
    `;
  }).join('');

  container.innerHTML = `
    <div style="display:flex; gap:10px; padding:14px 14px 0; flex-wrap:wrap;">
      <span style="font-size:12px; color:var(--green)">
        <i class="fa-solid fa-circle-check"></i> ${counts.safe} Safe
      </span>
      <span style="font-size:12px; color:var(--amber)">
        <i class="fa-solid fa-triangle-exclamation"></i> ${counts.suspicious} Suspicious
      </span>
      <span style="font-size:12px; color:var(--red)">
        <i class="fa-solid fa-skull-crossbones"></i> ${counts.phishing} Phishing
      </span>
      <span style="font-size:12px; color:var(--text2); margin-left:auto;">
        ${results.length} URLs scanned
      </span>
    </div>
    <table class="bulk-table" style="margin-top:10px">
      <thead>
        <tr>
          <th>#</th>
          <th>URL</th>
          <th>Verdict</th>
          <th style="text-align:right">Risk Score</th>
        </tr>
      </thead>
      <tbody>${rowsHTML}</tbody>
    </table>
  `;
}

/** Safely escapes user-supplied strings before injecting into HTML. */
function escapeHtml(str) {
  return str
    .replace(/&/g,  '&amp;')
    .replace(/</g,  '&lt;')
    .replace(/>/g,  '&gt;')
    .replace(/"/g,  '&quot;');
}