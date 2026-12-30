const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
};

const FEATURES = {
  camera: { risk: 'critical', label: 'Camera', desc: 'Video capture devices' },
  microphone: { risk: 'critical', label: 'Microphone', desc: 'Audio capture devices' },
  geolocation: { risk: 'critical', label: 'Geolocation', desc: 'Physical GPS/network location' },
  'display-capture': { risk: 'critical', label: 'Display Capture', desc: 'Screen sharing & recording' },
  usb: { risk: 'critical', label: 'WebUSB', desc: 'Direct USB hardware access' },
  serial: { risk: 'critical', label: 'Web Serial', desc: 'Serial port hardware access' },
  hid: { risk: 'critical', label: 'WebHID', desc: 'Human interface devices' },
  bluetooth: { risk: 'high', label: 'Web Bluetooth', desc: 'Nearby Bluetooth devices' },
  payment: { risk: 'high', label: 'Payment Request', desc: 'Browser payment handler API' },
  'clipboard-read': { risk: 'high', label: 'Clipboard Read', desc: 'Read system clipboard contents' },
  'clipboard-write': { risk: 'medium', label: 'Clipboard Write', desc: 'Write to system clipboard' },
  'publickey-credentials-get': { risk: 'medium', label: 'WebAuthn', desc: 'Passkey / hardware token auth' },
  fullscreen: { risk: 'low', label: 'Fullscreen', desc: 'Fullscreen display mode' },
  accelerometer: { risk: 'medium', label: 'Accelerometer', desc: 'Device motion sensors' },
  gyroscope: { risk: 'medium', label: 'Gyroscope', desc: 'Device orientation sensors' },
  magnetometer: { risk: 'medium', label: 'Magnetometer', desc: 'Compass / magnetic field' },
  midi: { risk: 'medium', label: 'Web MIDI', desc: 'MIDI musical instruments' },
  'browsing-topics': { risk: 'high', label: 'Topics API', desc: 'Ad targeting interest topics' },
  'interest-cohort': { risk: 'deprecated', label: 'FLoC (Deprecated)', desc: 'Replaced by browsing-topics' }
};

const CRITICAL_KEYS = Object.keys(FEATURES).filter(k => FEATURES[k].risk === 'critical');
const HIGH_KEYS = Object.keys(FEATURES).filter(k => FEATURES[k].risk === 'high');

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function parsePermissionsPolicy(raw) {
  const input = (raw || '').trim().replace(/^permissions-policy\s*:/i, '').trim();
  const warnings = [];
  const directives = [];
  const seen = new Set();

  if (!input) {
    return {
      score: 0,
      grade: 'F',
      directives: [],
      missingCritical: CRITICAL_KEYS,
      missingHigh: HIGH_KEYS,
      warnings: [{ level: 'error', msg: 'Header is empty. No browser APIs are restricted.' }],
      hardenedHeader: buildHardenedHeader([]),
      stats: { total: 0, locked: 0, restricted: 0, wildcard: 0 }
    };
  }

  if (input.includes(';') && !input.includes('=')) {
    warnings.push({
      level: 'error',
      msg: 'Detected legacy Feature-Policy syntax (semicolons without =). Modern Permissions-Policy uses comma-separated key=(allowlist) directives.'
    });
  }

  // Split by comma outside parentheses
  const parts = [];
  let cur = '';
  let depth = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      if (cur.trim()) parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());

  let locked = 0;
  let restricted = 0;
  let wildcard = 0;

  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      warnings.push({ level: 'error', msg: `Malformed directive "${part}": missing "=" assignment.` });
      continue;
    }
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const val = part.slice(eqIdx + 1).trim();

    if (!/^[a-z0-9-]+$/.test(key)) {
      warnings.push({ level: 'error', msg: `Invalid feature token "${key}".` });
      continue;
    }
    if (seen.has(key)) {
      warnings.push({ level: 'warn', msg: `Duplicate directive "${key}". Later value may override earlier one.` });
    }
    seen.add(key);

    const meta = FEATURES[key] || { risk: 'unknown', label: key, desc: 'Custom or experimental feature' };
    if (meta.risk === 'deprecated') {
      warnings.push({ level: 'warn', msg: `"${key}" is deprecated. Consider using "browsing-topics=()" instead.` });
    }

    let status = 'restricted';
    let origins = [];

    if (val === '*') {
      status = 'wildcard';
      wildcard++;
      origins = ['*'];
      if (meta.risk === 'critical' || meta.risk === 'high') {
        warnings.push({ level: 'error', msg: `High-risk feature "${key}" allows all origins (*).` });
      } else {
        warnings.push({ level: 'warn', msg: `Feature "${key}" allows all origins (*).` });
      }
    } else if (val === '()') {
      status = 'locked';
      locked++;
      origins = [];
    } else if (val.startsWith('(') && val.endsWith(')')) {
      const inner = val.slice(1, -1).trim();
      const tokens = inner ? inner.split(/\s+/) : [];
      if (tokens.length === 0) {
        status = 'locked';
        locked++;
      } else {
        restricted++;
        for (const tok of tokens) {
          if (tok === 'self') {
            origins.push('self');
          } else if (tok === '*') {
            status = 'wildcard';
            wildcard++;
            restricted--;
            origins.push('*');
            warnings.push({ level: 'error', msg: `"${key}" contains wildcard * inside allowlist.` });
          } else if (tok.startsWith('"') && tok.endsWith('"') && tok.length > 2) {
            const urlStr = tok.slice(1, -1);
            origins.push(urlStr);
            if (urlStr.startsWith('http://')) {
              warnings.push({ level: 'error', msg: `"${key}" allows insecure HTTP origin ${urlStr}. Use HTTPS.` });
            } else if (!urlStr.startsWith('https://')) {
              warnings.push({ level: 'warn', msg: `"${key}" origin ${urlStr} should be a full https:// origin.` });
            }
          } else {
            origins.push(tok);
            warnings.push({ level: 'warn', msg: `"${key}" token ${tok} should be "self" or a double-quoted origin.` });
          }
        }
      }
    } else {
      warnings.push({ level: 'error', msg: `"${key}=${val}" must use () allowlist syntax or *.` });
      status = 'invalid';
    }

    directives.push({
      feature: key,
      label: meta.label,
      risk: meta.risk,
      status,
      origins,
      raw: `${key}=${val}`
    });
  }

  const missingCritical = CRITICAL_KEYS.filter(k => !seen.has(k));
  const missingHigh = HIGH_KEYS.filter(k => !seen.has(k));

  // Scoring
  let score = 100;
  score -= missingCritical.length * 9;
  score -= missingHigh.length * 4;
  score -= wildcard * 18;
  for (const w of warnings) {
    if (w.level === 'error') score -= 8;
    else if (w.level === 'warn') score -= 3;
  }
  score = Math.max(0, Math.min(100, Math.round(score)));

  let grade = 'F';
  if (score >= 95) grade = 'A+';
  else if (score >= 88) grade = 'A';
  else if (score >= 78) grade = 'B';
  else if (score >= 65) grade = 'C';
  else if (score >= 50) grade = 'D';

  return {
    score,
    grade,
    directives,
    missingCritical,
    missingHigh,
    warnings,
    hardenedHeader: buildHardenedHeader(directives),
    stats: { total: directives.length, locked, restricted, wildcard }
  };
}

function buildHardenedHeader(existingDirectives) {
  const map = new Map();
  for (const k of [...CRITICAL_KEYS, ...HIGH_KEYS]) {
    map.set(k, '()');
  }
  for (const d of existingDirectives) {
    if (d.risk === 'deprecated') continue;
    if (d.status === 'locked') {
      map.set(d.feature, '()');
    } else if (d.status === 'restricted') {
      const safeOrigins = d.origins.filter(o => o === 'self' || o.startsWith('https://'));
      const formatted = safeOrigins.map(o => (o === 'self' ? 'self' : `"${o}"`)).join(' ');
      map.set(d.feature, `(${formatted})`);
    } else if (d.status === 'wildcard') {
      map.set(d.feature, '()');
    }
  }
  return Array.from(map.entries()).map(([k, v]) => `${k}=${v}`).join(', ');
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PermAudit — Permissions-Policy Auditor</title>
<style>
  :root {
    --bg: #0b1020;
    --surface: #131b2e;
    --surface-2: #1a243d;
    --border: #283556;
    --text: #e6edf7;
    --muted: #93a4c3;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  [data-theme="light"] {
    --bg: #f4f7fb;
    --surface: #ffffff;
    --surface-2: #eef2f9;
    --border: #d5deed;
    --text: #0f172a;
    --muted: #475569;
    --accent: #0284c7;
    --accent-2: #4f46e5;
    --ok: #15803d;
    --warn: #b45309;
    --err: #b91c1c;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif; line-height: 1.5; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 16px; }
  header { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding-bottom: 16px; border-bottom: 1px solid var(--border); margin-bottom: 18px; }
  .brand h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; }
  .brand p { margin: 2px 0 0; font-size: 0.85rem; color: var(--muted); }
  button { cursor: pointer; font: inherit; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); padding: 8px 12px; font-size: 0.85rem; transition: opacity 0.15s; }
  button:hover { opacity: 0.9; }
  button.primary { background: linear-gradient(135deg, var(--accent), var(--accent-2)); color: #fff; border: none; font-weight: 600; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; max-width: 100%; }
  label { display: block; font-size: 0.85rem; font-weight: 600; margin-bottom: 6px; }
  textarea { width: 100%; max-width: 100%; min-height: 92px; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; resize: vertical; }
  .presets { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0 12px; }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .score-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin-bottom: 16px; }
  .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px; text-align: center; }
  .stat .val { font-size: 1.5rem; font-weight: 700; }
  .stat .lbl { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .grade-A { color: var(--ok); } .grade-B { color: var(--accent); } .grade-C { color: var(--warn); } .grade-D, .grade-F { color: var(--err); }
  .list { display: flex; flex-direction: column; gap: 8px; }
  .item { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); font-size: 0.86rem; word-break: break-word; }
  .item.error { border-left: 4px solid var(--err); }
  .item.warn { border-left: 4px solid var(--warn); }
  .item.ok { border-left: 4px solid var(--ok); }
  .pill-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .pill { font-family: ui-monospace, monospace; font-size: 0.78rem; padding: 4px 8px; border-radius: 999px; background: var(--surface-2); border: 1px solid var(--border); }
  .pill.locked { border-color: var(--ok); color: var(--ok); }
  .pill.restricted { border-color: var(--accent); color: var(--accent); }
  .pill.wildcard { border-color: var(--err); color: var(--err); }
  .codebox { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px; font-family: ui-monospace, monospace; font-size: 0.8rem; word-break: break-all; white-space: pre-wrap; margin: 8px 0; }
  h2 { margin: 0 0 10px; font-size: 1rem; }
  .muted { color: var(--muted); font-size: 0.85rem; }
  #results { display: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>PermAudit</h1>
      <p>HTTP Permissions-Policy Security Auditor &amp; Hardener</p>
    </div>
    <button id="themeBtn" type="button">Light Mode</button>
  </header>

  <section class="card">
    <label for="hdrInput">Permissions-Policy Header Value</label>
    <textarea id="hdrInput" spellcheck="false" placeholder="camera=(), microphone=(), geolocation=(self)">camera=(), microphone=(self), geolocation=*, usb=(), payment=(self "https://pay.example.com")</textarea>
    <div class="presets">
      <button type="button" data-preset="strict">Strict Lockdown</button>
      <button type="button" data-preset="leaky">Leaky Wildcards</button>
      <button type="button" data-preset="meet">Video Call App</button>
      <button type="button" data-preset="legacy">Legacy Syntax</button>
    </div>
    <div class="actions">
      <button id="analyzeBtn" class="primary" type="button">Analyze Policy</button>
      <button id="clearBtn" type="button">Clear</button>
    </div>
  </section>

  <div id="results">
    <div class="score-row">
      <div class="stat"><div id="gradeVal" class="val">-</div><div class="lbl">Grade</div></div>
      <div class="stat"><div id="scoreVal" class="val">0</div><div class="lbl">Score / 100</div></div>
      <div class="stat"><div id="lockedVal" class="val">0</div><div class="lbl">Locked ()</div></div>
      <div class="stat"><div id="wildVal" class="val">0</div><div class="lbl">Wildcard *</div></div>
    </div>

    <section class="card">
      <h2>Diagnostics &amp; Findings</h2>
      <div id="warningsList" class="list"></div>
    </section>

    <section class="card">
      <h2>Parsed Directives</h2>
      <div id="directivesList" class="list"></div>
    </section>

    <section class="card">
      <h2>Missing High-Risk Directives</h2>
      <p class="muted">Unlisted browser APIs default to allowed for same-origin contexts. Lock unused hardware/sensor APIs explicitly.</p>
      <div id="missingPills" class="pill-row"></div>
    </section>

    <section class="card">
      <h2>Recommended Hardened Header</h2>
      <div id="hardenedCode" class="codebox"></div>
      <div class="actions">
        <button id="copyBtn" class="primary" type="button">Copy Header</button>
        <button id="applyBtn" type="button">Apply &amp; Re-Analyze</button>
      </div>
    </section>
  </div>
</div>
<script>
const PRESETS = {
  strict: 'camera=(), microphone=(), geolocation=(), display-capture=(), usb=(), serial=(), hid=(), bluetooth=(), payment=(), clipboard-read=(), browsing-topics=()', 
  leaky: 'camera=*, microphone=*, geolocation=(self "http://insecure.example.com"), interest-cohort=()', 
  meet: 'camera=(self), microphone=(self), display-capture=(self), geolocation=(), usb=(), serial=(), hid=(), payment=(), clipboard-read=(), browsing-topics=()', 
  legacy: "camera 'none'; microphone 'self'; geolocation *"
};

const hdrInput = document.getElementById('hdrInput');
const resultsEl = document.getElementById('results');
const themeBtn = document.getElementById('themeBtn');
let lastHardened = '';

themeBtn.addEventListener('click', () => {
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  document.documentElement.setAttribute('data-theme', isLight ? 'dark' : 'light');
  themeBtn.textContent = isLight ? 'Light Mode' : 'Dark Mode';
});

document.querySelectorAll('[data-preset]').forEach(btn => {
  btn.addEventListener('click', () => {
    hdrInput.value = PRESETS[btn.dataset.preset];
    runAudit();
  });
});

document.getElementById('clearBtn').addEventListener('click', () => {
  hdrInput.value = '';
  resultsEl.style.display = 'none';
});

document.getElementById('analyzeBtn').addEventListener('click', runAudit);

document.getElementById('copyBtn').addEventListener('click', async () => {
  if (!lastHardened) return;
  try {
    await navigator.clipboard.writeText('Permissions-Policy: ' + lastHardened);
    const b = document.getElementById('copyBtn');
    b.textContent = 'Copied!';
    setTimeout(() => (b.textContent = 'Copy Header'), 1500);
  } catch {}
});

document.getElementById('applyBtn').addEventListener('click', () => {
  if (!lastHardened) return;
  hdrInput.value = lastHardened;
  runAudit();
});

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function runAudit() {
  const res = await fetch('/api/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ header: hdrInput.value })
  });
  const data = await res.json();
  resultsEl.style.display = 'block';

  const gEl = document.getElementById('gradeVal');
  gEl.textContent = data.grade;
  gEl.className = 'val grade-' + data.grade[0];
  document.getElementById('scoreVal').textContent = data.score;
  document.getElementById('lockedVal').textContent = data.stats.locked;
  document.getElementById('wildVal').textContent = data.stats.wildcard;

  const wEl = document.getElementById('warningsList');
  if (data.warnings.length === 0) {
    wEl.innerHTML = '<div class="item ok">No syntax errors or risky wildcard allowlists detected.</div>';
  } else {
    wEl.innerHTML = data.warnings.map(w => '<div class="item ' + esc(w.level) + '">' + esc(w.msg) + '</div>').join('');
  }

  const dEl = document.getElementById('directivesList');
  if (data.directives.length === 0) {
    dEl.innerHTML = '<div class="muted">No valid directives parsed.</div>';
  } else {
    dEl.innerHTML = data.directives.map(d => {
      const origins = d.origins.length ? d.origins.join(', ') : 'none (disabled)';
      return '<div class="item"><strong>' + esc(d.feature) + '</strong> <span class="pill ' + esc(d.status) + '">' + esc(d.status) + '</span> <span class="muted">(' + esc(d.risk) + ' risk)</span><div class="muted">Allowlist: ' + esc(origins) + '</div></div>';
    }).join('');
  }

  const mEl = document.getElementById('missingPills');
  const missing = [...data.missingCritical, ...data.missingHigh];
  if (missing.length === 0) {
    mEl.innerHTML = '<span class="pill locked">All critical &amp; high-risk APIs covered</span>';
  } else {
    mEl.innerHTML = missing.map(k => '<span class="pill wildcard">' + esc(k) + '</span>').join('');
  }

  lastHardened = data.hardenedHeader;
  document.getElementById('hardenedCode').textContent = 'Permissions-Policy: ' + data.hardenedHeader;
}

runAudit();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'POST' && url.pathname === '/api/analyze') {
      try {
        const body = await request.json();
        const result = parsePermissionsPolicy(body && typeof body.header === 'string' ? body.header : '');
        return jsonResponse(result);
      } catch {
        return jsonResponse({ error: 'Invalid JSON payload' }, 400);
      }
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};