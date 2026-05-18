// ── STATE ──────────────────────────────────────────
let currentUser = null;
let authToken = null;       // JWT token
let gns3Data = null, gns3FileName = '', gns3FileSize = 0;
let stagedCommands = '', selectedDevice = '', commandsStaged = false;

// ── AUTH TAB ───────────────────────────────────────
function switchAuthTab(tab) {
  document.querySelectorAll('.auth-tab').forEach((t, i) => {
    t.classList.toggle('active', (i === 0 && tab === 'login') || (i === 1 && tab === 'signup'));
  });
  document.getElementById('auth-login').classList.toggle('active', tab === 'login');
  document.getElementById('auth-signup').classList.toggle('active', tab === 'signup');
  if (tab === 'signup') fetchBetaSlots();
}

async function fetchBetaSlots() {
  try {
    const r = await fetch('/api/health');
    const d = await r.json();
    document.getElementById('beta-slots').textContent = d.slots_left ?? '?';
  } catch {}
}

// ── LOGIN ──────────────────────────────────────────
async function doLogin() {
  const u = document.getElementById('login-username').value.trim();
  const p = document.getElementById('login-password').value;
  const err = document.getElementById('login-error');
  err.textContent = '';
  if (!u || !p) { err.textContent = '// Fill in both fields'; return; }
  try {
    const r = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p })
    });
    const d = await r.json();
    if (!r.ok) { err.textContent = '// ' + d.error; return; }
    currentUser = d.user;
    authToken = d.token;
    enterApp();
  } catch (e) { err.textContent = '// Connection error'; }
}

function doGuestLogin() {
  document.getElementById('login-username').value = 'guest';
  document.getElementById('login-password').value = 'guest';
  doLogin();
}

// ── SIGNUP ─────────────────────────────────────────
async function doSignup() {
  const u = document.getElementById('signup-username').value.trim();
  const p = document.getElementById('signup-password').value;
  const p2 = document.getElementById('signup-confirm').value;
  const err = document.getElementById('signup-error');
  const ok = document.getElementById('signup-success');
  err.textContent = ''; ok.textContent = '';
  if (!u || !p || !p2) { err.textContent = '// Fill in all fields'; return; }
  if (p !== p2) { err.textContent = '// Passwords do not match'; return; }
  if (p.length < 6) { err.textContent = '// Password too short (min 6)'; return; }
  if (!/[#@!$%^&*()_\-+=.?]/.test(p)) {
  err.textContent = '// Password must contain at least one special character like # or @';
  return;
	}
  try {
    const r = await fetch('/api/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p })
    });
    const d = await r.json();
    if (!r.ok) { err.textContent = '// ' + d.error; return; }
    ok.textContent = '// ' + d.message;
    document.getElementById('beta-slots').textContent = d.slots_left ?? '?';
    // Auto-login with token from signup response
    currentUser = d.user;
    authToken = d.token;
    setTimeout(() => enterApp(), 1200);
  } catch (e) { err.textContent = '// Connection error'; }
}

// ── LOGOUT ─────────────────────────────────────────
function doLogout() {
  currentUser = null;
  authToken = null;
  document.getElementById('auth-screen').classList.remove('hidden');
  document.getElementById('main-app').style.display = 'none';
  document.getElementById('login-username').value = '';
  document.getElementById('login-password').value = '';
  document.getElementById('login-error').textContent = '';
  clearMode1();
  clearMode2Config();
  clearFile();
}

// ── ENTER APP ──────────────────────────────────────
function enterApp() {
  document.getElementById('auth-screen').classList.add('hidden');
  document.getElementById('main-app').style.display = 'block';
  updateUI();
}

function updateUI() {
  if (!currentUser) return;

  const b = document.getElementById('role-badge');

  b.className = 'role-badge ' + currentUser.role;

  if (currentUser.role === 'admin') {
    b.textContent = '⬡ ADMIN';
  } else if (currentUser.role === 'beta') {
    b.textContent = '◆ BETA';
  } else {
    b.textContent = '◈ GUEST';
  }

  document.getElementById('reset-btn').style.display =
    currentUser.role === 'admin' ? 'inline-flex' : 'none';

  updateCounter();
}

function updateCounter() {
  if (!currentUser) return;

  const el = document.getElementById('req-counter');

  if (currentUser.role === 'admin') {
    el.style.display = 'none';
    document.getElementById('m1-limit-banner').classList.remove('show');
    document.getElementById('m2-limit-banner').classList.remove('show');
    return;
  }

  const l1 = currentUser.left_m1 ?? 0;
  const l2 = currentUser.left_m2 ?? 0;

  // These should come from backend User.to_dict().
  // Guest: M1 = 1, M2 = 1
  // Beta:  M1 = 5, M2 = 2
  // Fallbacks keep the UI working even before backend changes are finished.
  const max1 = currentUser.limit_m1 ?? (currentUser.role === 'beta' ? 5 : 1);
  const max2 = currentUser.limit_m2 ?? (currentUser.role === 'beta' ? 2 : 1);

  el.style.display = 'block';

  el.innerHTML =
    `M1: <strong>${l1}/${max1}</strong> &nbsp;·&nbsp; ` +
    `M2: <strong>${l2}/${max2}</strong> &nbsp;·&nbsp; ` +
    `resets in ${currentUser.reset_in}`;

  el.className = 'req-counter' + (
    (l1 === 0 || l2 === 0) ? ' empty' :
    (l1 === 1 || l2 === 1) ? ' warn' : ''
  );

  const m1Banner = document.getElementById('m1-limit-banner');
  const m2Banner = document.getElementById('m2-limit-banner');

  m1Banner.classList.toggle('show', l1 === 0);
  m2Banner.classList.toggle('show', l2 === 0);

  if (l1 === 0) {
    document.getElementById('m1-limit-body').innerHTML =
      `Daily limit reached. Your ${currentUser.role} account limit is ` +
      `<span>${max1}</span> Mode 01 request(s). Resets in ` +
      `<span>${currentUser.reset_in}</span>.`;
  }

  if (l2 === 0) {
    document.getElementById('m2-limit-body').innerHTML =
      `Daily limit reached. Your ${currentUser.role} account limit is ` +
      `<span>${max2}</span> Mode 02 request(s). Resets in ` +
      `<span>${currentUser.reset_in}</span>.`;
  }
}

// ── ADMIN RESET ────────────────────────────────────
async function resetUserCounts() {
  if (!currentUser || currentUser.role !== 'admin') return;

  try {
    const r = await fetch('/api/admin/reset-all', {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer ' + authToken
      }
    });

    const d = await r.json();

    if (!r.ok) {
      showToast('// Reset failed: ' + (d.error || 'Unknown error'));
      return;
    }

    showToast(`// ${d.total_reset} beta/guest users reset`);
  } catch (e) {
    showToast('// Reset failed');
  }
}

// ── UTILS ──────────────────────────────────────────
function updateCharCount(el, id) {
  document.getElementById(id).textContent = el.value.length + ' / 2000 chars';
}

function handleEnter(e, fn) {
  if (e.ctrlKey && e.key === 'Enter') fn();
}

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 2800);
}

function copyOutput(id) {
  const text = document.getElementById(id).innerText;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text)
      .then(() => showToast('// Copied to clipboard'))
      .catch(() => fallbackCopy(text));
  } else {
    fallbackCopy(text);
  }
}

function fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); showToast('// Copied to clipboard'); }
  catch { showToast('// Copy failed — select manually'); }
  document.body.removeChild(ta);
}

function formatBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1048576).toFixed(1) + ' MB';
}

function generateUUID() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
    const r = Math.random() * 16 | 0;
    return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ── AUTH HEADERS ───────────────────────────────────
function authHeaders() {
  return {
    'Content-Type': 'application/json',
    'Authorization': 'Bearer ' + authToken
  };
}

// ── API CALL ───────────────────────────────────────
async function callTranslate(intent, isGNS3 = false) {
  const endpoint = isGNS3 ? '/api/translate-gns3' : '/api/translate';
  const r = await fetch(endpoint, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ intent, device: selectedDevice || 'generic' })
  });
  const d = await r.json();
  if (d.error && d.error.includes('Token expired')) { doLogout(); throw new Error('Session expired. Please login again.'); }
  if (d.limit) throw new Error(d.error);
  if (d.error) throw new Error(d.error);
  if (d.user) { currentUser = d.user; updateUI(); }
  return d.commands || '';
}

// ── MULTI INTENT ───────────────────────────────────
async function checkMultiIntent(intent) {
  try {
    const r = await fetch('/api/check-intent', {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify({ intent })
    });
    return await r.json();
  } catch { return { is_multi: false, intents: [] }; }
}

function showMultiModal(intents) {
  return new Promise(resolve => {
    const overlay = document.getElementById('multi-modal-overlay');
    const body = document.getElementById('multi-modal-body');
    let html = `Your request contains <strong>multiple network intents</strong>. Only one task per request is allowed.<br><br>`;
    if (intents && intents.length > 0) {
      html += `<strong>Select one to proceed:</strong><ul class="intent-list">`;
      intents.forEach((it, idx) => {
        html += `<li data-idx="${idx}">${escapeHtml(it)}</li>`;
      });
      html += `</ul>`;
    } else {
      html += `Please rephrase with a <strong>single intent only</strong>.`;
      html += `<div style="margin-top:16px;"><button class="btn btn-ghost" style="width:100%;" data-idx="cancel">← Rephrase</button></div>`;
    }
    body.innerHTML = html;
    overlay.classList.add('show');
    // Use event delegation instead of inline onclick to avoid XSS
    body.onclick = function (e) {
      const li = e.target.closest('[data-idx]');
      if (!li) return;
      const idx = li.getAttribute('data-idx');
      overlay.classList.remove('show');
      body.onclick = null;
      if (idx === 'cancel') { resolve(null); return; }
      resolve(intents[parseInt(idx)] || null);
    };
    window._multiResolve = resolve;
  });
}

window.resolveMulti = function (intent) {
  document.getElementById('multi-modal-overlay').classList.remove('show');
  if (window._multiResolve) { window._multiResolve(intent); window._multiResolve = null; }
};

// ── MODE 1 ─────────────────────────────────────────
async function translateIntent() {
  if (!currentUser) return;
  if (currentUser.role !== 'admin' && currentUser.left_m1 <= 0) {
    showToast('// Daily limit reached for Mode 01');
    document.getElementById('m1-limit-banner').classList.add('show');
    return;
  }
  let intent = document.getElementById('m1-intent').value.trim();
  if (!intent) { showToast('// Enter a network intent first'); return; }
  if (currentUser.role !== 'admin') {
    const check = await checkMultiIntent(intent);
    if (check.is_multi) {
      const chosen = await showMultiModal(check.intents);
      if (!chosen) return;
      intent = chosen;
      document.getElementById('m1-intent').value = chosen;
    }
  }
  const btn = document.getElementById('m1-translate-btn');
  const card = document.getElementById('m1-output-card');
  const loading = document.getElementById('m1-loading');
  const result = document.getElementById('m1-result');
  btn.disabled = true; btn.textContent = '⟳ Translating...';
  card.style.display = 'block'; loading.style.display = 'block'; result.innerHTML = '';
  try {
    const output = await callTranslate(intent, false);
    loading.style.display = 'none';
    result.innerHTML = `<span class="prompt">Router# </span>${escapeHtml(output)}`;
  } catch (e) {
    loading.style.display = 'none';
    result.innerHTML = `<span style="color:#ff5f57;">// ERROR: ${escapeHtml(e.message)}</span>`;
  }
  btn.disabled = false; btn.textContent = '⟶ Translate';
}

function clearMode1() {
  document.getElementById('m1-intent').value = '';
  document.getElementById('m1-count').textContent = '0 / 2000 chars';
  document.getElementById('m1-output-card').style.display = 'none';
  document.getElementById('m1-result').innerHTML = '';
}

// ── MODE 2 FILE ────────────────────────────────────
function onDragOver(e) {
  e.preventDefault();
  document.getElementById('m2-dropzone').classList.add('drag-over');
}

function onDragLeave(e) {
  document.getElementById('m2-dropzone').classList.remove('drag-over');
}

function onDrop(e) {
  e.preventDefault();
  document.getElementById('m2-dropzone').classList.remove('drag-over');
  const f = e.dataTransfer.files[0];
  if (f) processGNS3File(f);
}

function handleFileSelect(e) {
  const f = e.target.files[0];
  if (f) processGNS3File(f);
}

function processGNS3File(file) {
  if (!file.name.endsWith('.gns3') && !file.name.endsWith('.json')) {
    showToast('// Only .gns3 files supported');
    return;
  }
  gns3FileName = file.name;
  gns3FileSize = file.size;
  const reader = new FileReader();
  reader.onload = e => {
    try {
      gns3Data = JSON.parse(e.target.result);
      document.getElementById('m2-dropzone').style.display = 'none';
      document.getElementById('m2-file-loaded').style.display = 'flex';
      document.getElementById('m2-file-name').textContent = gns3FileName;
      document.getElementById('m2-file-meta').textContent =
        `${formatBytes(gns3FileSize)} · ${gns3Data.topology?.nodes?.length || 0} devices found`;
      const sel = document.getElementById('m2-device');
      sel.innerHTML = '<option value="">— Select a device —</option>';
      (gns3Data.topology?.nodes || []).forEach(n => {
        const o = document.createElement('option');
        o.value = n.node_id || n.name;
        o.textContent = n.name || n.node_id;
        sel.appendChild(o);
      });
      document.getElementById('m2-config-card').style.display = 'block';
    } catch {
      showToast('// Failed to parse GNS3 file');
    }
  };
  reader.readAsText(file);
}



function clearFile() {
  gns3Data = null;
  gns3FileName = '';
  document.getElementById('m2-dropzone').style.display = 'block';
  document.getElementById('m2-file-loaded').style.display = 'none';
  document.getElementById('m2-file-input').value = '';
  document.getElementById('m2-config-card').style.display = 'none';
  document.getElementById('m2-stage-card').style.display = 'none';
  commandsStaged = false;
}

function clearMode2Config() {
  document.getElementById('m2-intent').value = '';
  document.getElementById('m2-count').textContent = '0 / 2000 chars';
  document.getElementById('m2-stage-card').style.display = 'none';
  document.getElementById('m2-result').innerHTML = '';
  commandsStaged = false;
  stagedCommands = '';
  selectedDevice = '';
  document.getElementById('m2-stage-btn').style.display = 'none';
  document.getElementById('m2-export-btn').style.display = 'none';
}

// ── MODE 2 TRANSLATE ───────────────────────────────
async function translateGNS3() {
  if (!currentUser) return;
  if (currentUser.role !== 'admin' && currentUser.left_m2 <= 0) {
    showToast('// Daily limit reached for Mode 02');
    document.getElementById('m2-limit-banner').classList.add('show');
    return;
  }
  const deviceId = document.getElementById('m2-device').value;
  let intent = document.getElementById('m2-intent').value.trim();
  if (!deviceId) { showToast('// Select a device first'); return; }
  if (!intent) { showToast('// Enter a network intent first'); return; }
  if (currentUser.role !== 'admin') {
    const check = await checkMultiIntent(intent);
    if (check.is_multi) {
      const chosen = await showMultiModal(check.intents);
      if (!chosen) return;
      intent = chosen;
      document.getElementById('m2-intent').value = chosen;
    }
  }
  const deviceSelect = document.getElementById('m2-device');
  selectedDevice = deviceSelect.options[deviceSelect.selectedIndex].text;
  const btn = document.getElementById('m2-translate-btn');
  const stageCard = document.getElementById('m2-stage-card');
  const loading = document.getElementById('m2-loading');
  const result = document.getElementById('m2-result');
  btn.disabled = true; btn.textContent = '⟳ Translating...';
  stageCard.style.display = 'block'; loading.style.display = 'block'; result.innerHTML = '';
  document.getElementById('m2-stage-btn').style.display = 'none';
  document.getElementById('m2-export-btn').style.display = 'none';
  document.getElementById('m2-device-badge').textContent = `TARGET: ${selectedDevice}`;
  commandsStaged = false;
  try {
    const output = await callTranslate(`Device: ${selectedDevice}\nIntent: ${intent}`, true);
    loading.style.display = 'none';
    stagedCommands = output;
    result.innerHTML = `<span class="prompt">! ${escapeHtml(selectedDevice)} startup-config injection\n</span>${escapeHtml(output)}`;
    document.getElementById('m2-stage-btn').style.display = 'inline-flex';
  } catch (e) {
    loading.style.display = 'none';
    result.innerHTML = `<span style="color:#ff5f57;">// ERROR: ${escapeHtml(e.message)}</span>`;
  }
  btn.disabled = false; btn.textContent = '⟶ Translate Intent';
}

// ── STAGE & EXPORT ─────────────────────────────────
function stageCommands() {
  if (!stagedCommands || !gns3Data) return;
  const nodes = gns3Data.topology?.nodes || [];
  const deviceId = document.getElementById('m2-device').value;
  const node = nodes.find(n => n.node_id === deviceId) || nodes.find(n => n.name === deviceId);
  if (!node) { showToast('// Device not found in topology'); return; }
  if (!node.properties) node.properties = {};
  const configKey = node.node_type === 'dynamips' ? 'startup_config_content' : 'startup_config';
  const existing = node.properties[configKey] || '';
  node.properties[configKey] = existing ? existing + '\n!\n' + stagedCommands : stagedCommands;
  commandsStaged = true;
  document.getElementById('m2-stage-btn').style.display = 'none';
  document.getElementById('m2-export-btn').style.display = 'inline-flex';
  document.getElementById('m2-result').innerHTML +=
    `\n\n<span style="color:var(--accent2);">// ✓ Injected into ${escapeHtml(selectedDevice)} startup-config</span>`;
  showToast('// Commands staged successfully');
}

function exportGNS3() {
  if (!gns3Data || !commandsStaged) { showToast('// No staged commands to export'); return; }
  const exportData = JSON.parse(JSON.stringify(gns3Data));
  const newId = generateUUID(), ts = Date.now();
  const base = gns3FileName.replace(/\.gns3$/i, '').replace(/_NITA_\d+/g, '');
  const newName = `${base}_NITA_${ts}`;
  if ('project_id' in exportData) exportData.project_id = newId;
  if ('name' in exportData) exportData.name = newName;
  const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `${newName}.gns3`;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast(`// Exported: ${newName}.gns3`);
}

// ── MODE SWITCH ────────────────────────────────────
function switchMode(n) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.mode-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(`panel-mode${n}`).classList.add('active');
  document.getElementById(`btn-mode${n}`).classList.add('active');
}
