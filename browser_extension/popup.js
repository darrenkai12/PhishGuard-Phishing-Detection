// =====================================================================
// PhishGuard Browser Extension — Popup Controller (Manifest V3)
// Communicates with Flask REST API (/api/extension/*) using per-user
// X-API-Key stored in chrome.storage.local (zero hardcoded secrets).
// =====================================================================

const DEFAULT_SERVER_URL = 'http://127.0.0.1:5000';

const state = {
  serverUrl: DEFAULT_SERVER_URL,
  apiKey: '',
  activeTab: null,
  extractedEmail: null,
  lastReportUrl: null,
};

// DOM References
const connDot = document.getElementById('connDot');
const connLabel = document.getElementById('connLabel');
const toggleSettingsBtn = document.getElementById('toggleSettingsBtn');
const settingsPanel = document.getElementById('settingsPanel');
const serverUrlInput = document.getElementById('serverUrlInput');
const apiKeyInput = document.getElementById('apiKeyInput');
const toggleKeyVisBtn = document.getElementById('toggleKeyVisBtn');
const useLocalBtn = document.getElementById('useLocalBtn');
const saveSettingsBtn = document.getElementById('saveSettingsBtn');
const openProfileBtn = document.getElementById('openProfileBtn');
const settingsFeedback = document.getElementById('settingsFeedback');

const tabEmailBtn = document.getElementById('tabEmailBtn');
const tabUrlBtn = document.getElementById('tabUrlBtn');
const emailPane = document.getElementById('emailPane');
const urlPane = document.getElementById('urlPane');

const emailSourceBadge = document.getElementById('emailSourceBadge');
const emailPreviewBox = document.getElementById('emailPreviewBox');
const refreshEmailBtn = document.getElementById('refreshEmailBtn');
const scanEmailBtn = document.getElementById('scanEmailBtn');
const manualSender = document.getElementById('manualSender');
const manualSubject = document.getElementById('manualSubject');
const manualBody = document.getElementById('manualBody');
const scanManualBtn = document.getElementById('scanManualBtn');

const activeUrlInput = document.getElementById('activeUrlInput');
const scanUrlBtn = document.getElementById('scanUrlBtn');

const loadingBox = document.getElementById('loadingBox');
const loadingText = document.getElementById('loadingText');
const errorBox = document.getElementById('errorBox');

const resultCard = document.getElementById('resultCard');
const resVerdictBadge = document.getElementById('resVerdictBadge');
const resMeta = document.getElementById('resMeta');
const resScore = document.getElementById('resScore');
const resBarFill = document.getElementById('resBarFill');
const xaiSection = document.getElementById('xaiSection');
const xaiChips = document.getElementById('xaiChips');
const findingsList = document.getElementById('findingsList');
const resultFooter = document.getElementById('resultFooter');
const openReportBtn = document.getElementById('openReportBtn');

function normalizeServerUrl(url) {
  const cleaned = (url || DEFAULT_SERVER_URL).trim().replace(/\/+$/, '');
  return cleaned || DEFAULT_SERVER_URL;
}

function setConnectionStatus(kind, text) {
  connDot.className = 'status-dot ' + (kind === 'ok' ? 'dot-ok' : kind === 'err' ? 'dot-err' : 'dot-warn');
  connLabel.textContent = text;
}

function showLoading(msg) {
  errorBox.classList.add('hidden');
  loadingText.textContent = msg || 'Running PhishGuard analysis...';
  loadingBox.classList.remove('hidden');
}

function hideLoading() {
  loadingBox.classList.add('hidden');
}

function showError(msg) {
  hideLoading();
  errorBox.textContent = msg;
  errorBox.classList.remove('hidden');
}

function clearError() {
  errorBox.classList.add('hidden');
  errorBox.textContent = '';
}

function showSettingsFeedback(ok, msg) {
  settingsFeedback.textContent = msg;
  settingsFeedback.className = 'feedback-msg ' + (ok ? 'feedback-ok' : 'feedback-err');
  settingsFeedback.classList.remove('hidden');
}

// ---------------------------------------------------------------------
// Storage & Connection Verification
// ---------------------------------------------------------------------
async function loadSettings() {
  const stored = await chrome.storage.local.get(['pgServerUrl', 'pgApiKey']);
  state.serverUrl = normalizeServerUrl(stored.pgServerUrl || DEFAULT_SERVER_URL);
  state.apiKey = (stored.pgApiKey || '').trim();
  serverUrlInput.value = state.serverUrl;
  apiKeyInput.value = state.apiKey;
}

async function pingServer(showFeedbackInPanel) {
  if (!state.apiKey) {
    setConnectionStatus('warn', 'API key required (click ⚙)');
    settingsPanel.classList.remove('hidden');
    if (showFeedbackInPanel) {
      showSettingsFeedback(false, 'Paste your Personal API Key from PhishGuard Profile.');
    }
    return false;
  }

  setConnectionStatus('warn', 'Connecting...');
  try {
    const resp = await fetch(`${state.serverUrl}/api/extension/ping`, {
      method: 'GET',
      headers: { 'X-API-Key': state.apiKey },
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.ok && data.success) {
      setConnectionStatus('ok', `Connected (${data.username})`);
      if (showFeedbackInPanel) {
        showSettingsFeedback(true, `Connected as ${data.username} (${data.role}).`);
      }
      return true;
    }
    const errMsg = data.message || `Server returned HTTP ${resp.status}`;
    setConnectionStatus('err', 'Authentication failed');
    if (showFeedbackInPanel) showSettingsFeedback(false, errMsg);
    return false;
  } catch (_err) {
    setConnectionStatus('err', 'Server unreachable');
    if (showFeedbackInPanel) {
      showSettingsFeedback(false, `Cannot reach ${state.serverUrl}. Ensure Flask server is running.`);
    }
    return false;
  }
}

// ---------------------------------------------------------------------
// Active Tab & Opened Email Extraction
// ---------------------------------------------------------------------
async function loadActiveTabContext() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  state.activeTab = tabs && tabs.length > 0 ? tabs[0] : null;

  if (state.activeTab && state.activeTab.url && /^https?:\/\//i.test(state.activeTab.url)) {
    activeUrlInput.value = state.activeTab.url;
  } else {
    activeUrlInput.value = '';
  }

  await refreshOpenedEmail();
}

function renderEmailPreview(extracted) {
  emailPreviewBox.textContent = '';

  if (!extracted || !extracted.found) {
    emailSourceBadge.textContent = extracted && extracted.provider ? extracted.provider : 'No Email Open';
    emailSourceBadge.className = 'badge badge-neutral';
    const p = document.createElement('p');
    p.className = 'preview-empty';
    p.textContent = 'Open an email in Gmail or Outlook Web (or highlight suspicious text on any page), then click Refresh.';
    emailPreviewBox.appendChild(p);
    scanEmailBtn.disabled = true;
    return;
  }

  emailSourceBadge.textContent = `${extracted.provider} Ready`;
  emailSourceBadge.className = 'badge badge-ok';
  scanEmailBtn.disabled = false;

  const rows = [
    ['From', extracted.sender || '(Not detected)'],
    ['Subject', extracted.subject || '(No Subject)'],
    ['Snippet', (extracted.body || '').slice(0, 110) + ((extracted.body || '').length > 110 ? '...' : '')],
  ];

  for (const [label, val] of rows) {
    const div = document.createElement('div');
    div.className = 'preview-row';
    const lbl = document.createElement('span');
    lbl.className = 'preview-label';
    lbl.textContent = label + ':';
    div.appendChild(lbl);
    div.appendChild(document.createTextNode(' ' + val));
    emailPreviewBox.appendChild(div);
  }
}

async function refreshOpenedEmail() {
  state.extractedEmail = null;
  if (!state.activeTab || !state.activeTab.id || !/^https?:\/\//i.test(state.activeTab.url || '')) {
    renderEmailPreview({ found: false, provider: 'Browser Page' });
    return;
  }

  const tabId = state.activeTab.id;

  const requestExtraction = () =>
    new Promise((resolve) => {
      chrome.tabs.sendMessage(tabId, { action: 'EXTRACT_OPENED_EMAIL' }, (resp) => {
        if (chrome.runtime.lastError || !resp) {
          resolve(null);
        } else {
          resolve(resp);
        }
      });
    });

  let resp = await requestExtraction();
  // If tab was already open before extension loaded, inject content.js on demand
  if (!resp) {
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        files: ['content.js'],
      });
      resp = await requestExtraction();
    } catch (_err) {
      resp = null;
    }
  }

  if (resp && resp.ok && resp.data) {
    state.extractedEmail = resp.data;
    renderEmailPreview(resp.data);
  } else {
    renderEmailPreview({ found: false, provider: 'No Email Open' });
  }
}

// ---------------------------------------------------------------------
// Result Rendering (100% XSS-Safe via textContent)
// ---------------------------------------------------------------------
function renderRiskResult({ riskLevel, riskScore, metaText, xaiPhish, xaiSafe, findings, reportPath }) {
  hideLoading();
  clearError();

  const levelUpper = String(riskLevel || 'LOW RISK').toUpperCase();
  let cls = 'low';
  if (levelUpper.includes('HIGH')) cls = 'high';
  else if (levelUpper.includes('MEDIUM')) cls = 'med';

  resVerdictBadge.textContent = levelUpper;
  resVerdictBadge.className = `verdict-pill verdict-${cls}`;
  resMeta.textContent = metaText || '';

  const numScore = Math.max(0, Math.min(100, Number(riskScore) || 0));
  resScore.textContent = numScore.toFixed(1);
  resBarFill.className = `bar-fill fill-${cls}`;
  resBarFill.style.width = `${Math.max(4, numScore)}%`;

  // XAI Chips
  xaiChips.textContent = '';
  const phishList = Array.isArray(xaiPhish) ? xaiPhish.slice(0, 5) : [];
  const safeList = Array.isArray(xaiSafe) ? xaiSafe.slice(0, 3) : [];
  if (phishList.length > 0 || safeList.length > 0) {
    xaiSection.classList.remove('hidden');
    for (const item of phishList) {
      const chip = document.createElement('span');
      chip.className = 'xai-chip xai-phish';
      chip.textContent = `+ ${item.word}`;
      chip.title = `SVM Contribution: +${item.contribution}`;
      xaiChips.appendChild(chip);
    }
    for (const item of safeList) {
      const chip = document.createElement('span');
      chip.className = 'xai-chip xai-safe';
      chip.textContent = `- ${item.word}`;
      chip.title = `Safe Contribution: ${item.contribution}`;
      xaiChips.appendChild(chip);
    }
  } else {
    xaiSection.classList.add('hidden');
  }

  // Findings List
  findingsList.textContent = '';
  const safeFindings = Array.isArray(findings) ? findings.slice(0, 6) : [];
  for (const f of safeFindings) {
    const li = document.createElement('li');
    li.textContent = typeof f === 'string' ? f : `${f.label}: ${f.detail}`;
    findingsList.appendChild(li);
  }

  // Full Report Link
  if (reportPath) {
    state.lastReportUrl = `${state.serverUrl}${reportPath}`;
    resultFooter.classList.remove('hidden');
  } else {
    state.lastReportUrl = null;
    resultFooter.classList.add('hidden');
  }

  resultCard.classList.remove('hidden');
}

// ---------------------------------------------------------------------
// API Calls
// ---------------------------------------------------------------------
async function runEmailScan(payload) {
  if (!state.apiKey) {
    settingsPanel.classList.remove('hidden');
    showError('Please configure your Personal API Key in Settings first.');
    return;
  }

  showLoading('Analyzing email...');
  try {
    const resp = await fetch(`${state.serverUrl}/api/extension/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': state.apiKey,
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.success) {
      showError(data.message || `Scan failed (HTTP ${resp.status}).`);
      return;
    }

    renderRiskResult({
      riskLevel: data.risk_level,
      riskScore: data.risk_score,
      metaText: `SVM: ${data.svm_prob_pct}% · ${data.elapsed_ms} ms · Synced to History`,
      xaiPhish: data.xai_top_phish,
      xaiSafe: data.xai_top_safe,
      findings: data.findings,
      reportPath: data.open_report_path || data.report_path,
    });
  } catch (_err) {
    showError(`Cannot connect to ${state.serverUrl}. Check that PhishGuard is running.`);
  }
}

async function runUrlScan() {
  if (!state.apiKey) {
    settingsPanel.classList.remove('hidden');
    showError('Please configure your Personal API Key in Settings first.');
    return;
  }

  const targetUrl = (activeUrlInput.value || '').trim();
  if (!targetUrl) {
    showError('Enter or open a valid http:// or https:// website URL to scan.');
    return;
  }

  showLoading('Scanning website...');
  try {
    const resp = await fetch(`${state.serverUrl}/api/extension/scan-url`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': state.apiKey,
      },
      body: JSON.stringify({
        url: targetUrl,
        run_live_probe: true,
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.success || !data.report) {
      showError(data.message || `URL scan failed (HTTP ${resp.status}).`);
      return;
    }

    const rep = data.report;
    const sslTxt = rep.live_probe ? `SSL: ${rep.live_probe.ssl_status}` : '';
    renderRiskResult({
      riskLevel: rep.risk_level,
      riskScore: rep.risk_score,
      metaText: `${rep.hostname} · ${sslTxt} · ${rep.elapsed_ms} ms`,
      xaiPhish: [],
      xaiSafe: [],
      findings: rep.findings,
      reportPath: null,
    });
  } catch (_err) {
    showError(`Cannot connect to ${state.serverUrl}. Check that PhishGuard is running.`);
  }
}

// ---------------------------------------------------------------------
// Event Listeners
// ---------------------------------------------------------------------
toggleSettingsBtn.addEventListener('click', () => {
  settingsPanel.classList.toggle('hidden');
});

useLocalBtn.addEventListener('click', () => {
  serverUrlInput.value = DEFAULT_SERVER_URL;
});

toggleKeyVisBtn.addEventListener('click', () => {
  const hidden = apiKeyInput.type === 'password';
  apiKeyInput.type = hidden ? 'text' : 'password';
  toggleKeyVisBtn.textContent = hidden ? 'Hide' : 'Show';
});

saveSettingsBtn.addEventListener('click', async () => {
  state.serverUrl = normalizeServerUrl(serverUrlInput.value);
  state.apiKey = (apiKeyInput.value || '').trim();
  serverUrlInput.value = state.serverUrl;
  await chrome.storage.local.set({
    pgServerUrl: state.serverUrl,
    pgApiKey: state.apiKey,
  });
  const ok = await pingServer(true);
  if (ok) {
    setTimeout(() => settingsPanel.classList.add('hidden'), 900);
  }
});

openProfileBtn.addEventListener('click', () => {
  const base = normalizeServerUrl(serverUrlInput.value || state.serverUrl);
  chrome.tabs.create({ url: `${base}/auth/profile#extension-api` });
});

tabEmailBtn.addEventListener('click', () => {
  tabEmailBtn.classList.add('active');
  tabUrlBtn.classList.remove('active');
  emailPane.classList.remove('hidden');
  urlPane.classList.add('hidden');
  clearError();
});

tabUrlBtn.addEventListener('click', () => {
  tabUrlBtn.classList.add('active');
  tabEmailBtn.classList.remove('active');
  urlPane.classList.remove('hidden');
  emailPane.classList.add('hidden');
  clearError();
});

refreshEmailBtn.addEventListener('click', () => {
  clearError();
  refreshOpenedEmail();
});

scanEmailBtn.addEventListener('click', () => {
  if (!state.extractedEmail || !state.extractedEmail.found) {
    showError('No open email detected. Open an email in Gmail or Outlook Web first.');
    return;
  }
  runEmailScan({
    sender: state.extractedEmail.sender,
    subject: state.extractedEmail.subject,
    body: state.extractedEmail.body,
    page_url: state.extractedEmail.pageUrl,
    save_history: true,
  });
});

scanManualBtn.addEventListener('click', () => {
  const body = (manualBody.value || '').trim();
  const subject = (manualSubject.value || '').trim();
  if (!body && !subject) {
    showError('Please paste an email body or subject to scan.');
    return;
  }
  runEmailScan({
    sender: (manualSender.value || '').trim(),
    subject,
    body,
    page_url: state.activeTab ? state.activeTab.url : '',
    save_history: true,
  });
});

scanUrlBtn.addEventListener('click', runUrlScan);

openReportBtn.addEventListener('click', () => {
  if (state.lastReportUrl) {
    chrome.tabs.create({ url: state.lastReportUrl });
  }
});

// Initialize Popup
(async function init() {
  await loadSettings();
  await Promise.all([pingServer(false), loadActiveTabContext()]);
})();
