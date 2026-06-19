// ── i18n ─────────────────────────────────────────────
const LANG = {
  'zh-TW': {
    // Nav
    nav_ask: '詢問 AI', nav_pivot: 'IOC 樞紐', nav_hunt: '獵威脅',
    nav_actor: '威脅組織', nav_search: '搜尋', nav_ingest: '資料匯入',
    // Bottom nav
    bnav_ask: '詢問', bnav_pivot: '樞紐', bnav_hunt: '獵威脅',
    bnav_actor: '組織', bnav_search: '搜尋',
    // Welcome
    welcome_title: 'Tom Magic 威脅情報助手',
    welcome_sub: '針對 OpenCTI 中建立索引的威脅行為者、指標與報告提出問題。',
    chip_actors: '威脅行為者', chip_malware: '惡意程式指標', chip_reports: '最新報告',
    ph_ask: '詢問威脅情報相關問題…',
    hint_enter: 'Enter 送出 · Shift+Enter 換行',
    // Pivot
    pivot_h2: 'IOC 樞紐分析',
    pivot_desc: '輸入 IP、網域、雜湊值或 URL，查詢相關威脅行為者、惡意程式、行動與報告。',
    ph_pivot: '192.168.1.1 · evil.com · d41d8cd98f…',
    btn_pivot: '樞紐分析',
    // Hunt
    hunt_h2: '獵威脅規則產生器',
    hunt_desc: '利用 AI 從 IOC 及 MITRE ATT&CK TTP 產生偵測規則。',
    hunt_label_iocs: 'IOC 指標', hunt_hint_line: '每行一個',
    hunt_label_ttps: 'ATT&CK TTP',
    hunt_label_ctx: '背景說明', hunt_hint_opt: '選填',
    hunt_label_platform: '平台',
    ph_hunt_iocs: '192.168.1.1\nevil.com\nd41d8cd98f…',
    ph_hunt_ctx: '例：針對金融業、PowerShell 載入器…',
    opt_sigma: 'Sigma（通用）', opt_indicators: '指標',
    opt_reports: '報告', opt_threats: '威脅行為者',
    btn_generate: '產生規則',
    // Actor
    actor_h2: '威脅組織側寫',
    actor_desc: '從 OpenCTI 提取威脅行為者的完整側寫，包含 TTP、惡意程式、行動及指標。',
    btn_actor: '載入側寫',
    btn_actor_list: '列出全部威脅者',
    // Search
    search_h2: '搜尋 OpenCTI',
    search_desc: '直接查詢 OpenCTI 中的指標、報告及威脅行為者。',
    ph_search: '搜尋關鍵字…',
    btn_search: '搜尋',
    // Ingest
    ingest_h2: '資料匯入',
    ingest_desc: '從 OpenCTI 擷取資料並建立向量索引，供 RAG 查詢使用。',
    ph_ingest: '要匯入的主題（例：ransomware、APT28）…',
    btn_ingest: '匯入',
    nav_logs: '記錄',
    logs_h2: '查詢記錄', logs_desc: 'AI 詢問與威脅狩獵的歷史記錄',
    logs_tab_ask: '詢問 AI', logs_tab_hunt: '獵威脅',
    logs_search_ph: '搜尋問題、回答、平台…', logs_no_match: '沒有符合的記錄',
    // Dynamic render strings
    found: '已找到', not_found: '未找到',
    sec_threat_actors: '威脅行為者', sec_malware: '惡意程式與工具',
    sec_campaigns: '攻擊行動', sec_reports: '報告', sec_related_iocs: '相關 IOC',
    sec_ttps: 'ATT&CK TTP', sec_tools: '工具', sec_indicators: '指標',
    sec_sectors: '目標產業', sec_countries: '目標國家',
    sources_label: '資料來源',
    also_known_as: '又稱：',
    stat_soph: '複雜程度', stat_res: '資源等級', stat_motiv: '主要動機',
    stat_first: '首次發現', stat_last: '最後發現',
    no_records: '在 OpenCTI 中找不到此 IOC 的紀錄。',
    found_no_links: '已在 OpenCTI 找到，但無相關連結實體。',
    no_relation: '找不到關聯資料。',
    no_answer: '_未取得回答。_',
    no_results: '找不到結果。',
    no_desc: '（無說明）',
    actor_not_found: '在 OpenCTI 中找不到威脅行為者「{name}」。',
    docs_ingested: '筆文件已匯入，查詢主題：',
    err_llm: '無法取得回應，請確認 LLM 伺服器是否運作中。',
    err_pivot: 'IOC 樞紐分析失敗，請確認 OpenCTI 連線。',
    err_hunt: '規則產生失敗，請確認 LLM 伺服器是否運作中。',
    err_actor: '側寫載入失敗，請確認 OpenCTI 連線。',
    err_search: '搜尋失敗，請確認 OpenCTI 連線。',
    err_ingest: '資料匯入失敗，請確認 OpenCTI 連線。',
    need_ioc_ttp: '請至少輸入一個 IOC 或 TTP。',
  },
  'en': {
    nav_ask: 'Ask AI', nav_pivot: 'IOC Pivot', nav_hunt: 'Hunt',
    nav_actor: 'Actor', nav_search: 'Search', nav_ingest: 'Ingest',
    bnav_ask: 'Ask', bnav_pivot: 'Pivot', bnav_hunt: 'Hunt',
    bnav_actor: 'Actor', bnav_search: 'Search',
    welcome_title: 'Tom Magic Intelligence Assistant',
    welcome_sub: 'Ask questions about threat actors, indicators, and reports indexed from OpenCTI.',
    chip_actors: 'Threat actors', chip_malware: 'Malware indicators', chip_reports: 'Latest reports',
    ph_ask: 'Ask about threat intelligence…',
    hint_enter: 'Enter to send · Shift+Enter for new line',
    pivot_h2: 'IOC Pivot',
    pivot_desc: 'Enter an IP, domain, hash, or URL to find related threat actors, malware, campaigns, and reports.',
    ph_pivot: '192.168.1.1 · evil.com · d41d8cd98f…',
    btn_pivot: 'Pivot',
    hunt_h2: 'Hunt Query Generator',
    hunt_desc: 'Generate detection rules from IOCs and MITRE ATT&CK TTPs using AI.',
    hunt_label_iocs: 'IOCs', hunt_hint_line: 'one per line',
    hunt_label_ttps: 'ATT&CK TTPs',
    hunt_label_ctx: 'Context', hunt_hint_opt: 'optional',
    hunt_label_platform: 'Platform',
    ph_hunt_iocs: '192.168.1.1\nevil.com\nd41d8cd98f…',
    ph_hunt_ctx: 'e.g. targeting financial sector, PowerShell dropper…',
    opt_sigma: 'Sigma (universal)', opt_indicators: 'Indicators',
    opt_reports: 'Reports', opt_threats: 'Threat Actors',
    btn_generate: 'Generate Rule',
    actor_h2: 'Actor Profile',
    actor_desc: 'Pull a structured threat actor profile — TTPs, malware, campaigns, and indicators from OpenCTI.',
    btn_actor: 'Load Profile',
    btn_actor_list: 'All Threat Actors',
    search_h2: 'Search OpenCTI',
    search_desc: 'Query indicators, reports, and threat actors directly from OpenCTI.',
    ph_search: 'Search term…',
    btn_search: 'Search',
    ingest_h2: 'Ingest Data',
    ingest_desc: 'Pull data from OpenCTI and index it into the vector store for RAG queries.',
    ph_ingest: 'Topic to ingest (e.g. ransomware, APT28)…',
    btn_ingest: 'Ingest',
    nav_logs: 'Logs',
    logs_h2: 'Query Logs', logs_desc: 'History of AI queries and threat hunt generations',
    logs_tab_ask: 'Ask AI', logs_tab_hunt: 'Hunt',
    logs_search_ph: 'Search questions, answers, platform…', logs_no_match: 'No matching logs',
    found: 'Found', not_found: 'Not found',
    sec_threat_actors: 'Threat Actors', sec_malware: 'Malware & Tools',
    sec_campaigns: 'Campaigns', sec_reports: 'Reports', sec_related_iocs: 'Related IOCs',
    sec_ttps: 'ATT&CK TTPs', sec_tools: 'Tools', sec_indicators: 'Indicators',
    sec_sectors: 'Target Sectors', sec_countries: 'Countries',
    sources_label: 'Sources',
    also_known_as: 'Also known as: ',
    stat_soph: 'Sophistication', stat_res: 'Resources', stat_motiv: 'Motivation',
    stat_first: 'First seen', stat_last: 'Last seen',
    no_records: 'No records found in OpenCTI for this IOC.',
    found_no_links: 'Found in OpenCTI but no related entities linked.',
    no_relation: 'No relationship data found.',
    no_answer: '_No answer returned._',
    no_results: 'No results found.',
    no_desc: 'No description',
    actor_not_found: 'Actor "{name}" not found in OpenCTI.',
    docs_ingested: 'documents ingested for',
    err_llm: 'Failed to get a response. Check the LLM server.',
    err_pivot: 'Failed to pivot IOC. Check OpenCTI connection.',
    err_hunt: 'Failed to generate query. Check the LLM server.',
    err_actor: 'Failed to load actor profile. Check OpenCTI connection.',
    err_search: 'Search failed. Check OpenCTI connection.',
    err_ingest: 'Ingest failed. Check OpenCTI connection.',
    need_ioc_ttp: 'Please enter at least one IOC or TTP.',
  },
};

let currentLang = localStorage.getItem('pycti-lang') || 'zh-TW';

function t(key, vars = {}) {
  let s = LANG[currentLang]?.[key] ?? LANG.en[key] ?? key;
  for (const [k, v] of Object.entries(vars)) s = s.replace(`{${k}}`, v);
  return s;
}

function applyLang() {
  document.documentElement.lang = currentLang;
  document.getElementById('lang-label').textContent = currentLang === 'zh-TW' ? 'EN' : '中文';

  // Text nodes
  document.querySelectorAll('[data-i18n]').forEach(el => {
    el.textContent = t(el.dataset.i18n);
  });

  // Placeholders
  document.querySelectorAll('[data-i18n-ph]').forEach(el => {
    el.placeholder = t(el.dataset.i18nPh);
  });

  // Suggestion chip prompts (lang-aware)
  document.querySelectorAll('.md-chip[data-prompt-zh]').forEach(chip => {
    chip.dataset.prompt = currentLang === 'zh-TW' ? chip.dataset.promptZh : chip.dataset.promptEn;
  });
}

document.getElementById('lang-toggle').addEventListener('click', () => {
  currentLang = currentLang === 'zh-TW' ? 'en' : 'zh-TW';
  localStorage.setItem('pycti-lang', currentLang);
  applyLang();
});

applyLang();

// ── marked config (v12 API) ───────────────────────────
marked.use({
  breaks: true,
  gfm: true,
  renderer: {
    code(token) {
      const text = (typeof token === 'object' ? token.text : token) || '';
      const lang = (typeof token === 'object' ? token.lang : '') || '';
      const escaped = text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
      const cls = lang ? ` class="language-${lang}"` : '';
      return `<pre><code${cls}>${escaped}</code></pre>`;
    },
  },
});

function highlightAll(el) {
  el.querySelectorAll('pre code').forEach(block => hljs.highlightElement(block));
}

// ── Helpers ───────────────────────────────────────────
const $ = id => document.getElementById(id);
const loading = $('loading');
const toast   = $('toast');
let toastTimer = null;

function showLoading() { loading.classList.remove('hidden'); }
function hideLoading()  { loading.classList.add('hidden'); }

function showToast(msg, isError = false) {
  toast.textContent = msg;
  toast.className = 'toast' + (isError ? ' error' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add('hidden'), 3500);
}

function escHtml(s) {
  return String(s || '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

async function apiFetch(url, opts = {}, timeoutMs = 180_000) {
  showLoading();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...opts, signal: controller.signal });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || data.message || `HTTP ${res.status}`);
    return data;
  } catch (err) {
    const msg = err.name === 'AbortError'
      ? (currentLang === 'zh-TW' ? '請求逾時，LLM 回應太慢' : 'Request timed out')
      : err.message;
    showToast(`Error: ${msg}`, true);
    throw err;
  } finally {
    clearTimeout(timer);
    hideLoading();
  }
}

function emptyState(icon, text) {
  return `<div class="empty-state">
    <span class="material-symbols-outlined">${icon}</span>
    <p>${escHtml(text)}</p>
  </div>`;
}

// ── Tab switching ─────────────────────────────────────
document.querySelectorAll('.rail-item, .bnav-item').forEach(item =>
  item.addEventListener('click', () => switchTab(item.dataset.tab)));

// ── Textarea auto-resize ──────────────────────────────
const qEl = $('question');
qEl.addEventListener('input', () => {
  qEl.style.height = 'auto';
  qEl.style.height = Math.min(qEl.scrollHeight, 180) + 'px';
});
qEl.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); $('btn-ask').click(); }
});

document.querySelectorAll('.md-chip').forEach(chip => {
  chip.addEventListener('click', () => {
    qEl.value = chip.dataset.prompt;
    qEl.dispatchEvent(new Event('input'));
    qEl.focus();
  });
});

// ── Chat ──────────────────────────────────────────────
const chatMessages  = $('chat-messages');
const welcomeScreen = document.querySelector('.welcome-screen');
let   msgsWrapper   = null;

function getMsgsWrapper() {
  if (!msgsWrapper) {
    msgsWrapper = document.createElement('div');
    msgsWrapper.className = 'msgs-wrapper';
    chatMessages.appendChild(msgsWrapper);
  }
  return msgsWrapper;
}

function scrollBottom() { chatMessages.scrollTop = chatMessages.scrollHeight; }

function appendUserMsg(text) {
  const row = document.createElement('div');
  row.className = 'msg-row user';
  row.innerHTML = `<div class="bubble">${escHtml(text)}</div>`;
  getMsgsWrapper().appendChild(row);
  scrollBottom();
}

function appendThinking() {
  const row = document.createElement('div');
  row.className = 'msg-row assistant';
  row.innerHTML = `
    <div class="ai-avatar"><span class="material-symbols-outlined">smart_toy</span></div>
    <div class="content"><div class="thinking"><span></span><span></span><span></span></div></div>`;
  getMsgsWrapper().appendChild(row);
  scrollBottom();
  return row;
}

function fillAnswer(row, data) {
  const sources = (data.sources || []).filter(s => s.name).map(s => `
    <span class="source-chip">
      <span class="source-type">${escHtml(s.type || '')}</span>
      ${escHtml(s.name)}
    </span>`).join('');
  const sourcesHtml = sources
    ? `<div class="sources-block"><div class="sources-label">${t('sources_label')}</div>${sources}</div>` : '';

  const contentEl = row.querySelector('.content');
  contentEl.innerHTML =
    `<div class="md-body">${marked.parse(data.answer || t('no_answer'))}</div>${sourcesHtml}`;
  highlightAll(contentEl);
  scrollBottom();
}

$('btn-ask').addEventListener('click', async () => {
  const q = qEl.value.trim();
  if (!q) return;
  if (welcomeScreen) welcomeScreen.style.display = 'none';
  qEl.value = ''; qEl.style.height = 'auto';
  appendUserMsg(q);
  const thinking = appendThinking();
  try {
    const data = await apiFetch('/api/ask', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: q, lang: currentLang }),
    });
    fillAnswer(thinking, data);
  } catch {
    thinking.querySelector('.content').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_llm')}</div>`;
  }
});

// ── IOC Pivot ─────────────────────────────────────────
$('btn-pivot').addEventListener('click', async () => {
  const ioc = $('pivot-ioc').value.trim();
  if (!ioc) return;
  try {
    const data = await apiFetch(`/api/pivot?ioc=${encodeURIComponent(ioc)}`);
    $('pivot-result').innerHTML = renderPivot(data);
  } catch {
    $('pivot-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_pivot')}</div>`;
  }
});
$('pivot-ioc').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-pivot').click(); });

function renderPivot(d) {
  const typeBadge  = `<span class="chip-badge chip-blue">${escHtml(d.type)}</span>`;
  const foundBadge = d.found
    ? `<span class="chip-badge chip-green">${t('found')}</span>`
    : `<span class="chip-badge chip-red">${t('not_found')}</span>`;

  const labelBadges = (d.labels || []).filter(Boolean).slice(0, 8)
    .map(l => `<span class="chip-badge chip-grey">${escHtml(l)}</span>`).join(' ');

  const header = `
    <div class="ioc-header">
      <span class="ioc-value">${escHtml(d.ioc)}</span>
      ${typeBadge}${foundBadge}
      ${labelBadges}
    </div>`;

  if (!d.found) return header + emptyState('search_off', t('no_records'));

  const defs = [
    { key: 'threat_actors', icon: 'gavel',      tk: 'sec_threat_actors' },
    { key: 'malware',       icon: 'bug_report',  tk: 'sec_malware' },
    { key: 'campaigns',     icon: 'flag',        tk: 'sec_campaigns' },
    { key: 'reports',       icon: 'article',     tk: 'sec_reports' },
    { key: 'related_iocs',  icon: 'link',        tk: 'sec_related_iocs' },
  ];

  const sections = defs.map(def => {
    const items = d[def.key] || [];
    if (!items.length) return '';
    const chips = items.map(item => `
      <span class="entity-chip">
        <span class="etype">${escHtml(item.type)}</span>
        ${escHtml(item.name)}
      </span>`).join('');
    return `
      <div class="section-header">
        <span class="material-symbols-outlined">${def.icon}</span>
        ${t(def.tk)}
        <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${items.length}</span>
      </div>
      <div class="entity-wrap">${chips}</div>`;
  }).join('');

  return header + (sections || emptyState('device_hub', t('found_no_links')));
}

// ── Hunt Query ────────────────────────────────────────
$('btn-hunt').addEventListener('click', async () => {
  const iocs     = $('hunt-iocs').value.split('\n').map(s => s.trim()).filter(Boolean);
  const ttps     = $('hunt-ttps').value.split('\n').map(s => s.trim()).filter(Boolean);
  const context  = $('hunt-context').value.trim();
  const platform = $('hunt-platform').value;

  if (!iocs.length && !ttps.length) {
    showToast(t('need_ioc_ttp'), true);
    return;
  }

  try {
    const data = await apiFetch('/api/hunt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform, iocs, ttps, context, lang: currentLang }),
    }, 180_000);
    if (!data.result) throw new Error('Empty response from LLM');
    const huntEl = $('hunt-result');
    huntEl.innerHTML = `<div class="md-body">${marked.parse(data.result)}</div>`;
    highlightAll(huntEl);
  } catch (err) {
    $('hunt-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_hunt')}<br><small style="opacity:.7">${escHtml(err.message)}</small></div>`;
  }
});

// ── Actor navigation stack ────────────────────────────
const actorNav = [];   // [{type:'list'}, {type:'profile', name, data}, {type:'report', id, name}]

function actorBreadcrumb() {
  const bc = $('actor-breadcrumb');
  if (actorNav.length === 0) { bc.classList.add('hidden'); return; }
  bc.classList.remove('hidden');

  const home = `<span class="breadcrumb-item" onclick="actorNavGo(0)">
    <span class="material-symbols-outlined" style="font-size:15px">groups</span>
    ${currentLang === 'zh-TW' ? '全部威脅者' : 'All Actors'}
  </span>`;

  const crumbs = actorNav.map((s, i) => {
    const isLast = i === actorNav.length - 1;
    const cls = isLast ? 'breadcrumb-item current' : 'breadcrumb-item';
    if (s.type === 'list') return '';
    if (s.type === 'profile') return `
      <span class="breadcrumb-sep">›</span>
      <span class="${cls}" onclick="${isLast ? '' : `actorNavGo(${i + 1})`}">${escHtml(s.name)}</span>`;
    if (s.type === 'report') return `
      <span class="breadcrumb-sep">›</span>
      <span class="${cls}">${escHtml(s.name)}</span>`;
    return '';
  }).join('');

  bc.innerHTML = home + crumbs;
}

function actorNavGo(idx) {
  // idx 0 = list, idx n = nth item
  if (idx === 0) {
    actorNav.length = 0;
    actorNav.push({ type: 'list' });
    actorBreadcrumb();
    loadActorList();
    return;
  }
  actorNav.splice(idx);
  const s = actorNav[actorNav.length - 1];
  actorBreadcrumb();
  if (s.type === 'profile') { $('actor-result').innerHTML = renderActor(s.data); bindActorButtons(s.data); }
  if (s.type === 'list') loadActorList(false);
}

// ── Actor Profile ─────────────────────────────────────
let _lastActorName = '';

$('btn-actor').addEventListener('click', async () => {
  const name = $('actor-name').value.trim();
  if (!name) return;
  _lastActorName = name;
  actorNav.length = 0;
  try {
    const data = await apiFetch(`/api/actor?name=${encodeURIComponent(name)}`);
    actorNav.push({ type: 'profile', name: data.name || name, data });
    actorBreadcrumb();
    $('actor-result').innerHTML = renderActor(data);
    bindActorButtons(data);
  } catch {
    $('actor-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
  }
});
$('actor-name').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-actor').click(); });

// Event delegation for actor-result clicks
$('actor-result').addEventListener('click', e => {
  const actorCard = e.target.closest('[data-actor-name]');
  if (actorCard) { openActorFromList(actorCard.dataset.actorName); return; }

  const reportCard = e.target.closest('[data-report-id]');
  if (reportCard) { openReport(reportCard.dataset.reportId, reportCard.dataset.reportName); return; }
});

// List all actors
$('btn-actor-list').addEventListener('click', () => {
  actorNav.length = 0;
  actorNav.push({ type: 'list' });
  actorBreadcrumb();
  loadActorList();
});

async function loadActorList(fetch = true) {
  const el = $('actor-result');
  if (!fetch) { el.innerHTML = el._listCache || ''; return; }
  try {
    const data = await apiFetch('/api/actors?limit=100');
    const html = renderActorList(data.actors || []);
    el.innerHTML = html;
    el._listCache = html;
  } catch {
    el.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
  }
}

function renderActorList(actors) {
  if (!actors.length) return emptyState('groups', currentLang === 'zh-TW' ? 'OpenCTI 中沒有找到威脅者' : 'No threat actors found');
  const cards = actors.map((a, i) => {
    const initial = (a.name || '?')[0].toUpperCase();
    const typeLabel = a.entity_type === 'Intrusion-Set'
      ? (currentLang === 'zh-TW' ? '入侵集合' : 'Intrusion Set')
      : (currentLang === 'zh-TW' ? '威脅行為者' : 'Threat Actor');
    const aliases = (a.aliases || []).slice(0, 2).join(' · ');
    const labels = (a.labels || []).slice(0, 3).map(l => `<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join('');
    return `<div class="actor-list-card" data-actor-name="${escHtml(a.name)}" style="animation-delay:${i * 20}ms">
      <div class="actor-list-card-top">
        <div class="actor-list-avatar">${escHtml(initial)}</div>
        <div>
          <div class="actor-list-name">${escHtml(a.name)}</div>
          <div class="actor-list-type">${typeLabel}</div>
        </div>
      </div>
      ${aliases ? `<div class="actor-list-alias">${escHtml(aliases)}</div>` : ''}
      ${labels ? `<div class="actor-list-labels">${labels}</div>` : ''}
    </div>`;
  }).join('');
  return `<div class="actor-list-grid">${cards}</div>`;
}

async function openActorFromList(name) {
  try {
    const data = await apiFetch(`/api/actor?name=${encodeURIComponent(name)}`);
    actorNav.push({ type: 'profile', name: data.name || name, data });
    actorBreadcrumb();
    $('actor-result').innerHTML = renderActor(data);
    bindActorButtons(data);
    $('actor-result').scrollTop = 0;
  } catch {
    $('actor-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
  }
}

function bindActorButtons(d) {
  // AI summary button
  const btnSummary = document.getElementById('actor-btn-summary');
  if (btnSummary) {
    btnSummary.addEventListener('click', async () => {
      const box = document.getElementById('actor-summary-box');
      const origHTML = btnSummary.innerHTML;
      btnSummary.disabled = true;
      btnSummary.innerHTML = `<span class="material-symbols-outlined spin" style="font-size:18px">progress_activity</span> ${currentLang === 'zh-TW' ? '分析中…' : 'Analyzing…'}`;
      box.innerHTML = `<div class="thinking"><span></span><span></span><span></span></div>`;
      try {
        const res = await apiFetch(
          `/api/actor/summary?name=${encodeURIComponent(d.name)}&lang=${currentLang}`
        );
        box.innerHTML = `<div class="md-body">${marked.parse(res.summary || '')}</div>`;
        highlightAll(box);
        btnSummary.style.display = 'none';
      } catch {
        box.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_actor')}</div>`;
        btnSummary.innerHTML = origHTML;
        btnSummary.disabled = false;
      }
    });
  }

  // Reports toggle button
  const btnReports = document.getElementById('actor-btn-reports');
  const reportsSection = document.getElementById('actor-reports-section');
  if (btnReports && reportsSection) {
    btnReports.addEventListener('click', () => {
      const open = reportsSection.style.display !== 'none';
      reportsSection.style.display = open ? 'none' : 'block';
      btnReports.querySelector('[data-icon]').textContent = open ? 'expand_more' : 'expand_less';
    });
  }
}

function renderActor(d) {
  if (!d.found) return emptyState('person_search', t('actor_not_found', { name: d.name }));

  const aliases = (d.aliases || []).length
    ? `<div class="actor-aliases">${t('also_known_as')}${d.aliases.map(escHtml).join(' · ')}</div>` : '';

  const metaDefs = [
    { tk: 'stat_soph',  val: d.sophistication },
    { tk: 'stat_res',   val: d.resource_level },
    { tk: 'stat_motiv', val: d.primary_motivation },
    { tk: 'stat_first', val: d.first_seen },
    { tk: 'stat_last',  val: d.last_seen },
  ];

  const metaItems = metaDefs.filter(m => m.val).map(m => `
    <div class="stat-chip">
      <span class="stat-label">${t(m.tk)}</span>
      <span class="stat-value">${escHtml(m.val)}</span>
    </div>`).join('');

  const labelBadges = (d.labels || []).map(l =>
    `<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join(' ');

  const reports = d.reports || [];
  const reportCards = reports.map((r, i) => `
    <div class="report-card" data-report-id="${escHtml(r.id)}" data-report-name="${escHtml(r.name)}"
         style="animation-delay:${i * 40}ms; cursor:pointer">
      <div class="report-card-top">
        <div class="report-card-icon">
          <span class="material-symbols-outlined">article</span>
        </div>
        <span class="report-card-date">${escHtml(r.published || '—')}</span>
      </div>
      <div class="report-card-name">${escHtml(r.name)}</div>
      ${r.description ? `<div class="report-card-desc">${escHtml(r.description)}</div>` : ''}
      <div style="margin-top:.4rem;display:flex;align-items:center;gap:.25rem;font-size:.72rem;color:var(--md-primary)">
        <span class="material-symbols-outlined" style="font-size:14px">open_in_new</span>
        ${currentLang === 'zh-TW' ? '查看詳情' : 'View details'}
      </div>
    </div>`).join('');

  const aiLabel      = currentLang === 'zh-TW' ? 'AI 動態摘要' : 'AI Activity Summary';
  const reportLabel  = currentLang === 'zh-TW' ? `相關報告 (${reports.length})` : `Related Reports (${reports.length})`;

  // Action buttons row
  const actionRow = `
    <div class="actor-actions">
      <button id="actor-btn-summary" class="btn-tonal btn-ai">
        <span class="material-symbols-outlined" style="font-size:18px">auto_awesome</span>
        ${aiLabel}
      </button>
      ${reports.length ? `
      <button id="actor-btn-reports" class="btn-tonal btn-reports">
        <span class="material-symbols-outlined" style="font-size:18px">article</span>
        ${reportLabel}
        <span data-icon class="material-symbols-outlined" style="font-size:18px">expand_more</span>
      </button>` : ''}
    </div>`;

  // Summary placeholder (filled by AI on button click)
  const summarySection = `
    <div class="summary-card" id="actor-summary-card">
      <div id="actor-summary-box"></div>
    </div>`;

  // Reports section (hidden by default)
  const reportsSection = reports.length
    ? `<div id="actor-reports-section" style="display:none">
        <div class="section-header">
          <span class="material-symbols-outlined">article</span>
          ${currentLang === 'zh-TW' ? '相關報告' : 'Related Reports'}
          <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${reports.length}</span>
        </div>
        <div class="reports-grid">${reportCards}</div>
      </div>`
    : '';

  const header = `
    <div class="actor-card">
      ${actionRow}
      ${summarySection}
      <div class="actor-name">${escHtml(d.name)}</div>
      ${aliases}
      ${d.description ? `<div class="actor-desc">${escHtml(d.description.substring(0,500))}${d.description.length > 500 ? '…' : ''}</div>` : ''}
      ${metaItems ? `<div class="actor-stats">${metaItems}</div>` : ''}
      ${labelBadges ? `<div style="display:flex;flex-wrap:wrap;gap:.35rem;margin-top:.5rem">${labelBadges}</div>` : ''}
    </div>
    ${reportsSection}`;

  const defs = [
    { key: 'ttps',      icon: 'swords',        tk: 'sec_ttps',      showMitre: true },
    { key: 'malware',   icon: 'bug_report',     tk: 'sec_malware',   showMitre: false },
    { key: 'tools',     icon: 'construction',   tk: 'sec_tools',     showMitre: false },
    { key: 'campaigns', icon: 'flag',           tk: 'sec_campaigns', showMitre: false },
    { key: 'iocs',      icon: 'link',           tk: 'sec_indicators',showMitre: false },
    { key: 'sectors',   icon: 'business',       tk: 'sec_sectors',   showMitre: false },
    { key: 'countries', icon: 'public',         tk: 'sec_countries', showMitre: false },
  ];

  const sections = defs.map(def => {
    const items = d[def.key] || [];
    if (!items.length) return '';
    const chips = items.map(item => `
      <span class="entity-chip">
        ${def.showMitre && item.mitre_id ? `<span class="mitre">${escHtml(item.mitre_id)}</span>` : ''}
        ${escHtml(item.name)}
      </span>`).join('');
    return `
      <div class="section-header">
        <span class="material-symbols-outlined">${def.icon}</span>
        ${t(def.tk)}
        <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${items.length}</span>
      </div>
      <div class="entity-wrap">${chips}</div>`;
  }).join('');

  return header + (sections || emptyState('device_hub', t('no_relation')));
}

// ── Report detail ─────────────────────────────────────
async function openReport(id, name) {
  actorNav.push({ type: 'report', id, name });
  actorBreadcrumb();
  const el = $('actor-result');
  el.innerHTML = `<div class="empty-state"><div class="thinking"><span></span><span></span><span></span></div></div>`;
  try {
    const d = await apiFetch(`/api/report?id=${encodeURIComponent(id)}`);
    if (!d.found) { el.innerHTML = emptyState('article', currentLang === 'zh-TW' ? '找不到報告詳情' : 'Report not found'); return; }

    const labelBadges = (d.labels || []).map(l => `<span class="chip-badge chip-blue">${escHtml(l)}</span>`).join(' ');

    const objGroups = {};
    for (const o of (d.objects || [])) {
      const k = o.type || 'other';
      (objGroups[k] = objGroups[k] || []).push(o);
    }
    const objSections = Object.entries(objGroups).map(([type, items]) => `
      <div class="section-header" style="margin-top:1rem">
        <span class="material-symbols-outlined">link</span>
        ${escHtml(type)} <span class="chip-badge chip-grey" style="font-size:.68rem;height:20px;padding:0 .5rem">${items.length}</span>
      </div>
      <div class="entity-wrap">${items.map(o => `<span class="entity-chip">${escHtml(o.name)}</span>`).join('')}</div>
    `).join('');

    el.innerHTML = `
      <div class="report-detail-card">
        <div class="report-detail-title">${escHtml(d.name)}</div>
        <div class="report-detail-meta">
          <span><span class="material-symbols-outlined" style="font-size:15px;vertical-align:middle">calendar_today</span> ${escHtml(d.published?.substring(0,10) || '—')}</span>
          ${labelBadges}
        </div>
        ${d.description ? `<div class="report-detail-desc">${escHtml(d.description)}</div>` : ''}
      </div>
      ${objSections}`;
    el.scrollTop = 0;
  } catch {
    el.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_search')}</div>`;
  }
}

// ── Search ────────────────────────────────────────────
$('btn-search').addEventListener('click', async () => {
  const q    = $('search-query').value.trim();
  const type = $('search-type').value;
  if (!q) return;
  try {
    const data = await apiFetch(`/api/search?q=${encodeURIComponent(q)}&type=${type}`);
    const container = $('search-results');
    if (!data.results?.length) {
      container.innerHTML = emptyState('search_off', t('no_results'));
      return;
    }
    container.innerHTML = data.results.map((r, i) => `
      <div class="md-card" style="animation-delay:${i*30}ms">
        <div class="card-title">${escHtml(r.name || r.standard_id || r.id)}</div>
        <div class="card-meta">${r.description
          ? escHtml(r.description.substring(0, 280)) + (r.description.length > 280 ? '…' : '')
          : `<em>${t('no_desc')}</em>`}</div>
      </div>`).join('');
  } catch {
    $('search-results').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_search')}</div>`;
  }
});
$('search-query').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-search').click(); });

// ── Logs ─────────────────────────────────────────────
let _currentLogType = 'ask';
let _allLogs = [];

function switchTab(tab) {
  document.querySelectorAll('.rail-item, .bnav-item').forEach(n =>
    n.classList.toggle('active', n.dataset.tab === tab));
  document.querySelectorAll('.tab-content').forEach(c => {
    const on = c.id === `tab-${tab}`;
    c.classList.toggle('active', on);
    c.classList.toggle('hidden', !on);
  });
  if (tab === 'logs') loadLogs(_currentLogType);
}

function fmtTs(iso) {
  if (!iso) return '—';
  const d = new Date(iso.endsWith('Z') ? iso : iso + 'Z');
  if (isNaN(d)) return iso;
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}  ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtDuration(ms) {
  if (!ms) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms/1000).toFixed(1)} 秒`;
}

function highlight(text, query) {
  if (!query || !text) return escHtml(text || '');
  const safe = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return escHtml(text).replace(new RegExp(`(${safe})`, 'gi'),
    '<mark class="log-hl">$1</mark>');
}

async function loadLogs(type) {
  _currentLogType = type;
  document.querySelectorAll('.logs-tab-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.log === type));

  // Reset search
  const searchEl = $('logs-search');
  if (searchEl) searchEl.value = '';
  const clearBtn = $('logs-search-clear');
  if (clearBtn) clearBtn.classList.add('hidden');

  // Stats
  try {
    const stats = await apiFetch('/api/logs/stats');
    const zh = currentLang === 'zh-TW';
    $('logs-stats').innerHTML = [
      { icon: 'forum',      lbl: zh ? 'AI 詢問' : 'Ask Queries', val: stats.ask_count.toLocaleString() },
      { icon: 'timer',      lbl: zh ? '平均回答' : 'Avg Ask',    val: fmtDuration(stats.ask_avg_ms) },
      { icon: 'manage_search', lbl: zh ? '獵威脅' : 'Hunt Queries', val: stats.hunt_count.toLocaleString() },
      { icon: 'speed',      lbl: zh ? '平均產生' : 'Avg Hunt',   val: fmtDuration(stats.hunt_avg_ms) },
    ].map(s => `<div class="logs-stat-chip">
      <span class="material-symbols-outlined stat-icon">${s.icon}</span>
      <div><div class="stat-val">${s.val}</div><div class="stat-lbl">${s.lbl}</div></div>
    </div>`).join('');
  } catch { $('logs-stats').innerHTML = ''; }

  const el = $('logs-result');
  el.innerHTML = `<div class="spinner-wrap"><span class="spinner"></span></div>`;

  try {
    const data = await apiFetch(`/api/logs/${type}?limit=200`);
    _allLogs = data.logs || [];
    renderFilteredLogs('');
  } catch {
    el.innerHTML = `<div class="error-msg"><span class="material-symbols-outlined">error</span>Failed to load logs</div>`;
  }
}

function renderFilteredLogs(query) {
  const el = $('logs-result');
  const q = query.trim().toLowerCase();
  const filtered = !q ? _allLogs : _allLogs.filter(log => {
    const haystack = [
      log.question || '', log.answer || '', log.result || '',
      log.platform || '', log.context || '',
      ...(log.iocs || []), ...(log.ttps || []),
    ].join(' ').toLowerCase();
    return haystack.includes(q);
  });

  const countEl = $('logs-count');
  if (countEl) {
    if (q) {
      countEl.textContent = currentLang === 'zh-TW'
        ? `找到 ${filtered.length} / ${_allLogs.length} 筆`
        : `${filtered.length} / ${_allLogs.length} results`;
      countEl.style.display = '';
    } else {
      countEl.textContent = currentLang === 'zh-TW'
        ? `共 ${_allLogs.length} 筆記錄`
        : `${_allLogs.length} total`;
      countEl.style.display = '';
    }
  }

  if (!_allLogs.length) {
    el.innerHTML = emptyState('history', currentLang === 'zh-TW' ? '尚無記錄' : 'No logs yet');
    return;
  }
  if (!filtered.length) {
    el.innerHTML = emptyState('search_off', currentLang === 'zh-TW' ? '沒有符合的記錄' : 'No matching logs');
    return;
  }

  el.innerHTML = filtered.map((log, i) => renderLogCard(log, _currentLogType, i, q)).join('');

  // Wire toggle buttons
  el.querySelectorAll('.log-toggle-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const card = btn.closest('.log-card');
      const body = card.querySelector('.log-body');
      const open = card.classList.toggle('log-open');
      body.style.maxHeight = open ? body.scrollHeight + 'px' : '0';
      btn.querySelector('.material-symbols-outlined').textContent = open ? 'expand_less' : 'expand_more';
    });
  });
}

function renderLogCard(log, type, i, query = '') {
  const ts = fmtTs(log.created_at);
  const dur = fmtDuration(log.duration_ms);
  const langBadge = log.lang === 'zh-TW' ? '繁中' : 'EN';

  if (type === 'ask') {
    const sources = (() => { try { return JSON.parse(log.sources || '[]'); } catch { return []; } })();
    const typeMap = { indicator: { cls: 'chip-blue', icon: 'tag' }, report: { cls: 'chip-grey', icon: 'description' }, 'threat-actor': { cls: 'chip-orange', icon: 'person' } };
    const srcRows = sources.map(s => {
      const m = typeMap[s.type] || { cls: 'chip-grey', icon: 'circle' };
      return `<span class="chip-badge ${m.cls} chip-src">
        <span class="material-symbols-outlined" style="font-size:11px;vertical-align:middle">${m.icon}</span>
        ${highlight(s.name || '', query)}
      </span>`;
    }).join('');

    const answerHtml = marked.parse(log.answer || '');

    return `<div class="log-card" data-idx="${i}">
      <div class="log-card-top">
        <div class="log-top-left">
          <span class="log-type-icon ask"><span class="material-symbols-outlined">forum</span></span>
          <div class="log-q">${highlight(log.question, query)}</div>
        </div>
        <button class="log-toggle-btn" title="展開回答">
          <span class="material-symbols-outlined">expand_more</span>
        </button>
      </div>
      <div class="log-meta-row">
        <span class="log-ts-chip"><span class="material-symbols-outlined" style="font-size:13px">schedule</span>${ts}</span>
        <span class="log-dur-chip"><span class="material-symbols-outlined" style="font-size:13px">timer</span>${dur}</span>
        <span class="log-lang-chip">${langBadge}</span>
        ${sources.length ? `<span class="log-src-count">${sources.length} 個來源</span>` : ''}
      </div>
      <div class="log-body">
        <div class="log-body-inner">
          <div class="log-answer md-content">${answerHtml}</div>
          ${srcRows ? `<div class="log-sources-title">${currentLang === 'zh-TW' ? '參考來源' : 'Sources'}</div><div class="log-sources-row">${srcRows}</div>` : ''}
        </div>
      </div>
    </div>`;
  } else {
    const iocs = log.iocs || [];
    const ttps = log.ttps || [];
    const iocHtml = iocs.length
      ? iocs.map(v => `<span class="chip-badge chip-blue">${highlight(v, query)}</span>`).join('')
      : `<span class="chip-badge chip-grey">—</span>`;
    const ttpHtml = ttps.length
      ? ttps.map(v => `<span class="chip-badge chip-orange">${highlight(v, query)}</span>`).join('')
      : '';
    const resultHtml = marked.parse(log.result || '');

    return `<div class="log-card" data-idx="${i}">
      <div class="log-card-top">
        <div class="log-top-left">
          <span class="log-type-icon hunt"><span class="material-symbols-outlined">manage_search</span></span>
          <div class="log-q">
            <span class="log-platform-name">${highlight(log.platform, query)}</span>
            ${log.context ? `<span class="log-context-preview"> — ${highlight(log.context.substring(0,60), query)}${log.context.length > 60 ? '…' : ''}</span>` : ''}
          </div>
        </div>
        <button class="log-toggle-btn" title="展開規則">
          <span class="material-symbols-outlined">expand_more</span>
        </button>
      </div>
      <div class="log-meta-row">
        <span class="log-ts-chip"><span class="material-symbols-outlined" style="font-size:13px">schedule</span>${ts}</span>
        <span class="log-dur-chip"><span class="material-symbols-outlined" style="font-size:13px">timer</span>${dur}</span>
        <span class="log-lang-chip">${langBadge}</span>
        ${iocs.length ? `<span class="log-ioc-count">IOC ×${iocs.length}</span>` : ''}
        ${ttps.length ? `<span class="log-ttp-count">TTP ×${ttps.length}</span>` : ''}
      </div>
      <div class="log-body">
        <div class="log-body-inner">
          ${iocs.length ? `<div class="log-field-label">IOC</div><div class="log-chips-row">${iocHtml}</div>` : ''}
          ${ttps.length ? `<div class="log-field-label">TTP / ATT&amp;CK</div><div class="log-chips-row">${ttpHtml}</div>` : ''}
          ${log.context ? `<div class="log-field-label">${currentLang === 'zh-TW' ? '背景說明' : 'Context'}</div><div class="log-context-full">${escHtml(log.context)}</div>` : ''}
          <div class="log-field-label">${currentLang === 'zh-TW' ? '產生的規則' : 'Generated Rule'}</div>
          <div class="log-answer md-content">${resultHtml}</div>
        </div>
      </div>
    </div>`;
  }
}

// Tab switch
document.querySelectorAll('.logs-tab-btn').forEach(btn =>
  btn.addEventListener('click', () => loadLogs(btn.dataset.log)));

// Search
const _logsSearchEl = $('logs-search');
const _logsClearBtn = $('logs-search-clear');
if (_logsSearchEl) {
  let _searchTimer;
  _logsSearchEl.addEventListener('input', () => {
    const q = _logsSearchEl.value;
    _logsClearBtn && _logsClearBtn.classList.toggle('hidden', !q);
    clearTimeout(_searchTimer);
    _searchTimer = setTimeout(() => renderFilteredLogs(q), 200);
  });
}
if (_logsClearBtn) {
  _logsClearBtn.addEventListener('click', () => {
    _logsSearchEl.value = '';
    _logsClearBtn.classList.add('hidden');
    renderFilteredLogs('');
    _logsSearchEl.focus();
  });
}

// ── Ingest ────────────────────────────────────────────
$('btn-ingest').addEventListener('click', async () => {
  const query = $('ingest-query').value.trim();
  if (!query) return;
  try {
    const data = await apiFetch('/api/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    $('ingest-result').innerHTML = `
      <div class="status-card">
        <div class="count">${data.ingested ?? 0}</div>
        <div class="label">${t('docs_ingested')} <strong>${escHtml(data.query)}</strong></div>
      </div>`;
  } catch {
    $('ingest-result').innerHTML =
      `<div class="error-msg"><span class="material-symbols-outlined">error</span>${t('err_ingest')}</div>`;
  }
});
$('ingest-query').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-ingest').click(); });
