'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const { t, message } = language;
  const LEVELS = {
    malicious: ['Bösartig', 'Malicious'], suspicious: ['Verdächtig', 'Suspicious'], no_finding: ['Kein Befund', 'No finding'],
    unchecked: ['Nicht geprüft', 'Unchecked'], internal: ['Intern', 'Internal'], pending: ['Läuft', 'Running'],
  };
  const VERDICTS = {
    malicious: ['Bösartig', 'Malicious'], suspicious: ['Verdächtig', 'Suspicious'], weak: ['Schwacher Hinweis', 'Weak signal'],
    clean: ['Unauffällig', 'Clean'], info: ['Bekannt', 'Known'], not_found: ['Nicht bekannt', 'Unknown'],
  };
  const STATES = {
    pending: ['Prüft …', 'Checking …'], waiting: ['Wartet auf Limit', 'Waiting for quota'], error: ['Fehler', 'Error'], no_key: ['Kein API-Key', 'No API key'],
    limit: ['Limit erreicht', 'Rate limit reached'], skipped: ['Abgebrochen', 'Cancelled'],
  };
  const TYPES = { ipv4: 'IPv4', ipv6: 'IPv6', domain: 'Domain', url: 'URL', md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256' };

  let meta = null;
  let job = null;
  let jobId = null;
  let timer = null;
  // Jeder neue Ergebnisstand (neue Prüfung, neue Mail) bekommt eine eigene
  // Generation. Antworten und Pollschleifen einer älteren Generation werden
  // verworfen, so landen nie Ergebnisse einer früheren Mail beim neuen Fall.
  let gen = 0;
  let running = false; // Prüfung läuft (vom Start bis zum Ende des Jobs)
  let upload = null; // laufender Mail-Upload: { ctrl }
  const rows = new Map();
  // Dateinamen bleiben im Browser. Beim Hashen landen sie in pendingFiles; mit
  // dem Start einer Prüfung gehören sie zum Fall (caseFiles) und nur für die
  // Hashes, die wirklich geprüft werden. Ein neuer Fall beginnt leer, so
  // übernimmt ein gleicher Hash nie Namen aus einem früheren Fall.
  const pendingFiles = new Map(); // SHA-256 -> Dateinamen, noch keinem Fall zugeordnet
  let caseFiles = new Map(); // SHA-256 -> Dateinamen des aktuellen Falls
  // Ein Fall kann aus mehreren Jobs bestehen (zusätzlich gewählte URLs).
  // prior hält die abgeschlossenen, live den laufenden; job ist die
  // zusammengeführte Sicht für Anzeige und Export.
  let prior = [];
  let live = null;
  let cancelWanted = -1; // Generation, für die Abbrechen vor der Job-ID gedrückt wurde
  let caseStarted = null; // Zeitpunkt des Fallbeginns
  let hashing = null;

  function label(labels, key) {
    return Object.hasOwn(labels, key) ? t(...labels[key]) : '';
  }

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  async function api(path, method = 'GET', body) {
    const opt = { method, headers: {} };
    if (body !== undefined) {
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    const res = await fetch('api/' + path, opt);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || 'Der Dienst hat nicht wie erwartet geantwortet');
      err.status = res.status;
      err.code = data.error_code;
      throw err;
    }
    return data;
  }

  async function init() {
    try {
      meta = await api('meta');
    } catch (e) {
      showError(e.message, e.code);
      $('app').hidden = false;
      return;
    }
    const needLogin = meta.auth_required && !meta.authenticated;
    $('login').hidden = !needLogin;
    $('app').hidden = needLogin;
    if (needLogin) {
      const setup = !!meta.setup_required;
      $('setupFields').hidden = !setup;
      $('setupLabel').hidden = !setup;
      $('loginTitle').hidden = setup;
      $('signInLabel').hidden = setup;
      $('setupCode').required = setup;
      $('password').autocomplete = setup ? 'new-password' : 'current-password';
      $('password').minLength = setup ? 12 : 0;
      $(setup ? 'setupCode' : 'password').focus();
      return;
    }
    applyMeta();
    $('input').focus();
  }

  function applyMeta() {
    $('logoutBtn').hidden = !meta.auth_required;
    // Fußzeile nur mit Version, also nur angemeldet (/api/meta liefert sie erst dann)
    $('appFooter').hidden = !meta.version;
    $('footerVersion').textContent = meta.version ? `OSINT-Check ${meta.version}` : '';
    $('sourcesBtn').hidden = false;
    $('maxItems').textContent = meta.max_indicators;
    const active = meta.sources.filter((s) => s.configured).length;
    $('sourcesCount').textContent = `${active}/${meta.sources.length}`;

  }

  // --- Prüfung -----------------------------------------------------------

  const busy = () => running || !!upload || !!hashing;

  async function start() {
    if (busy()) return;
    const input = $('input').value.trim();
    showError('');
    if (!input) { showError('Bitte mindestens einen Wert eingeben.'); $('input').focus(); return; }
    const g = resetCase();
    const values = input.split(/\s+/);
    values.forEach((v) => { if (pendingFiles.has(v)) caseFiles.set(v, pendingFiles.get(v)); });
    pendingFiles.clear();
    await runCheck(input, g);
  }

  // resetResults leert alle Ergebnisse an einer Stelle und beginnt eine neue
  // Generation. Die Mail bleibt erhalten (z. B. für zusätzlich gewählte URLs).
  function resetResults() {
    gen++;
    clearTimeout(timer);
    timer = null;
    job = null;
    live = null;
    prior = [];
    jobId = null;
    caseStarted = new Date();
    rows.clear();
    groups.clear();
    mailDeferred = [];
    $('items').replaceChildren();
    $('notices').replaceChildren();
    $('summary').hidden = true;
    $('exportBar').hidden = !mail; // eine Mailanalyse ist auch ohne Prüfung exportierbar
    $('empty').hidden = false;
    return gen;
  }

  // resetCase beginnt einen ganz neuen Fall: Ergebnisse und Mail.
  function resetCase() {
    const g = resetResults();
    clearMail();
    caseFiles = new Map();
    return g;
  }

  async function runCheck(input, g) {
    setRunning(true);
    try {
      const first = await api('check', 'POST', { input, fresh: $('fresh').checked });
      if (g !== gen) { api('jobs/' + first.id, 'DELETE').catch(() => {}); return; }
      jobId = first.id;
      render(first);
      // Abbrechen wurde gedrückt, bevor die Job-ID da war
      if (cancelWanted === g) { cancelWanted = -1; await api('jobs/' + first.id, 'DELETE').catch(() => {}); }
      poll(g, first.id);
    } catch (e) {
      if (g !== gen) return;
      setRunning(false);
      handleError(e);
    }
  }

  // Es läuft immer höchstens eine Pollschleife, und nur für den aktuellen Job.
  function poll(g, id) {
    if (g !== gen || id !== jobId) return;
    if (!live || live.finished) { setRunning(false); refreshMeta(); return; }
    clearTimeout(timer);
    timer = setTimeout(async () => {
      timer = null;
      try {
        const view = await api('jobs/' + id);
        if (g !== gen || id !== jobId) return;
        render(view);
        poll(g, id);
      } catch (e) {
        if (g !== gen) return;
        setRunning(false);
        handleError(e);
      }
    }, 800);
  }

  async function refreshMeta() {
    try { meta = await api('meta'); } catch { /* Anzeige bleibt beim letzten Stand */ }
  }

  async function cancel() {
    if (upload) { upload.ctrl.abort(); return; }
    if (running && !jobId) { cancelWanted = gen; return; } // Start läuft noch
    if (jobId) await api('jobs/' + jobId, 'DELETE').catch(() => {});
  }

  function handleError(e) {
    if (e.status === 401) { location.reload(); return; }
    showError(e.message, e.code);
  }

  function setRunning(on) {
    running = on;
    updateButtons();
    $('checkBtn').textContent = on ? t('Prüfung läuft …', 'Checking …') : t('Prüfen', 'Check');
    $('progress').hidden = !on;
  }

  // updateButtons richtet alle Bedienelemente nach dem aktuellen Zustand aus.
  function updateButtons() {
    const b = busy();
    $('checkBtn').disabled = b;
    $('fileBtn').disabled = b;
    $('mailBtn').disabled = b;
    $('cancelBtn').hidden = !b;
    if ($('mailMoreBtn')) $('mailMoreBtn').disabled = b || !mailUrls.size;
  }

  function showError(msg, code) {
    setMessage($('formError'), msg, code);
    $('formError').hidden = !msg;
  }

  // --- Darstellung -------------------------------------------------------

  // merged führt die Jobs eines Falls zu einer Sicht zusammen.
  function merged(view) {
    const all = [...prior, view];
    const sum = (k) => all.reduce((n, v) => n + (v[k] || 0), 0);
    return {
      ...view,
      jobs: all.map((v) => v.id),
      items: all.flatMap((v) => v.items),
      unknown: all.flatMap((v) => v.unknown),
      truncated: sum('truncated'),
      total: sum('total'),
      done: sum('done'),
      cancelled: all.some((v) => v.cancelled),
    };
  }

  function render(view) {
    live = view;
    view = merged(view);
    job = view;
    const has = view.items.length > 0;
    $('empty').hidden = has || view.unknown.length > 0;
    $('exportBar').hidden = !has && !mail;
    const pct = view.total ? Math.round(view.done / view.total * 100) : 100;
    $('progressBar').style.width = `${pct}%`;
    $('progress').setAttribute('aria-valuenow', String(pct));
    renderSummary(view);
    renderNotices(view);
    view.items.forEach((item, i) => renderItem(item, i));
    renderGroups(view);
  }

  // --- Gruppen der Ergebnisse einer Mail ----------------------------------
  // Bei Mails landen schnell 40 Domains in der Liste. Die Ergebnisse werden
  // deshalb nach Herkunft gruppiert, jede Gruppe lässt sich einklappen.

  const GROUPS = [
    ['attachments', ['Anhänge', 'Attachments']],
    ['sender', ['Absender und Server', 'Sender and server']],
    ['links', ['Domains aus Links', 'Domains from links']],
    ['urls', ['Vollständige URLs', 'Full URLs']],
    ['other', ['Weitere Werte', 'Other indicators']],
  ];
  const LEVEL_ORDER = ['malicious', 'suspicious', 'pending', 'unchecked', 'no_finding', 'internal'];
  const groups = new Map(); // Gruppe -> { root, title, info, body }
  const groupOpen = {}; // Gruppe -> vom Nutzer gewählt, gilt für dieselbe Mail

  function itemGroup(item) {
    if (!mail) return null;
    const type = item.indicator.type;
    const origin = mailOrigins.get(item.indicator.value) || '';
    if (type === 'md5' || type === 'sha1' || type === 'sha256') return 'attachments';
    if (type === 'url') return 'urls';
    if (/Absender|Antwortadresse|Return-Path|Einliefernder Server/.test(origin)) return 'sender';
    if (origin.startsWith('Link')) return 'links';
    return 'other';
  }

  function groupBox(key) {
    let g = groups.get(key);
    if (g) return g;
    const root = el('details', 'result-group');
    root.dataset.group = key;
    const sum = el('summary');
    const title = el('span', 'mail-section-title');
    const info = el('span', 'mail-section-info');
    sum.append(title, info);
    const body = el('div', 'result-group-body');
    root.append(sum, body);
    root.addEventListener('toggle', () => {
      // Vom Programm ausgelöst: einmal überspringen, danach zählt jeder Klick.
      if (root.dataset.auto === root.open.toString()) { delete root.dataset.auto; return; }
      groupOpen[key] = root.open;
    });
    g = { root, title, info, body };
    groups.set(key, g);
    // Gruppen in fester Reihenfolge einsortieren.
    const order = GROUPS.map(([k]) => k);
    const next = [...groups.keys()].filter((k) => order.indexOf(k) > order.indexOf(key)).map((k) => groups.get(k).root).find((n) => n.isConnected);
    $('items').insertBefore(root, next || null);
    return g;
  }

  function renderGroups(view) {
    if (!mail) return;
    const members = new Map();
    view.items.forEach((item, i) => {
      const key = itemGroup(item);
      if (!members.has(key)) members.set(key, []);
      members.get(key).push([item, i]);
    });
    for (const [key, labels] of GROUPS) {
      const list = members.get(key);
      if (!list) continue;
      const g = groupBox(key);
      g.title.textContent = `${t(...labels)} (${list.length})`;
      g.info.replaceChildren();
      const counts = {};
      list.forEach(([item]) => { counts[item.assessment.level] = (counts[item.assessment.level] || 0) + 1; });
      LEVEL_ORDER.filter((l) => counts[l]).forEach((l) => {
        const pill = el('span', 'pill', `${counts[l]} ${label(LEVELS, l)}`);
        pill.dataset.kind = l === 'malicious' ? 'bad' : l === 'suspicious' ? 'warn' : 'neutral';
        g.info.append(pill);
      });
      // Treffer zuerst, sonst Reihenfolge der Mail.
      list.sort((a, b) => LEVEL_ORDER.indexOf(a[0].assessment.level) - LEVEL_ORDER.indexOf(b[0].assessment.level) || a[1] - b[1]);
      list.forEach(([, i]) => g.body.append(rows.get(i).root));
      // Ohne Entscheidung des Nutzers: auf bei Treffern oder kurzen Listen.
      const open = Object.hasOwn(groupOpen, key) ? groupOpen[key] : Boolean(counts.malicious || counts.suspicious) || list.length < COLLAPSE_FROM;
      if (g.root.open !== open) {
        g.root.dataset.auto = open.toString();
        g.root.open = open;
      }
    }
  }

  function renderSummary(view) {
    const box = $('summary');
    box.hidden = view.items.length === 0;
    const count = (l) => view.items.filter((i) => i.assessment.level === l).length;
    const parts = [[count('malicious'), t('bösartig', 'malicious')], [count('suspicious'), t('verdächtig', 'suspicious')], [count('no_finding'), t('ohne Befund', 'without findings')],
      [count('unchecked'), t('nicht geprüft', 'unchecked')], [count('internal'), t('intern', 'internal')]].filter(([n]) => n > 0);
    box.replaceChildren(document.createTextNode(`${view.items.length} ${view.items.length === 1 ? t('Wert', 'indicator') : t('Werte', 'indicators')}: `));
    parts.forEach(([n, label], i) => {
      if (i) box.append(' · ');
      box.append(el('b', '', String(n)), ` ${label}`);
    });
    if (!view.finished) {
      const waiting = view.items.some((it) => it.results.some((r) => r.status === 'waiting'));
      box.append(` · ${view.done} ${t('von', 'of')} ${view.total} ${t('Abfragen', 'lookups')}${waiting ? t(', einige warten auf das Limit', ', some are waiting for quota') : ''}`);
    } else if (view.cancelled) {
      box.append(t(' · abgebrochen', ' · cancelled'));
    }
  }

  function renderNotices(view) {
    const box = $('notices');
    box.replaceChildren();
    if (view.unknown.length) box.append(el('p', 'notice', `${t('Nicht erkannt und übersprungen', 'Unrecognized and skipped')}: ${view.unknown.join(', ')}`));
    if (view.truncated) box.append(el('p', 'notice', `${view.truncated} ${t('Werte über dem Limit wurden nicht geprüft.', 'indicators exceeded the limit and were skipped.')}`));
    renderDeferred(box);
    if (view.items.length && view.items.every((i) => i.results.every((r) => r.status === 'no_key') && !i.indicator.internal)) {
      box.append(el('p', 'notice', t('Für diese Werte ist keine Quelle eingerichtet. Trage unter „Quellen“ API-Keys ein.', 'No source is configured for these indicators. Add API keys under “Sources”.')));
    }
  }

  // Werte einer Mail über dem Limit: sichtbar mit Liste, nie still weggelassen.
  function renderDeferred(box) {
    if (!mail || !mailDeferred.length) return;
    const d = el('details', 'notice');
    d.append(el('summary', '', `${mailDeferred.length} ${t('Werte aus der Mail über dem Limit von', 'indicators from the email exceed the limit of')} ${meta.max_indicators} ${t('und wurden nicht geprüft. Gewählte URLs haben Vorrang.', 'and were not checked. Selected URLs take priority.')}`));
    const ul = el('ul', 'mail-deferred');
    mailDeferred.forEach((v) => ul.append(el('li', '', `${v.defanged} · ${originText(v.origin)}`)));
    d.append(ul);
    box.append(d);
  }

  function renderItem(item, i) {
    let row = rows.get(i);
    if (!row) {
      row = buildRow(i);
      rows.set(i, row);
      if (!mail) $('items').append(row.root); // bei Mails ordnet renderGroups die Zeile ein
    }
    const a = item.assessment;
    row.root.dataset.level = a.level;
    row.type.textContent = TYPES[item.indicator.type] || item.indicator.type;
    row.value.textContent = item.indicator.defanged;
    row.badge.dataset.level = a.level;
    row.badge.textContent = label(LEVELS, a.level) + (a.confidence ? ` · ${message(a.confidence)}` : '');
    row.meta.textContent = metaLine(item);
    if (row.root.open) fillBody(row, item);
  }

  function fileLabel(item) {
    return (caseFiles.get(item.indicator.value) || []).join(', ');
  }

  function metaLine(item) {
    const a = item.assessment;
    if (a.level === 'internal') {
      const origin = originText(mailOrigins.get(item.indicator.value));
      return (origin ? `${origin} · ` : '') + t('Nicht übertragen', 'Never transmitted');
    }
    const name = fileLabel(item) || originText(mailOrigins.get(item.indicator.value));
    const left = `${name ? `${name} · ` : ''}${a.answered} ${t('von', 'of')} ${a.total} ${t('Quellen geantwortet', 'sources responded')}`;
    return a.hits ? `${left}, ${a.hits} ${t('mit Treffer', 'with hits')}` : left;
  }

  function buildRow(i) {
    const root = el('details', 'item');
    const sum = el('summary');
    const type = el('span', 'item-type');
    const value = el('span', 'item-value');
    const badge = el('span', 'badge');
    const metaEl = el('span', 'item-meta');
    sum.append(type, value, badge, metaEl);
    const body = el('div', 'item-body');
    root.append(sum, body);
    const row = { root, type, value, badge, meta: metaEl, body, sig: '' };
    root.addEventListener('toggle', () => {
      if (root.open) fillBody(row, job.items[i]);
    });
    return row;
  }

  function fillBody(row, item) {
    const sig = language.current + JSON.stringify(item);
    if (sig === row.sig) return;
    row.sig = sig;
    const a = item.assessment;
    const nodes = [el('p', 'action', message(a.action, a.action_code))];
    if (a.reasons.length) {
      const list = el('ul', 'reasons');
      a.reasons.forEach((r) => list.append(el('li', '', reasonText(r, item))));
      nodes.push(list);
    }
    (item.indicator.notes || []).forEach((n) => nodes.push(el('p', 'item-notes', message(n))));
    if (item.results.length) nodes.push(sourceTable(item.results));
    if (!item.indicator.internal) nodes.push(externalLinks(item.indicator));
    // Kopieren auch ohne Zugriff auf die Zwischenablage anbieten (dann
    // markiert manualCopy den Wert zum Kopieren per Tastatur).
    const actions = el('div', 'copy-row');
    actions.append(copyButton(t('Wert kopieren', 'Copy value'), item.indicator.value), copyButton(t('Entschärft kopieren', 'Copy defanged value'), item.indicator.defanged));
    nodes.push(actions);
    row.body.replaceChildren(...nodes);
  }

  // --- Weiter analysieren -------------------------------------------------

  // Feldnamen der Suchsprache von ANY.RUN TI Lookup
  const ANYRUN_FIELDS = { url: 'url', domain: 'domainName', ipv4: 'destinationIP', ipv6: 'destinationIP', md5: 'md5', sha1: 'sha1', sha256: 'sha256' };

  // Die Links öffnen nur die Seite des Dienstes. Der Wert wird zusätzlich
  // kopiert, falls die Seite ihn nicht selbst übernimmt. Interne Werte
  // bekommen keine Links, damit sie nicht versehentlich hinausgehen.
  function externalLinks(ind) {
    const box = el('div', 'external');
    box.append(el('p', 'hint small', t('Weiter analysieren: öffnet den Dienst und kopiert den Wert. Gratis-Analysen sind dort öffentlich, also keine vertraulichen Inhalte einreichen.', 'Investigate further: opens the service and copies the value. Free analyses are public, so avoid submitting confidential data.')));
    const row = el('div', 'copy-row');
    const field = ANYRUN_FIELDS[ind.type];
    if (field) {
      const lookup = JSON.stringify({ query: `${field}:"${ind.value}"`, dateRange: 180 });
      row.append(externalLink('ANY.RUN TI Lookup', 'https://intelligence.any.run/analysis/lookup#' + encodeURIComponent(lookup), ind.value));
    }
    // Format von dir getestet: die URL oder Domain wird unverändert angehängt
    if (ind.type === 'url' || ind.type === 'domain') row.append(externalLink('ANY.RUN Safebrowsing', 'https://app.any.run/safe/' + ind.value, ind.value));
    row.append(externalLink('Joe Sandbox', 'https://www.joesandbox.com/', ind.value));
    box.append(row);
    return box;
  }

  function externalLink(label, href, value) {
    const a = el('a', 'btn ghost', `${label} ↗`);
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.addEventListener('click', () => {
      // Der Link öffnet sich trotzdem; klappt das Kopieren nicht, steht der
      // Wert markiert daneben.
      const fail = () => manualCopy(a, value);
      try { navigator.clipboard.writeText(value).catch(fail); } catch { fail(); }
    });
    return a;
  }

  function copyButton(label, text) {
    const b = el('button', 'btn ghost', label);
    b.type = 'button';
    b.addEventListener('click', async () => {
      try {
        if (!navigator.clipboard) throw new Error('keine Zwischenablage');
        await navigator.clipboard.writeText(text);
        b.textContent = t('Kopiert', 'Copied');
        setTimeout(() => { b.textContent = label; }, 1200);
      } catch {
        manualCopy(b, text);
      }
    });
    return b;
  }

  // Ohne Zugriff auf die Zwischenablage (Berechtigung, unsicherer Kontext)
  // wird der Wert markiert angezeigt, zum Kopieren mit Strg+C oder Cmd+C.
  function manualCopy(after, text) {
    let field = after.nextElementSibling;
    if (!field || !field.classList.contains('manual-copy')) {
      field = el('input', 'manual-copy');
      field.readOnly = true;
      field.setAttribute('aria-label', t('Zum Kopieren markiert', 'Selected for copying'));
      after.after(field);
    }
    field.value = text;
    field.title = t('Kopieren nicht möglich, bitte mit Strg+C bzw. Cmd+C kopieren', 'Copying failed, press Ctrl+C or Cmd+C');
    field.focus();
    field.select();
  }

  // Namen eingebauter Quellen, die übersetzt werden. Eigene Listen behalten
  // ihren Namen, deshalb hier keine allgemeine Übersetzung.
  const SOURCE_NAMES_EN = { 'Domain-Alter (RDAP)': 'Domain age (RDAP)' };
  function sourceName(name) {
    return language.current === 'en' && Object.hasOwn(SOURCE_NAMES_EN, name) ? SOURCE_NAMES_EN[name] : name;
  }

  function sourceTable(results) {
    const table = el('table', 'src-table');
    const body = el('tbody');
    results.forEach((r) => {
      const tr = el('tr');
      const name = el('td', 'src-name', sourceName(r.name));
      const state = el('td', 'src-state');
      if (r.status === 'ok') {
        const b = el('span', 'badge', label(VERDICTS, r.verdict) || r.verdict);
        b.dataset.v = r.verdict;
        state.append(b);
      } else {
        state.append(el('span', 'badge', label(STATES, r.status) || r.status));
      }
      const detail = el('td', 'src-detail');
      if (r.error) detail.append(el('div', 'line', message(r.error)));
      if (r.summary) detail.append(el('div', 'line', message(r.summary) + (r.cached ? t(' (aus Zwischenspeicher)', ' (cached)') : '')));
      (r.details || []).forEach((d) => {
        const kv = el('div', 'kv');
        kv.append(el('b', '', `${message(d.k)}: `), d.v);
        detail.append(kv);
      });
      if (r.tags && r.tags.length) {
        const tags = el('div', 'tags');
        r.tags.forEach((t) => tags.append(el('span', 'tag', t)));
        detail.append(tags);
      }
      if (isSafeLink(r.link)) {
        const a = el('a', '', t('Bericht öffnen', 'Open report'));
        a.href = r.link;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        detail.append(a);
      }
      tr.append(name, state, detail);
      body.append(tr);
    });
    table.append(body);
    return table;
  }

  function isSafeLink(link) {
    if (!link) return false;
    try { return new URL(link).protocol === 'https:'; } catch { return false; }
  }

  // --- Dateien -----------------------------------------------------------

  const CHUNK = 4 * 1024 * 1024;

  async function hashFile(file, state, onProgress) {
    const sha = new Sha256();
    for (let pos = 0; pos < file.size; pos += CHUNK) {
      if (state.cancelled) return null;
      sha.update(new Uint8Array(await file.slice(pos, pos + CHUNK).arrayBuffer()));
      onProgress(Math.min(pos + CHUNK, file.size) / file.size);
    }
    return sha.digestHex();
  }

  function formatSize(n) {
    if (n < 1024 * 1024) return `${Math.max(1, Math.round(n / 1024))} KB`;
    if (n < 1024 ** 3) return `${(n / 1024 ** 2).toLocaleString(language.current, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} MB`;
    return `${(n / 1024 ** 3).toLocaleString(language.current, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} GB`;
  }

  async function hashFiles(files) {
    if (busy() || !files.length) return;
    const state = { cancelled: false };
    hashing = state;
    const status = $('fileStatus');
    status.hidden = false;
    showError('');
    updateButtons();
    const hashes = [];
    const failed = [];
    for (const [i, file] of files.entries()) {
      const prefix = files.length > 1 ? `${i + 1}/${files.length}: ` : '';
      try {
        const hash = await hashFile(file, state, (p) => {
          status.textContent = `${prefix}${t('Hash von', 'Hashing')} ${file.name} (${formatSize(file.size)}): ${Math.round(p * 100)} %`;
        });
        if (hash === null) break;
        hashes.push(hash);
        const names = pendingFiles.get(hash) || [];
        if (!names.includes(file.name)) pendingFiles.set(hash, [...names, file.name]);
      } catch {
        failed.push(file.name); // z. B. Ordner oder vom Virenscanner gesperrte Datei
      }
    }
    hashing = null;
    updateButtons();
    $('fileInput').value = '';
    status.hidden = true;
    if (failed.length) showError(`Nicht lesbar: ${failed.join(', ')}`);
    if (state.cancelled || !hashes.length) return;
    const box = $('input');
    const known = box.value.split(/\s+/);
    const fresh = hashes.filter((h, i) => hashes.indexOf(h) === i && !known.includes(h));
    box.value = [box.value.trim(), ...fresh].filter(Boolean).join('\n');
    const error = $('formError').dataset.message;
    await start();
    if (error && !$('formError').textContent) showError(error);
  }

  // --- Mail-Analyse ------------------------------------------------------

  const MAIL_MAX = 25 * 1024 * 1024;
  let mail = null; // Bericht der zuletzt analysierten Mail, bleibt im Browser
  const mailOrigins = new Map(); // Prüfwert -> Herkunft in der Mail
  const mailUrls = new Set(); // vollständige URLs, die zusätzlich geprüft werden sollen
  let mailDeferred = []; // Werte über dem Limit, sichtbar zurückgestellt
  const isMailFile = (f) => /\.eml$/i.test(f.name) || f.type === 'message/rfc822';

  function clearMail() {
    mail = null;
    mailDeferred = [];
    $('exportBar').hidden = true;
    mailOrigins.clear();
    mailUrls.clear();
    for (const k of Object.keys(mailOpen)) delete mailOpen[k];
    for (const k of Object.keys(groupOpen)) delete groupOpen[k];
    $('mailCard').replaceChildren();
    $('mailCard').hidden = true;
  }

  // Herkunftsangaben kommen deutsch vom Server.
  function originText(origin) {
    if (!origin || language.current !== 'en') return origin || '';
    return origin.replace(/Weitergeleitete Mail/g, 'forwarded email').replace(/Mailtext/g, 'email body')
      .replace(/Anhang /g, 'attachment ').replace(/Antwortadresse/g, 'Reply-To').replace(/Einliefernder Server/g, 'delivering server')
      .replace(/Absender/g, 'sender');
  }

  async function analyzeMail(file) {
    // Läuft schon ein Upload, ersetzt die neue Mail ihn. Während einer
    // Prüfung oder beim Hashen werden keine Mails angenommen.
    if (running || hashing) return;
    showError('');
    $('mailInput').value = '';
    if (file.size > MAIL_MAX) { showError('Mail ist größer als 25 MB'); return; }
    if (upload) upload.ctrl.abort();
    const mine = { ctrl: new AbortController() };
    upload = mine;
    const status = $('fileStatus');
    status.hidden = false;
    status.textContent = t('Mail wird analysiert …', 'Analyzing email …');
    updateButtons();
    let report = null;
    try {
      const res = await fetch('api/mail', { method: 'POST', headers: { 'Content-Type': 'message/rfc822' }, body: file, signal: mine.ctrl.signal });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = new Error(data.error || 'Der Dienst hat nicht wie erwartet geantwortet');
        err.status = res.status;
        err.code = data.error_code;
        throw err;
      }
      report = data;
    } catch (e) {
      if (upload === mine && e.name !== 'AbortError') handleError(e);
    } finally {
      // Nur der aktuelle Upload räumt auf, ein ersetzter lässt den neuen in Ruhe.
      if (upload === mine) {
        upload = null;
        status.hidden = true;
        updateButtons();
      }
    }
    if (!report || mine.ctrl.signal.aborted) return;
    const g = resetCase();
    mail = report;
    report.values.forEach((v) => mailOrigins.set(v.value, v.origin));
    renderMail();
    $('exportBar').hidden = false;
    const title = $('mailTitle');
    if (title) { title.tabIndex = -1; title.focus(); }
    await checkMail(g);
  }

  // mailSelection: gewählte URLs zuerst, dann die automatisch gewählten
  // Werte. Was über dem Limit liegt, wird zurückgestellt und angezeigt.
  function mailSelection() {
    const max = meta.max_indicators;
    const chosen = mail.values.filter((v) => v.type === 'url' && mailUrls.has(v.value));
    const defaults = mail.values.filter((v) => v.default && !(v.type === 'url' && mailUrls.has(v.value)));
    const all = [...chosen, ...defaults];
    return { values: all.slice(0, max), deferred: all.slice(max) };
  }

  async function checkMail(g = resetResults()) {
    const { values, deferred } = mailSelection();
    // Entschärft wie in den Ergebnissen: URLs aus der Linkliste, sonst Punkte als [.]
    mailDeferred = deferred.map((v) => ({ ...v, defanged: (mail.links.find((l) => l.url === v.value) || {}).defanged || (v.type === 'url' ? v.value : v.value.replace(/\./g, '[.]')) }));
    if (!values.length) {
      // Reine Mailanalyse: keine Werte für die Dienste, aber exportierbar.
      showError('In der Mail wurden keine prüfbaren Werte gefunden.');
      return;
    }
    await runCheck(values.map((v) => v.value).join('\n'), g);
  }

  // checkMore prüft nur die neu gewählten URLs und führt sie in denselben Fall
  // zusammen. Frühere Befunde bleiben, auch wenn ein Dienst inzwischen am
  // Limit ist. Ohne bisherige Prüfung läuft die normale Auswahl.
  async function checkMore() {
    if (!live) { await checkMail(); return; }
    const checked = new Set(job.items.map((it) => it.indicator.value));
    const fresh = mail.values.filter((v) => v.type === 'url' && mailUrls.has(v.value) && !checked.has(v.value));
    if (!fresh.length) { showError('Die gewählten URLs sind schon geprüft.'); return; }
    prior.push(live);
    live = null;
    jobId = null;
    mailDeferred = mailDeferred.filter((v) => !fresh.some((f) => f.value === v.value));
    await runCheck(fresh.map((v) => v.value).join('\n'), gen);
    // Start fehlgeschlagen: die bisherige Prüfung bleibt der laufende Stand
    if (!live && prior.length) live = prior.pop();
  }

  const AUTH_OK = new Set(['pass']);
  const authLabel = (res) => (!res ? t('keine Angabe', 'n/a') : res === 'unbekannt' ? t('unbekannt', 'unknown') : res);
  const AUTH_BAD = new Set(['fail', 'softfail', 'permerror', 'temperror']);

  function mailField(dl, term, value) {
    if (!value) return;
    dl.append(el('dt', '', term), el('dd', '', value));
  }

  const mailOpen = {}; // Kategorie -> aufgeklappt, übersteht den Neuaufbau (z. B. Sprachwechsel)
  const COLLAPSE_FROM = 9; // ab so vielen Einträgen ist eine Liste anfangs eingeklappt

  // mailSection baut eine ein- und ausklappbare Kategorie. In der Kopfzeile
  // stehen Anzahl und Auffälligkeiten, damit sie auch eingeklappt sichtbar sind.
  function mailSection(card, key, title, defaultOpen) {
    const d = el('details', 'mail-section');
    d.open = Object.hasOwn(mailOpen, key) ? mailOpen[key] : defaultOpen;
    d.addEventListener('toggle', () => { mailOpen[key] = d.open; });
    const sum = el('summary');
    const info = el('span', 'mail-section-info');
    sum.append(el('span', 'mail-section-title', title), info);
    const body = el('div', 'mail-section-body');
    d.append(sum, body);
    card.append(d);
    const pill = (text, kind) => { const p2 = el('span', 'pill', text); p2.dataset.kind = kind; info.append(p2); return p2; };
    return { body, pill };
  }

  function authNote(a) {
    const by = a.authserv_id ? t(` ${a.authserv_id}`, ` ${a.authserv_id}`) : '';
    const comp = a.compauth ? t(' compauth ist die Gesamtbewertung von Microsoft beim Empfang, auch für Domains ohne DMARC.', ' compauth is Microsoft\'s overall assessment at delivery, also for domains without DMARC.') : '';
    return t(`SPF, DKIM und DMARC laut empfangendem Mailserver${by} (${a.source}). Das ist das Ergebnis beim Empfang, OSINT-Check übernimmt es nur. Belastbar, wenn der Header von deinem eigenen Mailserver stammt; eine Mail kann so einen Header auch gefälscht mitbringen.`,
      `SPF, DKIM and DMARC according to the receiving mail server${by} (${a.source}). This is the result at delivery; OSINT-Check only takes it over. Reliable if the header was added by your own mail server; an email can also bring such a header forged.`) + comp;
  }

  // Eigene DKIM-/DMARC-Prüfung von OSINT-Check (Server prüft Signatur per DNS).
  const SIG_RESULTS = {
    pass: ['gültig', 'valid'], fail: ['ungültig', 'invalid'], permerror: ['nicht prüfbar', 'cannot be verified'], temperror: ['DNS gestört', 'DNS error'],
  };

  // verifySummary: Kurzaussage und Stufe für den sichtbaren Absender.
  // Eine abgelaufene Signatur (x=) war gültig; der Ablauf sagt nichts über
  // die Echtheit und wird nur genannt.
  function expiredNote(x) {
    if (!x.expired) return '';
    const at = new Date(x.expired).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
    return t(`, vom Versender bis ${at} befristet`, `, limited by the sender to ${at}`);
  }

  function verifySummary(v) {
    const d = v.from_domain;
    const strong = v.policy === 'reject' || v.policy === 'quarantine';
    if (v.sender === 'confirmed') {
      const sig = v.dkim.find((x) => x.result === 'pass' && x.aligned);
      return { level: 'ok', text: t(`Absender ${d} bestätigt: gültige DKIM-Signatur von ${sig.domain}`, `Sender ${d} confirmed: valid DKIM signature by ${sig.domain}`) };
    }
    if (v.sender === 'not_confirmed') {
      const why = v.header_error ? t(`${v.header_error}, unklar welcher Absender signiert ist`, `${message(v.header_error)}, unclear which sender is signed`)
        : v.multiple_from ? t('mehrere Absender in der Mail, unklar welcher signiert ist', 'several senders in the email, unclear which one is signed')
        : !v.dkim.length ? t('keine DKIM-Signatur', 'no DKIM signature')
        : v.dkim.some((x) => x.result === 'pass') ? t('gültige Signatur nur von einer anderen Domain', 'valid signature only by another domain')
          : t('Signatur ungültig (Mail verändert oder gefälscht)', 'signature invalid (email modified or forged)');
      return {
        level: strong ? 'bad' : 'warn',
        text: t(`Absender ${d} nicht bestätigt: ${why}`, `Sender ${d} not confirmed: ${why}`)
          + (strong ? t(`. ${d} verlangt laut DMARC (${v.policy}), dass Mails bestätigt sind.`, `. According to DMARC (${v.policy}), ${d} requires confirmed emails.`) : '.'),
      };
    }
    if (v.body_changed) {
      // Kopfzeilen gültig signiert, nur der Text passt nicht: keine Fälschung,
      // aber auch keine Bestätigung (der Text könnte ausgetauscht sein).
      const sig = v.dkim.find((x) => x.body_changed && x.aligned);
      const why = v.exchange
        ? t(' Die Datei stammt aus Outlook bzw. Exchange. Outlook speichert Mails nicht im Original, deshalb passt der Text fast nie. Maßgeblich ist das Ergebnis deines Mailservers.', ' The file comes from Outlook or Exchange. Outlook does not keep the original email, so the text almost never matches. The result of your mail server is what counts.')
        : t(' Mögliche Gründe: Link-Umschreibung oder Hinweis-Banner des Mailservers, Weiterleitung oder nicht im Original gespeichert.', ' Possible reasons: link rewriting or a warning banner added by the mail server, forwarding, or not saved as the original.');
      return { level: 'neutral', text: t(`Absender ${d}: nicht prüfbar. Die Kopfzeilen sind gültig von ${sig.domain} signiert, der Text wurde danach verändert.`, `Sender ${d}: cannot be verified. The headers are validly signed by ${sig.domain}, the text was changed afterwards.`) + why };
    }
    if (v.policy_error === 'DMARC-Eintrag nicht abrufbar' && v.dkim.some((x) => x.result === 'pass')) {
      return { level: 'neutral', text: t(`Absender ${d}: keine Aussage. Die Signatur passt nur zur Organisationsdomain, und der DMARC-Eintrag, der das erlauben würde, war nicht abrufbar.`, `Sender ${d}: no result. The signature only matches the organizational domain, and the DMARC record that would allow this was not available.`) };
    }
    return { level: 'neutral', text: v.from_domain ? t(`Absender ${d}: keine Aussage (${v.error || 'DNS nicht erreichbar'})`, `Sender ${d}: no result (${v.error ? message(v.error) : 'DNS unreachable'})`) : t('Kein Absender in der Mail', 'No sender in the email') };
  }

  function renderVerify(head, v) {
    const sum = verifySummary(v);
    const pill = v.body_changed ? t('Absender: nicht prüfbar', 'Sender: cannot be verified')
      : { ok: t('Absender bestätigt', 'Sender confirmed'), bad: t('Absender nicht bestätigt', 'Sender not confirmed'), warn: t('Absender nicht bestätigt', 'Sender not confirmed'), neutral: t('Absender: keine Aussage', 'Sender: no result') }[sum.level];
    head.pill(pill, sum.level);
    const box = el('div', 'mail-verify');
    box.dataset.level = sum.level;
    box.append(el('p', 'mail-verify-main', sum.text));
    const ul = el('ul', 'hint small');
    v.dkim.forEach((x) => ul.append(el('li', '', (x.body_changed ? `DKIM ${x.domain}: ${t('Kopfzeilen gültig, Text verändert', 'headers valid, text changed')}` : `DKIM ${x.domain}: ${label(SIG_RESULTS, x.result)}${x.result === 'pass' ? (x.aligned ? t(', passt zum Absender', ', matches the sender') : t(', passt nicht zum Absender', ', does not match the sender')) : ''}${x.detail ? ` (${x.detail})` : ''}`) + expiredNote(x))));
    if (v.more_signatures) ul.append(el('li', '', t('Weitere Signaturen nicht geprüft', 'Further signatures not checked')));
    ul.append(el('li', '', v.policy ? `DMARC ${v.policy_domain}: p=${v.policy}, ${t('Abgleich', 'alignment')} ${v.alignment}` : `DMARC: ${message(v.policy_error || 'Kein DMARC-Eintrag')}`));
    box.append(ul);
    box.append(el('p', 'hint small', t('Von OSINT-Check selbst geprüft (Signatur und DNS). SPF prüft OSINT-Check nicht selbst; es sagt nur etwas über den technischen Absender (Return-Path), nicht über den sichtbaren.',
      'Verified by OSINT-Check itself (signature and DNS). OSINT-Check does not verify SPF itself; it only says something about the technical sender (Return-Path), not the visible one.')));
    head.body.append(box);
  }

  function renderMail() {
    const card = $('mailCard');
    card.replaceChildren();
    card.hidden = false;
    const m = mail;
    const title = el('h2', 'mail-title');
    title.id = 'mailTitle';
    title.append(el('span', 'item-type', t('Mail', 'Email')), el('span', '', m.subject || t('(ohne Betreff)', '(no subject)')));
    card.append(title);

    // Kopfdaten: Ergebnis der Absenderprüfung bleibt auch eingeklappt sichtbar.
    const head = mailSection(card, 'head', t('Kopfdaten', 'Headers'), true);
    if (m.verify) renderVerify(head, m.verify);
    if (m.auth.found) {
      [['SPF', m.auth.spf], ['DKIM', m.auth.dkim], ['DMARC', m.auth.dmarc], ...(m.auth.compauth ? [['compauth', m.auth.compauth]] : [])].forEach(([name, res]) => {
        head.pill(`${name}: ${authLabel(res)}`, AUTH_OK.has(res) ? 'ok' : AUTH_BAD.has(res) ? 'bad' : 'neutral');
      });
      head.pill(t('laut Mailserver', 'per mail server'), 'neutral');
    } else {
      head.pill(t('keine Absenderprüfung', 'no sender authentication'), 'neutral');
    }
    const dl = el('dl', 'mail-fields');
    mailField(dl, t('Von', 'From'), m.from_address ? `${m.from_name ? m.from_name + ' ' : ''}<${m.from_address}>` : m.from);
    mailField(dl, t('Antwort an', 'Reply-To'), m.reply_to.join(', '));
    mailField(dl, 'Return-Path', m.return_path);
    mailField(dl, t('Datum', 'Date'), m.date);
    mailField(dl, t('Einliefernder Server', 'Delivering server'), m.sender_ip ? `${m.sender_ip} (${m.sender_ip_source})` : '');
    head.body.append(dl);
    // SPF, DKIM und DMARC stehen nur in der Mail. OSINT-Check prüft sie nicht
    // selbst, belastbar sind sie nur, wenn der Header vom eigenen Mailserver stammt.
    if (m.auth.found) {
      head.body.append(el('p', 'hint small', authNote(m.auth)));
      if (m.auth.header) {
        const raw = el('details', 'mail-raw');
        raw.append(el('summary', '', t(`Ausgewerteter Header (${m.auth.source})`, `Evaluated header (${m.auth.source})`)), el('code', '', m.auth.header));
        head.body.append(raw);
      }
    }

    if (m.warnings.length) {
      const warn = m.warnings.filter((w) => w.level === 'warn').length;
      const sec = mailSection(card, 'warnings', `${t('Warnungen', 'Warnings')} (${m.warnings.length})`, true);
      if (warn) sec.pill(`${warn} ${t('kritisch', 'critical')}`, 'bad');
      const ul = el('ul', 'mail-warnings');
      m.warnings.forEach((w) => {
        const li = el('li', '', message(w.text) + (w.detail && !/^\d+$/.test(w.detail) ? `: ${w.detail}` : w.detail ? ` (${w.detail})` : ''));
        li.dataset.level = w.level;
        ul.append(li);
      });
      sec.body.append(ul);
    }

    if (m.links.length) {
      const sec = mailSection(card, 'links', `${t('Links', 'Links')} (${m.links.length})`, m.links.length < COLLAPSE_FROM);
      const count = (f) => m.links.filter(f).length;
      if (count((l) => l.mismatch)) sec.pill(`${count((l) => l.mismatch)} ${t('täuschend', 'deceptive')}`, 'bad');
      const shares = count((l) => l.share);
      if (shares) sec.pill(`${shares} ${shares === 1 ? t('Freigabelink', 'share link') : t('Freigabelinks', 'share links')}`, 'warn');
      if (count((l) => l.personal)) sec.pill(`${count((l) => l.personal)} ${t('mit persönlichen Daten', 'with personal data')}`, 'warn');
      const selected = sec.pill('', 'neutral');
      const showSelected = () => {
        selected.textContent = `${mailUrls.size} ${mailUrls.size === 1 ? t('URL ausgewählt', 'URL selected') : t('URLs ausgewählt', 'URLs selected')}`;
        selected.hidden = !mailUrls.size;
      };
      showSelected();
      sec.body.append(el('p', 'hint small', t('Domains werden automatisch geprüft. Vollständige URLs nur, wenn du sie anhakst.', 'Domains are checked automatically. Full URLs only if you tick them.')));
      const list = el('ul', 'mail-links');
      // Auffällige Links zuerst, damit sie auch bei langen Listen oben stehen.
      const rank = (l) => (l.mismatch ? 0 : l.share ? 1 : l.personal ? 2 : l.internal ? 4 : 3);
      [...m.links].sort((a, b) => rank(a) - rank(b)).forEach((l) => {
        const li = el('li');
        const label = el('label', 'check');
        const box2 = el('input');
        box2.type = 'checkbox';
        box2.checked = mailUrls.has(l.url);
        box2.disabled = l.internal;
        box2.addEventListener('change', () => {
          if (box2.checked && mailUrls.size >= meta.max_indicators) {
            box2.checked = false;
            showError(`Höchstens ${meta.max_indicators} URLs pro Prüfung auswählen.`);
            return;
          }
          if (box2.checked) mailUrls.add(l.url); else mailUrls.delete(l.url);
          more.disabled = !mailUrls.size || busy();
          showSelected();
        });
        label.append(box2, el('span', 'mail-url', l.defanged));
        li.append(label);
        const tags = el('div', 'mail-tags');
        const tag = (text, kind) => { const s2 = el('span', 'pill', text); s2.dataset.kind = kind; tags.append(s2); };
        if (l.mismatch) tag(t('Linktext täuscht', 'Deceptive link text'), 'bad');
        if (l.share) tag(t('Freigabelink: Die URL ist der Zugang zur Datei. Eine Prüfung teilt den Link mit den Diensten.', 'Share link: the URL grants access to the file. Checking it shares the link with the services.'), 'warn');
        if (l.personal) tag(t('Enthält persönliche Daten oder Tokens', 'Contains personal data or tokens'), 'warn');
        if (l.internal) tag(t('Intern', 'Internal'), 'neutral');
        if (l.count > 1) tag(`${l.count}×`, 'neutral');
        tags.append(el('span', 'hint small', originText(l.origin)));
        li.append(tags);
        if (l.text && l.mismatch) li.append(el('p', 'hint small', `${t('Angezeigter Text', 'Displayed text')}: ${l.text}`));
        if (l.trimmed) li.append(el('p', 'hint small', `${t('Im Text folgte direkt', 'Directly followed in the text by')} „${l.trimmed}“ ${t('– als Satzzeichen gewertet, nicht Teil der URL.', '– treated as punctuation, not part of the URL.')}`));
        list.append(li);
      });
      sec.body.append(list);
      const more = el('button', 'btn', t('Ausgewählte URLs zusätzlich prüfen', 'Also check selected URLs'));
      more.type = 'button';
      more.id = 'mailMoreBtn';
      more.disabled = !mailUrls.size || busy();
      more.addEventListener('click', () => { if (busy()) return; showError(''); checkMore(); });
      sec.body.append(more);
    }

    if (m.attachments.length) {
      const sec = mailSection(card, 'attachments', `${t('Anhänge', 'Attachments')} (${m.attachments.length})`, m.attachments.length < COLLAPSE_FROM);
      const risky = m.attachments.filter((a) => a.risky).length;
      if (risky) sec.pill(`${risky} ${t('riskant', 'risky')}`, 'bad');
      const list = el('ul', 'mail-attachments');
      [...m.attachments].sort((a, b) => Number(b.risky || false) - Number(a.risky || false)).forEach((a) => {
        const li = el('li');
        li.append(el('span', 'mail-att-name', a.name), el('span', 'hint small', ` ${formatSize(a.size)} · ${a.type} · SHA-256 ${a.sha256.slice(0, 16)}…`));
        if (a.origin !== 'Mail') li.append(el('span', 'hint small', ` · ${originText(a.origin)}`));
        (a.reasons || []).forEach((r) => { const p2 = el('p', 'mail-risk', message(r)); li.append(p2); });
        if (a.risky) li.dataset.risky = 'true';
        list.append(li);
      });
      sec.body.append(list);
    }

    m.notes.forEach((n) => card.append(el('p', 'notice', message(n))));
  }

  // --- Quellen -----------------------------------------------------------

  let keyBusy = false; // nur eine Key-Änderung zur Zeit
  const keyFeedback = {}; // letzte Rückmeldung je Key, übersteht den Neuaufbau
  const testFeedback = {}; // letzte Rückmeldung je Verbindungstest
  const testsRunning = new Set();

  // Status einer Quelle: Text, Farbe (grün, gelb, rot, grau) immer mit Text.
  const HEALTH = {
    operational: ['Betriebsbereit', 'Operational', 'clean'],
    rate_limited: ['Limit erreicht', 'Rate limited', 'suspicious'],
    auth_failed: ['Anmeldung fehlgeschlagen', 'Authentication failed', 'malicious'],
    connection_failed: ['Verbindung fehlgeschlagen', 'Connection failed', 'malicious'],
    tls_error: ['TLS-Zertifikatsfehler', 'TLS certificate error', 'malicious'],
    dns_failed: ['DNS-Auflösung fehlgeschlagen', 'DNS resolution failed', 'malicious'],
    timeout: ['Zeitüberschreitung', 'Timeout', 'suspicious'],
    service_error: ['Störung beim Dienst', 'Service error', 'suspicious'],
    invalid_response: ['Ungültige Antwort', 'Invalid response', 'malicious'],
    not_configured: ['Nicht konfiguriert', 'Not configured', ''],
    not_tested: ['Nicht getestet', 'Not tested', ''],
    stale: ['Veraltet', 'Stale', 'suspicious'],
    disabled: ['Deaktiviert', 'Disabled', ''],
  };
  const DIAGNOSES = {
    invalid_key: ['Der Dienst lehnt den API-Key ab.', 'The service rejects the API key.'],
    missing_permission: ['Der API-Key hat keine Berechtigung für diese Abfrage.', 'The API key lacks permission for this request.'],
    rate_limit: ['Der Dienst meldet ein erreichtes Abfragelimit.', 'The service reports that its rate limit was reached.'],
    tls_untrusted: ['Das TLS-Zertifikat ist nicht vertrauenswürdig. Die Prüfung bleibt aktiv; im Firmennetz fehlt oft das Stammzertifikat eines TLS-Proxys.', 'The TLS certificate is not trusted. Verification stays on; on company networks the root certificate of a TLS proxy is often missing.'],
    dns: ['Der Name des Dienstes lässt sich nicht auflösen.', 'The service name cannot be resolved.'],
    proxy: ['Der Proxy ist nicht erreichbar oder lehnt die Verbindung ab.', 'The proxy is unreachable or refuses the connection.'],
    timeout: ['Der Dienst hat nicht rechtzeitig geantwortet.', 'The service did not answer in time.'],
    unreachable: ['Der Dienst ist nicht erreichbar.', 'The service is unreachable.'],
    service_error: ['Der Dienst meldet eine Störung.', 'The service reports an error.'],
    malformed: ['Die Antwort war unvollständig oder unerwartet und wurde nicht gewertet.', 'The response was incomplete or unexpected and was not used.'],
  };

  function healthBadge(status) {
    const h = HEALTH[status] || HEALTH.not_tested;
    const b = el('span', 'badge', t(h[0], h[1]));
    if (h[2]) b.dataset.v = h[2];
    return b;
  }

  function when(iso) {
    return iso ? new Date(iso).toLocaleString(language.current) : '';
  }

  // Zeilen mit Diagnose, Zeiten, Kontingent und Testknopf einer Quelle.
  function healthDetails(s, row) {
    const h = s.health || { status: 'not_tested' };
    const lines = [];
    if (h.status === 'stale' && HEALTH[h.last_status]) {
      lines.push(t('Letzter Stand älter als 30 Minuten: ', 'Last status older than 30 minutes: ') + t(...HEALTH[h.last_status].slice(0, 2)));
    }
    if (h.diagnosis && DIAGNOSES[h.diagnosis]) lines.push(t(...DIAGNOSES[h.diagnosis]));
    const times = [];
    if (h.last_request) times.push(t('Letzte Anfrage ', 'Last request ') + when(h.last_request));
    if (h.last_success) times.push(t('letzter Erfolg ', 'last success ') + when(h.last_success));
    else if (h.last_request) times.push(t('seit dem Start kein Erfolg', 'no success since start'));
    if (times.length) lines.push(times.join(', '));
    if (!s.list) {
      const quota = s.limit.per_day
        ? `${s.used_today} ${t('von', 'of')} ${s.limit.per_day} ${t('Anfragen heute genutzt', 'requests used today')}`
        : `${s.used_today} ${t('Anfragen heute', 'requests today')}`;
      lines.push(quota + (s.limit.per_minute ? `, ${t('höchstens', 'at most')} ${s.limit.per_minute}/${t('Minute', 'minute')}` : ''));
    }
    lines.forEach(line => row.append(el('span', 'hint small health-line', line)));
    if (h.registries && h.registries.length) {
      const box = el('details', 'small registries');
      box.append(el('summary', '', `${t('RDAP-Server', 'RDAP servers')} (${h.registries.length})`));
      const list = el('ul');
      h.registries.forEach((r) => {
        const li = el('li');
        li.append(healthBadge(r.status), el('span', '', ' ' + r.name + (r.last_request ? ' · ' + when(r.last_request) : '')));
        list.append(li);
      });
      box.append(list);
      row.append(box);
    }
    const status = el('p', 'key-status');
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');
    // Die Rückmeldung wird als Daten gemerkt und bei jedem Aufbau in der
    // aktuellen Sprache formuliert.
    const feedbackText = (f) => {
      if (f.pending) return t('Verbindung wird getestet …', 'Testing connection …');
      if (f.error) return message(f.error, f.code);
      const st = HEALTH[f.status] || HEALTH.not_tested;
      return f.ok
        ? t('Test erfolgreich: ', 'Test passed: ') + t(st[0], st[1])
        : t('Test fehlgeschlagen: ', 'Test failed: ') + t(st[0], st[1]) + (DIAGNOSES[f.diagnosis] ? ' – ' + t(...DIAGNOSES[f.diagnosis]) : '');
    };
    const show = (f) => {
      testFeedback[s.id] = f;
      status.dataset.kind = f.pending ? 'pending' : (f.ok ? 'ok' : 'error');
      status.textContent = feedbackText(f);
    };
    if (testFeedback[s.id]) show(testFeedback[s.id]);
    if (h.status === 'not_configured') {
      row.append(el('span', 'hint small', t('Ohne API-Key ist kein Verbindungstest möglich.', 'A connection test needs an API key.')));
    } else if (!h.testable) {
      row.append(el('span', 'hint small', t('Für diese Quelle gibt es keinen Verbindungstest.', 'No connection test is available for this source.')));
    } else {
      const actions = el('div', 'copy-row');
      const button = el('button', 'btn ghost small', t('Verbindung testen', 'Test connection'));
      button.type = 'button';
      button.disabled = testsRunning.has(s.id);
      button.setAttribute('aria-describedby', 'testHint-' + s.id);
      const hint = el('span', 'hint small', s.list
        ? t('Lädt die Liste sofort neu.', 'Reloads the list right away.')
        : t('Sendet eine Anfrage mit einem festen Testwert, nie mit deinen Werten. Sie zählt gegen das Kontingent des Dienstes.', 'Sends one request with a fixed test value, never with your values. It counts against the service quota.'));
      hint.id = 'testHint-' + s.id;
      button.addEventListener('click', async () => {
        if (testsRunning.has(s.id)) return;
        testsRunning.add(s.id);
        button.disabled = true;
        show({ pending: true });
        try {
          const res = await api(`sources/${encodeURIComponent(s.id)}/test`, 'POST');
          testFeedback[s.id] = { ok: res.ok, status: res.health && res.health.status, diagnosis: res.diagnosis };
        } catch (error) {
          if (error.status === 401) { location.reload(); return; }
          testFeedback[s.id] = { error: error.message, code: error.code };
        } finally {
          testsRunning.delete(s.id);
        }
        try {
          meta = await api('meta');
          applyMeta();
        } catch (_) { /* Anzeige bleibt beim letzten Stand */ }
        renderSources();
      });
      actions.append(button, hint);
      row.append(actions);
    }
    row.append(status);
  }

  function renderSources() {
    const box = $('sourcesList');
    box.replaceChildren();
    const shown = new Set();
    meta.sources.forEach((s) => {
      if (s.list) return; // eigene Listen stehen unten in einem eigenen Bereich
      const row = el('div', 'source-row');
      const top = el('div', 'source-top');
      top.append(el('span', 'source-name', sourceName(s.name)));
      top.append(healthBadge(s.health && s.health.status));
      row.append(top);
      row.append(el('span', 'hint small', message(s.license)));
      healthDetails(s, row);
      if (s.signup && isSafeLink(s.signup)) {
        const a = el('a', 'small', s.key_name ? t('API-Key holen', 'Get API key') : 'Website');
        a.href = s.signup; a.target = '_blank'; a.rel = 'noopener noreferrer';
        row.append(a);
      }
      if (meta.editable && s.key_name && !shown.has(s.key_name)) {
        shown.add(s.key_name);
        const names = meta.sources.filter(src => src.key_name === s.key_name).map(src => sourceName(src.name)).join(', ');
        const form = el('form');
        form.noValidate = true; // eigene Prüfung, damit die Meldung am Formular erscheint
        const input = el('input');
        input.type = 'password';
        input.maxLength = 4096;
        input.autocomplete = 'off';
        const statusId = 'keyStatus-' + s.key_name;
        input.setAttribute('aria-describedby', statusId);
        const caption = el('label', '', t('Neuer API-Key für ', 'New API key for ') + names);
        caption.append(input);
        const save = el('button', 'btn', t('Testen und speichern', 'Test and save'));
        form.append(caption, save);
        // Rückmeldung direkt am Formular. Sie steht in keyFeedback, damit sie
        // nach dem Neuaufbau der Liste wieder erscheint.
        const status = el('p', 'key-status');
        status.id = statusId;
        status.setAttribute('role', 'status');
        status.setAttribute('aria-live', 'polite');
        const show = (kind, text) => {
          keyFeedback[s.key_name] = { kind, text };
          status.dataset.kind = kind;
          status.textContent = text;
          input.setAttribute('aria-invalid', kind === 'error' ? 'true' : 'false');
        };
        const last = keyFeedback[s.key_name];
        if (last) show(last.kind, last.text);
        const send = async (body, done) => {
          if (keyBusy) return;
          keyBusy = true;
          box.querySelectorAll('button').forEach(b => { b.disabled = true; });
          show('pending', body.remove ? t('Web-Key wird entfernt …', 'Removing web key …') : t('Key wird beim Dienst getestet …', 'Testing key with the service …'));
          try {
            await api('key', 'PUT', { name: s.key_name, ...body });
            input.value = '';
            keyFeedback[s.key_name] = { kind: 'ok', text: names + done };
            meta = await api('meta');
            applyMeta();
            renderSources();
          } catch (error) {
            if (error.status === 401) { location.reload(); return; }
            show('error', names + ': ' + message(error.message, error.code));
            input.focus();
          } finally {
            keyBusy = false;
            box.querySelectorAll('button').forEach(b => { b.disabled = false; });
          }
        };
        form.addEventListener('submit', event => {
          event.preventDefault();
          const value = input.value.trim();
          if (!value) {
            show('error', t('Bitte einen API-Key eingeben. Der gespeicherte Key bleibt unverändert.', 'Enter an API key. The saved key stays unchanged.'));
            input.focus();
            return;
          }
          send({ value }, t(': geprüft und gespeichert', ': tested and saved'));
        });
        input.addEventListener('input', () => {
          if (status.dataset.kind === 'error') { delete keyFeedback[s.key_name]; status.textContent = ''; status.dataset.kind = ''; input.setAttribute('aria-invalid', 'false'); }
        });
        row.append(form);
        if ((meta.web_keys || []).includes(s.key_name)) {
          const remove = el('button', 'btn ghost small', t('Web-Key entfernen', 'Remove web key'));
          remove.type = 'button';
          remove.title = t('Danach gilt wieder der Key aus der .env, falls vorhanden', 'The key from .env applies again, if set');
          remove.addEventListener('click', () => {
            if (confirm(t('Web-Key für ', 'Remove web key for ') + names + '?')) send({ remove: true }, t(': Web-Key entfernt', ': web key removed'));
          });
          row.append(remove);
        }
        row.append(status);
      }
      box.append(row);
    });
    (meta.disabled_sources || []).forEach((s) => {
      const row = el('div', 'source-row');
      const top = el('div', 'source-top');
      top.append(el('span', 'source-name', sourceName(s.name)), healthBadge('disabled'));
      row.append(top, el('span', 'hint small', t('In der config.json unter disabled_sources abgeschaltet.', 'Turned off in config.json under disabled_sources.')));
      box.append(row);
    });
    renderLists(box);
  }

  // --- Eigene Listen -----------------------------------------------------

  let listBusy = false;
  let listFeedback = null; // letzte Rückmeldung zu Listen, übersteht den Neuaufbau

  function showListStatus(kind, text) {
    listFeedback = text ? { kind, text } : null;
    const status = $('listStatus');
    if (!status) return;
    status.dataset.kind = kind;
    status.textContent = text;
  }

  const LIST_VERDICTS = [
    ['malicious', 'Blockliste (bösartig)', 'Blocklist (malicious)'],
    ['suspicious', 'Verdächtig', 'Suspicious'],
    ['clean', 'Ausnahmeliste (sauber)', 'Allowlist (clean)'],
  ];

  function renderLists(box) {
    const lists = meta.sources.filter(s => s.list);
    const section = el('div', 'list-section');
    section.append(el('h3', '', t('Eigene Listen', 'Own lists')));
    section.append(el('p', 'hint small', t('Textdateien von einem Webserver im Firmennetz, ein Wert pro Zeile (URL, IP, Netz, Domain oder Hash). Sie prüfen auch interne Werte. Listen mit gleicher Gruppe zählen in der Bewertung als eine Quelle.', 'Text files from a web server in the company network, one value per line (URL, IP, network, domain or hash). They also check internal values. Lists in the same group count as one source in the assessment.')));
    lists.forEach((s) => {
      const st = s.list;
      const row = el('div', 'source-row');
      const top = el('div', 'source-top');
      top.append(el('span', 'source-name', s.name));
      top.append(healthBadge(s.health && s.health.status));
      row.append(top);
      row.append(el('span', 'hint small list-url', st.url));
      const info = [t('Gruppe ', 'Group ') + st.group, label3(st.verdict), t(`alle ${st.refresh_minutes} Min.`, `every ${st.refresh_minutes} min`)];
      if (st.fetched) info.push(`${st.entries} ${t('Einträge', 'entries')}, ${t('Stand', 'updated')} ${new Date(st.fetched).toLocaleString(language.current)}`);
      else info.push(t('noch nicht geladen', 'not loaded yet'));
      row.append(el('span', 'hint small', info.join(' · ')));
      if (st.error) row.append(el('span', 'small list-error', message(st.error)));
      healthDetails(s, row);
      if (meta.editable && s.web_list) {
        const actions = el('div', 'copy-row');
        const edit = el('button', 'btn ghost small', t('Bearbeiten', 'Edit'));
        edit.type = 'button';
        edit.addEventListener('click', () => openListForm(section, s));
        const remove = el('button', 'btn ghost small', t('Entfernen', 'Remove'));
        remove.type = 'button';
        remove.addEventListener('click', async () => {
          if (!confirm(t('Liste entfernen: ', 'Remove list: ') + s.name + '?')) return;
          await listRequest(`lists/${encodeURIComponent(s.id.replace(/^liste-/, ''))}`, 'DELETE', undefined, s.name + t(': entfernt', ': removed'));
        });
        actions.append(edit, remove);
        row.append(actions);
      } else if (!s.web_list) {
        row.append(el('span', 'hint small', t('Aus der config.json, nur dort änderbar', 'From config.json, can only be changed there')));
      }
      section.append(row);
    });
    if (meta.editable) {
      const add = el('button', 'btn', t('Liste hinzufügen', 'Add list'));
      add.type = 'button';
      add.addEventListener('click', () => openListForm(section, null));
      section.append(add);
    }
    const status = el('p', 'key-status');
    status.id = 'listStatus';
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');
    if (listFeedback) { status.dataset.kind = listFeedback.kind; status.textContent = listFeedback.text; }
    section.append(status);
    box.append(section);
  }

  function label3(verdict) {
    const v = LIST_VERDICTS.find(x => x[0] === verdict) || LIST_VERDICTS[0];
    return t(v[1], v[2]);
  }

  function field(caption, input, wide) {
    const l = el('label', wide ? 'wide' : '', caption);
    l.append(input);
    return l;
  }

  function openListForm(section, s) {
    section.querySelector('.list-form')?.remove();
    const st = s ? s.list : null;
    const groups = [...new Set(meta.sources.filter(x => x.list).map(x => x.list.group))];
    const form = el('form', 'list-form');
    const name = el('input'); name.type = 'text'; name.required = true; name.maxLength = 60;
    name.value = s ? s.name : '';
    name.placeholder = t('z. B. MISP Hashwerte', 'e.g. MISP hashes');
    const url = el('input'); url.type = 'url'; url.required = true; url.maxLength = 2048;
    url.value = st ? st.url : '';
    url.placeholder = 'http://10.0.0.20/blockliste/Hashwerte.txt';
    const group = el('input'); group.type = 'text'; group.maxLength = 40;
    group.value = st ? st.group : (groups[0] || '');
    group.placeholder = 'misp';
    const dl = el('datalist'); dl.id = 'listGroups';
    groups.forEach(g => { const o = el('option'); o.value = g; dl.append(o); });
    group.setAttribute('list', 'listGroups');
    const verdict = el('select');
    LIST_VERDICTS.forEach(([v]) => { const o = el('option', '', label3(v)); o.value = v; verdict.append(o); });
    verdict.value = st ? st.verdict : 'malicious';
    const refresh = el('input'); refresh.type = 'number'; refresh.min = 1; refresh.max = 1440; refresh.required = true;
    refresh.value = st ? st.refresh_minutes : 15;
    form.append(
      field(t('Name', 'Name'), name),
      field(t('Gruppe', 'Group'), group),
      field(t('Adresse der Textdatei', 'Address of the text file'), url, true),
      field(t('Einstufung bei Treffer', 'Assessment on match'), verdict),
      field(t('Neu laden alle (Minuten)', 'Reload every (minutes)'), refresh),
      dl,
    );
    const buttons = el('div', 'copy-row wide');
    const save = el('button', 'btn primary', t('Laden und speichern', 'Load and save'));
    const cancel = el('button', 'btn ghost', t('Abbrechen', 'Cancel'));
    cancel.type = 'button';
    cancel.addEventListener('click', () => form.remove());
    buttons.append(save, cancel);
    form.append(buttons);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const body = { id: s ? s.id.replace(/^liste-/, '') : '', name: name.value, url: url.value, group: group.value, verdict: verdict.value, refresh_minutes: Number(refresh.value) };
      await listRequest('lists', 'PUT', body, null);
    });
    section.insertBefore(form, $('listStatus'));
    showListStatus('', '');
    name.focus();
  }

  async function listRequest(path, method, body, done) {
    if (listBusy) return;
    listBusy = true;
    const box = $('sourcesList');
    box.querySelectorAll('button').forEach(b => { b.disabled = true; });
    showListStatus('pending', body ? t('Liste wird geladen und geprüft …', 'Loading and checking the list …') : '');
    try {
      const res = await api(path, method, body);
      listFeedback = { kind: 'ok', text: done || `${body.name}: ${t('gespeichert', 'saved')}, ${res.entries} ${res.entries === 1 ? t('Eintrag erkannt', 'entry recognized') : t('Einträge erkannt', 'entries recognized')}` };
      meta = await api('meta');
      applyMeta();
      renderSources();
    } catch (error) {
      if (error.status === 401) { location.reload(); return; }
      showListStatus('error', message(error.message, error.code));
    } finally {
      listBusy = false;
      box.querySelectorAll('button').forEach(b => { b.disabled = false; });
    }
  }

  // --- Export ------------------------------------------------------------

  // Tabellenprogramme führen Zellen mit diesen Zeichen als Formel aus.
  function csvCell(v) {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  // --- Fallstatus für alle Exporte --------------------------------------

  // selectionOf: Wie kam der Wert in die Prüfung? Eingabe, automatisch aus
  // der Mail, von Hand gewählt oder wegen des Limits zurückgestellt.
  function selectionOf(value) {
    if (!mail) return 'input';
    if (mailUrls.has(value)) return 'selected';
    if (mailDeferred.some((v) => v.value === value)) return 'deferred';
    return 'automatic';
  }
  const SELECTIONS = { input: ['Eingabe', 'Input'], automatic: ['automatisch', 'automatic'], selected: ['gewählt', 'selected'], deferred: ['zurückgestellt (Limit)', 'deferred (limit)'] };

  // caseStatus fasst zusammen, wie vollständig der exportierte Fall ist.
  function caseStatus() {
    const items = job ? job.items : [];
    const open = items.filter((it) => it.results.some((r) => r.status === 'pending' || r.status === 'waiting')).length;
    const failed = items.filter((it) => it.results.some((r) => ['error', 'limit', 'skipped'].includes(r.status))).length;
    const state = !job ? (mail ? 'analysis_only' : 'none') : !job.finished ? 'running' : job.cancelled ? 'cancelled'
      : (mailDeferred.length || job.truncated || job.unknown.length || failed) ? 'incomplete' : 'complete';
    return {
      exported_at: new Date().toISOString(),
      case_started: caseStarted ? caseStarted.toISOString() : null,
      version: (meta && meta.version) || '',
      state,
      checked: items.length,
      open_lookups: open,
      values_with_errors: failed,
      selected_urls: [...mailUrls],
      deferred: mailDeferred.map((v) => ({ value: v.value, type: v.type, origin: v.origin })),
      unknown: job ? job.unknown : [],
      truncated: job ? job.truncated : 0,
      jobs: job ? job.jobs : [],
    };
  }
  const CASE_STATES = {
    complete: ['vollständig', 'complete'], incomplete: ['unvollständig', 'incomplete'], cancelled: ['abgebrochen', 'cancelled'],
    running: ['läuft noch', 'still running'], analysis_only: ['nur Mailanalyse, keine Prüfung', 'email analysis only, no check'], none: ['leer', 'empty'],
  };

  function exportCSV() {
    const st = caseStatus();
    const lines = [[t('Typ', 'Type'), t('Wert (entschärft)', 'Defanged value'), t('Datei / Herkunft', 'File / origin'), t('Auswahl', 'Selection'), t('Einstufung', 'Assessment'), t('Konfidenz', 'Confidence'), t('Empfehlung', 'Recommendation'), t('Quelle', 'Source'), 'Status', t('Quellen-Ergebnis', 'Source verdict'), t('Zusammenfassung', 'Summary'), t('Bericht', 'Report')]];
    (job ? job.items : []).forEach((it) => {
      const a = it.assessment;
      const base = [it.indicator.type, it.indicator.defanged, fileLabel(it) || originText(mailOrigins.get(it.indicator.value)), label(SELECTIONS, selectionOf(it.indicator.value)), label(LEVELS, a.level), message(a.confidence) || '', message(a.action, a.action_code)];
      if (!it.results.length) lines.push([...base, '', '', '', '', '']);
      it.results.forEach((r) => lines.push([...base, sourceName(r.name), label(STATES, r.status) || 'OK', label(VERDICTS, r.verdict) || '', message(r.summary || r.error) || '', r.link || '']));
    });
    // Nicht geprüfte Werte als eigene Zeilen, damit nichts still fehlt
    const notChecked = t('Nicht geprüft', 'Unchecked');
    mailDeferred.forEach((v) => lines.push([v.type, v.defanged, originText(v.origin), label(SELECTIONS, 'deferred'), notChecked, '', '', '', '', '', t('über dem Limit', 'above the limit'), '']));
    st.unknown.forEach((v) => lines.push(['', v, '', label(SELECTIONS, 'input'), notChecked, '', '', '', '', '', t('nicht erkannt', 'not recognized'), '']));
    lines.push([], [t('Stand', 'State'), label(CASE_STATES, st.state), t('Exportiert', 'Exported'), st.exported_at, 'Version', st.version]);
    return '﻿' + lines.map((l) => l.map(csvCell).join(';')).join('\r\n');
  }

  // --- Markdown: fremde Texte (Betreff, Absender, Dateinamen, Listennamen,
  // Antworten der Dienste) dürfen keine Bilder, Links oder HTML erzeugen.

  // mdClean macht eine Zeile aus dem Text und entfernt Steuerzeichen.
  const mdClean = (v) => String(v ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').trim();

  // mdCode setzt Text in eine Codespanne. Der Zaun ist länger als die längste
  // Folge von Backticks im Text, so kann der Text die Spanne nicht beenden.
  // Nur außerhalb von Tabellen verwenden, in Zellen gilt mdText.
  function mdCode(v) {
    const text = mdClean(v);
    if (!text) return '–';
    const longest = Math.max(0, ...(text.match(/`+/g) || []).map((x) => x.length));
    const fence = '`'.repeat(longest + 1);
    const pad = /^`|`$/.test(text) || (/^ .* $/.test(text)) ? ' ' : '';
    return fence + pad + text + pad + fence;
  }

  // mdText maskiert Fließtext: alle Markdown-Zeichen per Backslash, dazu
  // werden Adressen entschärft, damit keine automatischen Links entstehen.
  function mdText(v) {
    return mdClean(v)
      .replace(/\b(https?|ftp)(:\/\/)/gi, '$1[:]//')
      .replace(/\bwww\./gi, 'www[.]')
      .replace(/@/g, '[@]')
      .replace(/[\\`*_{}[\]()<>#+\-.!|~&]/g, '\\$&');
  }

  function exportMD() {
    const st = caseStatus();
    const out = [`# OSINT-Check ${t('Bericht', 'report')}`, '',
      `- **${t('Erstellt', 'Created')}:** ${mdText(new Date().toLocaleString(language.current))}${st.version ? ` · OSINT-Check ${mdText(st.version)}` : ''}`,
      `- **${t('Stand', 'State')}:** ${mdText(label(CASE_STATES, st.state))} · ${st.checked} ${t('Werte geprüft', 'indicators checked')}${st.open_lookups ? ` · ${st.open_lookups} ${t('mit offenen Abfragen', 'with open lookups')}` : ''}${st.values_with_errors ? ` · ${st.values_with_errors} ${t('mit Fehlern oder Limit', 'with errors or quota limits')}` : ''}`];
    if (st.selected_urls.length) out.push(`- **${t('Von Hand gewählte URLs', 'Manually selected URLs')}:** ${st.selected_urls.length}`);
    if (st.deferred.length) {
      out.push(`- **${t('Nicht geprüft (über dem Limit)', 'Not checked (above the limit)')}:** ${st.deferred.length}`);
      mailDeferred.forEach((v) => out.push(`  - ${mdCode(v.defanged)} (${mdText(originText(v.origin))})`));
    }
    if (st.unknown.length) out.push(`- **${t('Nicht erkannt', 'Not recognized')}:** ${st.unknown.map(mdCode).join(', ')}`);
    out.push('');
    if (mail) out.push(...mailMD());
    (job ? job.items : []).forEach((it) => {
      const a = it.assessment;
      const name = fileLabel(it) || originText(mailOrigins.get(it.indicator.value));
      out.push(`## ${mdCode(it.indicator.defanged)}`, '',
        ...(name ? [`- **${t('Datei / Herkunft', 'File / origin')}:** ${mdCode(name)}`] : []),
        `- **${t('Auswahl', 'Selection')}:** ${mdText(label(SELECTIONS, selectionOf(it.indicator.value)))}`,
        `- **${t('Typ', 'Type')}:** ${mdText(TYPES[it.indicator.type])}`,
        `- **${t('Einstufung', 'Assessment')}:** ${mdText(label(LEVELS, a.level))}${a.confidence ? ` (${t('Konfidenz', 'confidence')} ${mdText(message(a.confidence))})` : ''}`,
        `- **${t('Empfehlung', 'Recommendation')}:** ${mdText(message(a.action, a.action_code))}`);
      a.reasons.forEach((r) => out.push(`- ${mdText(reasonText(r, it))}`));
      if (it.results.length) {
        out.push('', t('| Quelle | Ergebnis | Details |', '| Source | Result | Details |'), '|---|---|---|');
        it.results.forEach((r) => out.push(`| ${mdText(sourceName(r.name))} | ${mdText(label(VERDICTS, r.verdict) || label(STATES, r.status))} | ${mdText(message(r.summary || r.error))} |`));
      }
      out.push('');
    });
    return out.join('\n');
  }

  function mailMD() {
    const m = mail;
    const out = [`## ${t('Mail', 'Email')}: ${mdCode(m.subject)}`, '',
      `- **${t('Von', 'From')}:** ${mdCode(m.from)}`];
    if (m.reply_to.length) out.push(`- **${t('Antwort an', 'Reply-To')}:** ${mdCode(m.reply_to.join(', '))}`);
    if (m.return_path) out.push(`- **Return-Path:** ${mdCode(m.return_path)}`);
    if (m.date) out.push(`- **${t('Datum', 'Date')}:** ${mdCode(m.date)}`);
    if (m.sender_ip) out.push(`- **${t('Einliefernder Server', 'Delivering server')}:** ${mdCode(m.sender_ip)} (${mdText(m.sender_ip_source)})`);
    out.push(`- **SPF / DKIM / DMARC:** ${m.auth.found ? [m.auth.spf, m.auth.dkim, m.auth.dmarc].map((x) => mdText(authLabel(x))).join(' / ') : t('keine Angaben', 'not present')}${m.auth.compauth ? ` · compauth: ${mdText(m.auth.compauth)}` : ''}`);
    if (m.auth.found) out.push(`- ${mdText(authNote({ ...m.auth, authserv_id: '' }))}${m.auth.authserv_id ? ` authserv-id: ${mdCode(m.auth.authserv_id)}` : ''}`);
    if (m.verify) {
      out.push(`- **${t('Eigene Prüfung (DKIM/DMARC)', 'Own check (DKIM/DMARC)')}:** ${mdText(verifySummary(m.verify).text)}`);
      m.verify.dkim.forEach((x) => out.push(`  - DKIM ${mdCode(x.domain)}: ${mdText(label(SIG_RESULTS, x.result))}${x.result === 'pass' ? mdText(x.aligned ? t(', passt zum Absender', ', matches the sender') : t(', passt nicht zum Absender', ', does not match the sender')) : ''}${mdText(expiredNote(x))}`));
      if (m.verify.policy) out.push(`  - DMARC ${mdCode(m.verify.policy_domain)}: p=${mdText(m.verify.policy)}`);
    }
    m.warnings.forEach((w) => out.push(`- ${w.level === 'warn' ? '⚠ ' : ''}${mdText(message(w.text))}${w.detail ? ` ${mdCode(w.detail)}` : ''}`));
    if (m.notes && m.notes.length) m.notes.forEach((n) => out.push(`- ${t('Hinweis', 'Note')}: ${mdText(message(n))}`));
    if (m.attachments.length) {
      out.push('', `### ${t('Anhänge', 'Attachments')}`, '');
      m.attachments.forEach((a) => out.push(`- ${mdCode(a.name)} · ${mdText(formatSize(a.size))} · ${mdCode(a.sha256)}${a.risky ? ` · ⚠ ${mdText((a.reasons || []).map(message).join('; '))}` : ''}`));
    }
    if (m.links.length) {
      out.push('', `### ${t('Links', 'Links')}`, '');
      m.links.forEach((l) => out.push(`- ${mdCode(l.defanged)}${l.mismatch ? ` · ⚠ ${t('Linktext täuscht', 'deceptive link text')}: ${mdCode(l.text)}` : ''}${l.share ? ` · ${t('Freigabelink', 'share link')}` : ''}${l.trimmed ? ` · ${t('danach im Text', 'followed in the text by')} ${mdCode(l.trimmed)}` : ''}`));
    }
    out.push('', `## ${t('Geprüfte Werte', 'Checked indicators')}`, '');
    return out;
  }

  // --- Druckansicht / PDF ------------------------------------------------
  // Der Bericht wird nur mit textContent gebaut, lädt nichts von außen, enthält
  // keine Links und wird nach dem Drucken wieder entfernt. Werte sind
  // entschärft; Query-Werte und E-Mail-Adressen sind gekürzt. Hashes, IPs,
  // Domains und Pfade bleiben vollständig.

  // defangText entschärft Adressen in freiem Text (Antworten der Dienste).
  const defangText = (v) => String(v ?? '')
    .replace(/\bhttp(s?):\/\//gi, 'hxxp$1://').replace(/\bftp:\/\//gi, 'fxp://').replace(/\bwww\./gi, 'www[.]');

  // maskQuery ersetzt Werte in Query und Fragment von (entschärften) URLs.
  const maskQuery = (v) => v.replace(/((?:hxxps?|https?|fxp|ftp):\/\/[^\s?#]*)(\?[^\s#]*)?(#\S*)?/gi, (m, base, q, frag) =>
    base + (q ? '?' + q.slice(1).split('&').map((part) => {
      const i = part.indexOf('=');
      return i > 0 ? part.slice(0, i) + '=…' : '…';
    }).join('&') : '') + (frag ? '#…' : ''));

  // maskEmail kürzt den lokalen Teil von E-Mail-Adressen auf ein Zeichen.
  const maskEmail = (v) => v.replace(/([^\s<>"'(),;:[\]@]+)(?:@|\[@\])((?:[\p{L}\p{N}-]+(?:\.|\[\.\]))+[\p{L}\p{N}-]+)/gu,
    (m, local, domain) => local.slice(0, 1) + '…[@]' + domain);

  const safe = (v) => maskEmail(maskQuery(defangText(mdClean(v))));
  const utc = (d) => (d ? new Date(d) : new Date()).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';

  function printLabel(level, text) {
    const n = el('span', 'p-label', text);
    n.dataset.level = level;
    return n;
  }

  function printReport() {
    if (!job && !mail) return;
    $('printReport')?.remove();
    const st = caseStatus();
    const items = job ? job.items : [];
    const root = el('div', 'print-report');
    root.id = 'printReport';
    const add = (parent, tag, cls, text) => { const n = el(tag, cls, text); parent.append(n); return n; };
    const kv = (parent, k, v) => {
      const row = add(parent, 'div', 'p-kv');
      add(row, 'span', 'p-k', k);
      add(row, 'span', 'p-v', v);
      return row;
    };

    // Kopf
    const head = add(root, 'header', 'p-head');
    const logo = add(head, 'img', 'p-logo');
    logo.src = 'logo.svg';
    logo.alt = '';
    const title = add(head, 'div', 'p-title');
    add(title, 'div', 'p-brand', 'OSINT-Check');
    add(title, 'h1', '', 'Threat Intelligence Report');
    const highest = LEVEL_ORDER.find((l) => items.some((it) => it.assessment.level === l));
    const facts = add(root, 'div', 'p-facts');
    kv(facts, t('Erstellt', 'Created'), utc());
    if (st.version) kv(facts, 'Version', 'OSINT-Check ' + st.version);
    kv(facts, t('Fallstand', 'Case state'), label(CASE_STATES, st.state));
    if (highest) {
      const row = kv(facts, t('Höchste Einstufung', 'Highest assessment'), '');
      row.lastChild.append(printLabel(highest, label(LEVELS, highest)));
    }

    // Zusammenfassung
    add(root, 'h2', '', t('Zusammenfassung', 'Executive summary'));
    const sum = add(root, 'div', 'p-summary');
    const count = (k, n) => { const c = add(sum, 'div', 'p-count'); add(c, 'span', 'p-n', String(n)); add(c, 'span', '', k); };
    count(t('Werte geprüft', 'Indicators checked'), st.checked);
    LEVEL_ORDER.forEach((l) => {
      const n = items.filter((it) => it.assessment.level === l).length;
      if (n) count(label(LEVELS, l), n);
    });
    if (st.open_lookups) count(t('mit offenen Abfragen', 'with open lookups'), st.open_lookups);
    if (st.values_with_errors) count(t('mit Fehlern oder Limit', 'with errors or rate limits'), st.values_with_errors);
    if (st.deferred.length) count(t('nicht geprüft (über dem Limit)', 'not checked (above the limit)'), st.deferred.length);
    if (st.unknown.length) count(t('nicht erkannt', 'not recognized'), st.unknown.length);
    if (st.truncated) count(t('über der Höchstzahl', 'above the maximum'), st.truncated);
    if (['incomplete', 'cancelled', 'running'].includes(st.state)) add(root, 'p', 'p-note', t('Der Fall ist nicht vollständig geprüft. Fehlende Ergebnisse sind kein Hinweis auf Sicherheit.', 'The case was not fully checked. Missing results do not indicate safety.'));

    // Mailanalyse, nur wenn eine Mail analysiert wurde. Kein Mailtext.
    if (mail) printMail(root, add, kv);

    // Einzelergebnisse
    add(root, 'h2', '', t('Einzelergebnisse', 'Detailed findings'));
    if (!items.length) add(root, 'p', 'p-note', t('Es wurden keine Werte geprüft.', 'No indicators were checked.'));
    items.forEach((it, i) => {
      const a = it.assessment;
      const box = add(root, 'section', 'p-finding');
      const top = add(box, 'div', 'p-finding-head');
      add(top, 'span', 'p-num', `${i + 1}.`);
      top.append(printLabel(a.level, label(LEVELS, a.level) + (a.confidence ? ` · ${message(a.confidence)}` : '')));
      add(box, 'div', 'p-value', safe(it.indicator.defanged));
      const facts2 = add(box, 'div', 'p-facts');
      kv(facts2, t('Typ', 'Type'), TYPES[it.indicator.type] || it.indicator.type);
      const origin = fileLabel(it) || originText(mailOrigins.get(it.indicator.value));
      if (origin) kv(facts2, t('Herkunft', 'Origin'), safe(origin));
      kv(facts2, t('Auswahl', 'Selection'), label(SELECTIONS, selectionOf(it.indicator.value)));
      kv(facts2, t('Empfehlung', 'Recommendation'), message(a.action, a.action_code));
      kv(facts2, t('Quellen', 'Sources'), `${a.answered} ${t('von', 'of')} ${a.total} ${t('geantwortet', 'responded')}, ${a.groups || 0} ${t('unabhängige Gruppen mit Befund', 'independent groups with findings')}${a.conflicts ? `, ${a.conflicts} ${t('widersprechend', 'conflicting')}` : ''}`);
      if (a.reasons.length) {
        const ul = add(box, 'ul', 'p-reasons');
        a.reasons.forEach((r) => add(ul, 'li', '', safe(reasonText(r, it))));
      }
      if (it.results.length) {
        const table = add(box, 'table', 'p-table');
        const hr = add(add(table, 'thead'), 'tr');
        [t('Quelle', 'Source'), t('Ergebnis', 'Result'), t('Details', 'Details'), t('Stand', 'As of')].forEach((h) => add(hr, 'th', '', h));
        const body = add(table, 'tbody');
        it.results.forEach((r) => {
          const tr = add(body, 'tr');
          add(tr, 'td', '', sourceName(r.name));
          const res = add(tr, 'td');
          if (r.status === 'ok' && r.verdict) res.append(printLabel(r.verdict, label(VERDICTS, r.verdict)));
          else res.append(printLabel(r.status === 'ok' ? 'info' : 'failed', label(STATES, r.status) || 'OK'));
          add(tr, 'td', 'p-wrap', safe(message(r.summary || r.error)));
          add(tr, 'td', '', r.checked_at ? utc(r.checked_at) + (r.cached ? t(' (Zwischenspeicher)', ' (cached)') : '') : '–');
        });
      }
    });
    if (st.deferred.length || st.unknown.length) {
      add(root, 'h2', '', t('Nicht geprüfte Werte', 'Unchecked values'));
      const ul = add(root, 'ul', 'p-reasons');
      mailDeferred.forEach((v) => add(ul, 'li', 'p-wrap', `${safe(v.defanged)} · ${safe(originText(v.origin))} · ${t('über dem Limit', 'above the limit')}`));
      st.unknown.forEach((v) => add(ul, 'li', 'p-wrap', `${safe(v)} · ${t('nicht erkannt', 'not recognized')}`));
    }

    // Hinweis
    add(root, 'h2', '', t('Hinweis', 'Disclaimer'));
    add(root, 'p', 'p-note', t(
      'Automatisch erstellt aus den Antworten öffentlicher Threat-Intelligence-Quellen zum genannten Zeitpunkt. Kein Befund bedeutet nicht, dass ein Wert sicher ist. Einstufungen vor Maßnahmen manuell prüfen. Alle Werte sind entschärft; Query-Werte und E-Mail-Adressen sind gekürzt.',
      'Generated automatically from the answers of public threat intelligence sources at the time shown. No finding does not mean that a value is safe. Review assessments manually before taking action. All values are defanged; query values and email addresses are shortened.'));

    document.body.append(root);
    document.body.classList.add('printing');
    const oldTitle = document.title;
    document.title = 'osint-check-report-' + new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
    const cleanup = () => {
      document.body.classList.remove('printing');
      root.remove();
      document.title = oldTitle;
    };
    window.addEventListener('afterprint', cleanup, { once: true });
    // Erst drucken, wenn das Logo da ist; ein fehlendes Logo hält nichts auf.
    (logo.decode ? logo.decode() : Promise.resolve()).catch(() => {}).then(() => window.print());
  }

  function printMail(root, add, kv) {
    const m = mail;
    add(root, 'h2', '', t('Mailanalyse', 'Email analysis'));
    const facts = add(root, 'div', 'p-facts');
    kv(facts, t('Betreff', 'Subject'), safe(m.subject) || '–');
    kv(facts, t('Von', 'From'), safe(m.from) || '–');
    if (m.reply_to.length) kv(facts, t('Antwort an', 'Reply-To'), safe(m.reply_to.join(', ')));
    if (m.return_path) kv(facts, 'Return-Path', safe(m.return_path));
    if (m.date) kv(facts, t('Datum', 'Date'), safe(m.date));
    if (m.sender_ip) kv(facts, t('Einliefernder Server', 'Delivering server'), `${m.sender_ip} (${safe(m.sender_ip_source)})`);

    add(root, 'h3', '', t('Laut empfangendem Mailserver (übernommen)', 'According to the receiving mail server (taken over)'));
    const auth = add(root, 'div', 'p-facts');
    if (m.auth.found) {
      kv(auth, 'SPF / DKIM / DMARC', [m.auth.spf, m.auth.dkim, m.auth.dmarc].map(authLabel).join(' / ') + (m.auth.compauth ? ` · compauth: ${m.auth.compauth}` : ''));
      add(root, 'p', 'p-note', safe(authNote(m.auth)));
    } else {
      kv(auth, 'SPF / DKIM / DMARC', t('keine Angaben in der Mail', 'not present in the email'));
    }
    if (m.verify) {
      add(root, 'h3', '', t('Eigene Prüfung von OSINT-Check (DKIM/DMARC)', 'Own check by OSINT-Check (DKIM/DMARC)'));
      const v = verifySummary(m.verify);
      const p = add(root, 'p', 'p-verify');
      const vl = { ok: ['Bestätigt', 'Confirmed', 'clean'], bad: ['Nicht bestätigt', 'Not confirmed', 'malicious'], warn: ['Nicht bestätigt', 'Not confirmed', 'suspicious'] }[v.level] || ['Keine Aussage', 'No result', 'info'];
      p.append(printLabel(vl[2], t(vl[0], vl[1])));
      add(p, 'span', '', ' ' + safe(v.text));
      const ul = add(root, 'ul', 'p-reasons');
      m.verify.dkim.forEach((x) => add(ul, 'li', '', `DKIM ${safe(x.domain)}: ${label(SIG_RESULTS, x.result)}${x.body_changed ? t(', Kopfzeilen gültig, Text verändert', ', headers valid, body changed') : ''}${x.result === 'pass' ? (x.aligned ? t(', passt zum Absender', ', matches the sender') : t(', passt nicht zum Absender', ', does not match the sender')) : ''}${expiredNote(x)}`));
      if (m.verify.policy) add(ul, 'li', '', `DMARC ${safe(m.verify.policy_domain)}: p=${m.verify.policy}`);
      if (m.verify.policy_error) add(ul, 'li', '', `DMARC: ${safe(message(m.verify.policy_error))}`);
    }
    if (m.warnings.length || (m.notes && m.notes.length)) {
      add(root, 'h3', '', t('Hinweise', 'Warnings'));
      const ul = add(root, 'ul', 'p-reasons');
      m.warnings.forEach((w) => add(ul, 'li', 'p-wrap', (w.level === 'warn' ? '⚠ ' : '') + safe(message(w.text)) + (w.detail ? ` ${safe(w.detail)}` : '')));
      (m.notes || []).forEach((n) => add(ul, 'li', 'p-wrap', safe(message(n))));
    }
    if (m.attachments.length) {
      add(root, 'h3', '', t('Anhänge', 'Attachments'));
      const ul = add(root, 'ul', 'p-reasons');
      m.attachments.forEach((a) => add(ul, 'li', 'p-wrap', `${safe(a.name)} · ${formatSize(a.size)} · SHA-256 ${a.sha256}${a.risky ? ` · ⚠ ${(a.reasons || []).map((r) => safe(message(r))).join('; ')}` : ''}`));
    }
    if (m.links.length) {
      add(root, 'h3', '', t('Links', 'Links'));
      const ul = add(root, 'ul', 'p-reasons');
      m.links.forEach((l) => add(ul, 'li', 'p-wrap', safe(l.defanged) + (l.mismatch ? ` · ⚠ ${t('Linktext täuscht', 'deceptive link text')}: ${safe(l.text)}` : '') + (l.share ? ` · ${t('Freigabelink', 'share link')}` : '')));
    }
  }

  // Der Export liest Job, Mail und Dateinamen in einem Zug. Alle drei werden
  // nur gemeinsam in resetResults/resetCase gewechselt, gehören also immer
  // zum selben Fall. Dateinamen nur für Hashes dieses Falls.
  function download(format) {
    if (!job && !mail) return;
    const hashes = new Set((job ? job.items : []).map((it) => it.indicator.value));
    const files = Object.fromEntries([...caseFiles].filter(([h]) => hashes.has(h)));
    const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
    const formats = {
      csv: () => [exportCSV(), 'text/csv', 'csv'],
      json: () => {
        const base = job || { items: [], unknown: [] };
        const items = base.items.map((it) => ({ ...it, selection: selectionOf(it.indicator.value) }));
        return [JSON.stringify({ ...base, items, status: caseStatus(), files, ...(mail ? { mail } : {}) }, null, 2), 'application/json', 'json'];
      },
      md: () => [exportMD(), 'text/markdown', 'md'],
    };
    const [content, type, ext] = formats[format]();
    const url = URL.createObjectURL(new Blob([content], { type }));
    const a = el('a');
    a.href = url;
    a.download = `osint-check-${stamp}.${ext}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  // --- Ereignisse --------------------------------------------------------

  $('checkBtn').addEventListener('click', start);
  $('cancelBtn').addEventListener('click', () => {
    if (hashing) hashing.cancelled = true;
    else cancel();
  });
  $('fileBtn').addEventListener('click', () => $('fileInput').click());
  $('fileInput').addEventListener('change', (e) => hashFiles([...e.target.files]));
  $('mailBtn').addEventListener('click', () => $('mailInput').click());
  $('mailInput').addEventListener('change', (e) => { if (e.target.files[0]) analyzeMail(e.target.files[0]); });
  const dropZone = document.querySelector('.input-panel');
  ['dragenter', 'dragover'].forEach((type) => document.addEventListener(type, (e) => {
    e.preventDefault(); // sonst öffnet der Browser die Datei und verlässt die Seite
    if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) dropZone.classList.add('dragging');
  }));
  document.addEventListener('dragleave', (e) => {
    if (!e.relatedTarget) dropZone.classList.remove('dragging');
  });
  document.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragging');
    if ($('app').hidden) return; // nur mit aktiver Sitzung
    const files = [...e.dataTransfer.files];
    const mails = files.filter(isMailFile);
    if (!mails.length) { hashFiles(files); return; }
    if (mails.length > 1 || files.length > 1) {
      showError('Bitte eine Mail auf einmal und ohne weitere Dateien ablegen.');
      return;
    }
    analyzeMail(mails[0]);
  });
  $('input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !$('checkBtn').disabled) start();
  });
  $('sourcesBtn').addEventListener('click', async () => {
    await refreshMeta();
    // Alte Rückmeldungen gehören zum letzten Öffnen des Fensters.
    for (const k of Object.keys(keyFeedback)) delete keyFeedback[k];
    for (const k of Object.keys(testFeedback)) delete testFeedback[k];
    listFeedback = null;
    renderSources();
    $('sourcesDialog').showModal();
  });
  $('exportBar').addEventListener('click', (e) => {
    const f = e.target.closest('[data-export]')?.dataset.export;
    if (f === 'print') printReport();
    else if (f) download(f);
  });
  $('logoutBtn').addEventListener('click', async () => {
    await api('logout', 'POST').catch(() => {});
    location.reload();
  });
  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      if (meta.setup_required) {
        await api('setup', 'POST', { code: $('setupCode').value.trim(), password: $('password').value });
        meta.setup_required = false;
        $('setupCode').value = '';
      }
      await api('login', 'POST', { password: $('password').value });
      location.reload();
    } catch (err) {
      setMessage($('loginError'), err.message, err.code);
      $('loginError').hidden = false;
    }
  });

  function reasonText(reason, item) {
    for (const result of item.results) {
      if (reason === result.name + ': ' + result.summary) {
        return sourceName(result.name) + ': ' + message(result.summary);
      }
    }
    return message(reason);
  }

  function setMessage(node, value, code = '') {
    node.dataset.message = value;
    node.dataset.code = code;
    node.textContent = message(value, code);
  }

  language.bind(() => {
    $('checkBtn').textContent = running ? t('Prüfung läuft …', 'Checking …') : t('Prüfen', 'Check');
    document.querySelectorAll('[data-message]').forEach(node => {
      node.textContent = message(node.dataset.message, node.dataset.code);
    });
    if (live) render(live);
    if (mail) renderMail();
    if (meta && meta.sources && $('sourcesList').childElementCount) renderSources();
  });
  init();
})();
