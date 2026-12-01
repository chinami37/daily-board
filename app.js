/* Mini-app: fetch, decrypt and render a dashboard snapshot.
 * All snapshot data goes into the DOM via textContent only. The key is read from localStorage and never logged. */
(function () {
  'use strict';

  var BOOT = window.DASH_BOOT || { dash: 'trainer', theme: null };
  var DASH = BOOT.dash;
  var TG = (window.Telegram && window.Telegram.WebApp) || null;
  var TZ = 'Europe/Bratislava';
  var DATA_BASE = readDataBase();
  var REFRESH_MS = 60 * 1000;
  var STALE_MS = 10 * 60 * 1000;
  var KEY_RE = /^[A-Za-z0-9_-]{43}$/;
  var HEX_RE = /^#[0-9a-fA-F]{6}$/;
  var RING_R = 40;
  var RING_C = 2 * Math.PI * RING_R;
  var KIND_LABEL = { work: 'работает', wait: 'ждёт тебя', idle: 'свободен', stale: 'нет обновлений', none: 'нет данных' };
  var KINDS = Object.keys(KIND_LABEL);
  var TG_VARS = {
    '--bg': 'bg_color',
    '--card': 'secondary_bg_color',
    '--ink': 'text_color',
    '--muted': 'hint_color',
    '--line': 'section_separator_color'
  };

  function $(id) { return document.getElementById(id); }

  /* Base URL of the encrypted snapshots: meta dash-data-base, default "data/" (local copy). */
  function readDataBase() {
    var m = document.querySelector('meta[name="dash-data-base"]');
    var v = m ? m.getAttribute('content') : '';
    if (typeof v !== 'string' || !v) { return 'data/'; }
    return v.charAt(v.length - 1) === '/' ? v : v + '/';
  }

  var els = {
    title: $('title'),
    upd: $('upd'),
    banner: $('banner'),
    tabs: $('tabs'),
    view: $('view')
  };

  var view = { snap: null, offline: false, tab: 0, detailId: null };
  var lastGood = null;
  var loading = false;

  /* ---------- DOM helpers ---------- */

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function svgNode(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.keys(attrs).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    return node;
  }

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  /* ---------- time (Europe/Bratislava) ---------- */

  function pad(n) { return (n < 10 ? '0' : '') + n; }

  function parseIso(value) {
    if (typeof value !== 'string') { return null; }
    var d = new Date(value);
    return isNaN(d.getTime()) ? null : d;
  }

  function zoned(d) {
    var out = null;
    try {
      var f = new Intl.DateTimeFormat('en-GB', {
        timeZone: TZ, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
      });
      out = {};
      f.formatToParts(d).forEach(function (p) { out[p.type] = p.value; });
      if (!out.hour || !out.minute || !out.day || !out.month) { out = null; }
    } catch (e) {
      out = null;
    }
    if (!out) {
      out = { hour: pad(d.getHours()), minute: pad(d.getMinutes()), day: pad(d.getDate()), month: pad(d.getMonth() + 1) };
    }
    return out;
  }

  function fmtTime(d) { var z = zoned(d); return z.hour + ':' + z.minute; }
  function fmtDate(d) { var z = zoned(d); return z.day + '.' + z.month; }

  /* ---------- key and crypto ---------- */

  function fail(code) {
    var e = new Error(code);
    e.code = code;
    return e;
  }

  function readKey() {
    try {
      return window.localStorage.getItem('dash.key.' + DASH) || '';
    } catch (e) {
      return '';
    }
  }

  function b64urlBytes(str) {
    if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) { throw fail('format'); }
    var s = str.replace(/-/g, '+').replace(/_/g, '/');
    var rem = s.length % 4;
    if (rem === 1) { throw fail('format'); }
    if (rem) { s += '===='.slice(rem); }
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  async function decryptSnapshot(env, keyStr) {
    if (!window.crypto || !window.crypto.subtle) { throw fail('nosubtle'); }
    if (!env || typeof env !== 'object' || env.v !== 1 || env.alg !== 'A256GCM' || env.dash !== DASH) {
      throw fail('format');
    }
    var keyBytes = b64urlBytes(keyStr);
    if (keyBytes.length !== 32) { throw fail('badkey'); }
    var iv = b64urlBytes(env.iv);
    var ct = b64urlBytes(env.ct);
    if (iv.length !== 12 || ct.length < 16) { throw fail('format'); }

    var plain;
    try {
      var key = await window.crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
      plain = await window.crypto.subtle.decrypt({
        name: 'AES-GCM',
        iv: iv,
        additionalData: new TextEncoder().encode('dash:v1:' + DASH),
        tagLength: 128
      }, key, ct);
    } catch (e) {
      throw fail('decrypt');
    }
    try {
      return JSON.parse(new TextDecoder().decode(plain));
    } catch (e) {
      throw fail('format');
    }
  }

  async function fetchEnvelope() {
    var res;
    try {
      res = await fetch(DATA_BASE + DASH + '.json?t=' + Date.now(), {
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer'
      });
    } catch (e) {
      throw fail('fetch');
    }
    if (res.status === 404) { throw fail('nodata'); }
    if (!res.ok) { throw fail('fetch'); }
    try {
      return await res.json();
    } catch (e) {
      throw fail('format');
    }
  }

  /* ---------- theme ---------- */

  function applyTheme() {
    var root = document.documentElement;
    var scheme;
    if (BOOT.theme) {
      scheme = BOOT.theme;
    } else if (TG && (TG.colorScheme === 'dark' || TG.colorScheme === 'light')) {
      scheme = TG.colorScheme;
    } else {
      scheme = (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
    }
    root.setAttribute('data-scheme', scheme);

    Object.keys(TG_VARS).forEach(function (v) { root.style.removeProperty(v); });
    if (!BOOT.theme && TG && TG.themeParams) {
      var tp = TG.themeParams;
      Object.keys(TG_VARS).forEach(function (v) {
        var c = tp[TG_VARS[v]];
        if (typeof c === 'string' && HEX_RE.test(c)) { root.style.setProperty(v, c); }
      });
    }
  }

  /* ---------- building blocks ---------- */

  function tileLabel(t, kind) {
    return (typeof t.label === 'string' && t.label) ? t.label : KIND_LABEL[kind];
  }

  function addLine(parent, label, text) {
    if (!text) { return; }
    var line = el('div', 'line');
    line.appendChild(el('b', null, label + ': '));
    line.appendChild(document.createTextNode(String(text)));
    parent.appendChild(line);
  }

  function addRow(dl, term, text) {
    dl.appendChild(el('dt', null, term));
    dl.appendChild(el('dd', null, text));
  }

  function buildRing(done, total) {
    var wrap = el('div', 'ring');
    var svg = svgNode('svg', { width: 96, height: 96, viewBox: '0 0 96 96' });
    svg.appendChild(svgNode('circle', { cx: 48, cy: 48, r: RING_R, fill: 'none', 'stroke-width': 10, class: 'track' }));
    var frac = total > 0 ? Math.max(0, Math.min(1, done / total)) : 0;
    var len = RING_C * frac;
    svg.appendChild(svgNode('circle', {
      cx: 48, cy: 48, r: RING_R, fill: 'none', 'stroke-width': 10,
      'stroke-linecap': len > 0 ? 'round' : 'butt',
      'stroke-dasharray': len.toFixed(2) + ' ' + (RING_C - len).toFixed(2),
      class: 'fill'
    }));
    wrap.appendChild(svg);
    var n = el('div', 'n', done + '/' + total);
    n.appendChild(el('small', null, 'сделано'));
    wrap.appendChild(n);
    return wrap;
  }

  function appendGroup(parent, title, list) {
    if (!list.length) { return; }
    parent.appendChild(el('div', 'grp', title));
    list.forEach(function (it) {
      var row = el('div', 'li' + (it.done ? ' done' : ''));
      row.appendChild(el('span', 'ic', it.done ? '✅' : '⬜'));
      row.appendChild(el('span', 'it', it.text === null || it.text === undefined ? '' : it.text));
      parent.appendChild(row);
    });
  }

  function buildTasks(b) {
    var items = Array.isArray(b.items) ? b.items.filter(function (it) { return it && typeof it === 'object'; }) : [];
    var total = items.length;
    var done = items.filter(function (it) { return !!it.done; }).length;
    var mine = items.filter(function (it) { return it.who === 'owner'; });
    var team = items.filter(function (it) { return it.who !== 'owner'; });

    var card = el('section', 'card');
    var top = el('div', 'sum-top');
    if (total > 0) { top.appendChild(buildRing(done, total)); }
    var txt = el('div', 'sum-txt');
    txt.appendChild(el('b', null, (b.title || 'Задачи сегодня') + (b.date ? ' ' + b.date : '')));
    if (total > 0) {
      txt.appendChild(el('span', null,
        (team.length ? 'Твоих ' + mine.length + ', команда ' + team.length + '. Осталось ' + (total - done) + '.' : 'Осталось ' + (total - done) + ' из ' + total + '.')));
    } else {
      txt.appendChild(el('span', null, (typeof b.empty === 'string' && b.empty) ? b.empty : 'задач пока нет'));
    }
    top.appendChild(txt);
    card.appendChild(top);

    if (total > 0) {
      var owner = el('div', 'owner');
      appendGroup(owner, 'Твои', mine);
      appendGroup(owner, 'Команда', team);
      card.appendChild(owner);
    }
    return card;
  }

  function buildTile(t) {
    var kind = KINDS.indexOf(t.kind) >= 0 ? t.kind : 'none';
    var btn = el('button', 'tile' + (t.wide ? ' wide' : ''));
    btn.type = 'button';
    btn.appendChild(el('div', 'strip ' + kind));

    var body = el('div', 'tbody');
    var lead = el('div', 'tlead');
    lead.appendChild(el('div', 'tname', (t.emoji ? t.emoji + ' ' : '') + (t.title || '')));
    lead.appendChild(el('div', 'tstat ' + kind, tileLabel(t, kind)));
    body.appendChild(lead);

    var tx = el('div', 'tx');
    var since = parseIso(t.since);
    addLine(tx, 'сейчас', t.now ? t.now + (since ? ' с ' + fmtTime(since) : '') : '');
    addLine(tx, 'дальше', t.next);
    addLine(tx, 'от тебя', t.waiting);
    if (tx.firstChild) { body.appendChild(tx); }
    btn.appendChild(body);

    var id = String(t.id || '');
    btn.addEventListener('click', function () { openDetail(id); });
    return btn;
  }

  function buildTiles(b) {
    var grid = el('div', 'grid');
    var items = Array.isArray(b.items) ? b.items : [];
    items.forEach(function (t) {
      if (t && typeof t === 'object') { grid.appendChild(buildTile(t)); }
    });
    return grid;
  }

  function buildDetail(t) {
    var kind = KINDS.indexOf(t.kind) >= 0 ? t.kind : 'none';
    var card = el('section', 'card detail');
    if (!hasNativeBack()) {
      var back = el('button', 'back', '‹ Назад');
      back.type = 'button';
      back.addEventListener('click', goBack);
      card.appendChild(back);
    }
    card.appendChild(el('div', 'dtitle', (t.emoji ? t.emoji + ' ' : '') + (t.title || '')));
    card.appendChild(el('div', 'tstat ' + kind, tileLabel(t, kind)));

    var dl = el('dl', 'dl');
    var since = parseIso(t.since);
    if (t.now) { addRow(dl, 'сейчас', t.now + (since ? ' с ' + fmtTime(since) : '')); }
    if (t.next) { addRow(dl, 'дальше', t.next); }
    if (t.waiting) { addRow(dl, 'от тебя', t.waiting); }
    if (dl.firstChild) { card.appendChild(dl); }
    else { card.appendChild(el('p', 'muted', 'Подробностей пока нет.')); }

    var upd = parseIso(t.updated_at);
    if (upd) { card.appendChild(el('div', 'dupd', 'обновлено ' + fmtTime(upd) + ' ' + fmtDate(upd))); }
    return card;
  }

  function buildBars(b) {
    var card = el('section', 'card');
    if (typeof b.title === 'string' && b.title) { card.appendChild(el('div', 'btitle', b.title)); }
    var items = Array.isArray(b.items) ? b.items : [];
    items.forEach(function (it) {
      if (!it || typeof it !== 'object') { return; }
      var val = Number(it.value) || 0;
      var max = Number(it.max) > 0 ? Number(it.max) : 0;
      var pct = max > 0 ? Math.max(0, Math.min(100, val / max * 100)) : 0;

      var row = el('div', 'bar-row');
      var top = el('div', 'bar-top');
      top.appendChild(el('span', 'bar-label', it.label === null || it.label === undefined ? '' : it.label));
      top.appendChild(el('span', 'bar-val', max > 0 ? val + ' / ' + max : String(val)));
      row.appendChild(top);

      var track = el('div', 'bar-track');
      var fill = el('div', 'bar-fill');
      fill.style.width = pct.toFixed(1) + '%';
      if (typeof it.color === 'string' && HEX_RE.test(it.color)) { fill.style.background = it.color; }
      track.appendChild(fill);
      row.appendChild(track);
      card.appendChild(row);
    });
    return card;
  }

  function buildFooter(b) {
    return el('div', 'foot', b.text);
  }

  function buildBlock(b) {
    if (!b || typeof b !== 'object') { return null; }
    switch (b.type) {
      case 'tasks': return buildTasks(b);
      case 'tiles': return buildTiles(b);
      case 'bars': return buildBars(b);
      case 'footer': return buildFooter(b);
      default: return null;
    }
  }

  function findTile(tab, id) {
    if (!tab || !Array.isArray(tab.blocks)) { return null; }
    for (var i = 0; i < tab.blocks.length; i++) {
      var b = tab.blocks[i];
      if (!b || b.type !== 'tiles' || !Array.isArray(b.items)) { continue; }
      for (var j = 0; j < b.items.length; j++) {
        var t = b.items[j];
        if (t && typeof t === 'object' && String(t.id || '') === id) { return t; }
      }
    }
    return null;
  }

  /* ---------- navigation ---------- */

  /* Native Telegram BackButton only where the client supports it (WebApp 6.1+); otherwise an in-page link. */
  function hasNativeBack() {
    if (!TG || !TG.BackButton) { return false; }
    if (typeof TG.isVersionAtLeast === 'function') {
      try { return TG.isVersionAtLeast('6.1'); } catch (e) { return false; }
    }
    return false;
  }

  function setBackButton(on) {
    if (hasNativeBack()) {
      try {
        if (on) { TG.BackButton.show(); } else { TG.BackButton.hide(); }
      } catch (e) { /* ignore */ }
    }
  }

  function buildTabBar(tabs, inDetail) {
    clear(els.tabs);
    els.tabs.hidden = inDetail || tabs.length < 2;
    if (els.tabs.hidden) { return; }
    tabs.forEach(function (tab, i) {
      var btn = el('button', 'seg-btn' + (i === view.tab ? ' on' : ''), (tab && (tab.title || tab.id)) || '');
      btn.type = 'button';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', i === view.tab ? 'true' : 'false');
      btn.addEventListener('click', function () {
        view.tab = i;
        paint();
      });
      els.tabs.appendChild(btn);
    });
  }

  function paint() {
    var snap = view.snap;
    if (!snap) { return; }
    var tabs = Array.isArray(snap.tabs) ? snap.tabs : [];
    if (view.tab >= tabs.length) { view.tab = 0; }
    var tab = tabs[view.tab];

    var inDetail = view.detailId !== null;
    var tile = inDetail ? findTile(tab, view.detailId) : null;
    if (inDetail && !tile) {
      view.detailId = null;
      inDetail = false;
    }

    buildTabBar(tabs, inDetail);
    setBackButton(inDetail);
    clear(els.view);

    if (inDetail) {
      els.view.appendChild(buildDetail(tile));
    } else if (!tab) {
      els.view.appendChild(el('div', 'msg', 'Пока нет данных'));
    } else {
      var blocks = Array.isArray(tab.blocks) ? tab.blocks : [];
      blocks.forEach(function (b) {
        var node = buildBlock(b);
        if (node) { els.view.appendChild(node); }
      });
    }
  }

  function openDetail(id) {
    view.detailId = id;
    paint();
    window.scrollTo(0, 0);
  }

  function goBack() {
    view.detailId = null;
    paint();
    window.scrollTo(0, 0);
  }

  function showMessage(text) {
    view.snap = null;
    view.detailId = null;
    els.banner.hidden = true;
    els.upd.textContent = '';
    els.tabs.hidden = true;
    setBackButton(false);
    clear(els.view);
    els.view.appendChild(el('div', 'msg', text));
  }

  function render(snap, offline) {
    view.snap = snap;
    view.offline = !!offline;

    var title = (typeof snap.title === 'string' && snap.title) ? snap.title : 'Дашборд';
    els.title.textContent = title;
    document.title = title;

    var gen = parseIso(snap.generated_at);
    els.upd.textContent = gen ? 'обновлено ' + fmtTime(gen) : '';

    var notes = [];
    if (view.offline) { notes.push('Нет связи, показываю последний снимок'); }
    if (gen && Date.now() - gen.getTime() > STALE_MS) {
      notes.push('снимок от ' + fmtTime(gen) + ' ' + fmtDate(gen) + ', ПК может быть выключен');
    }
    els.banner.textContent = notes.join(' · ');
    els.banner.hidden = notes.length === 0;

    paint();
  }

  function handleError(e) {
    var code = e && e.code;
    if (code === 'fetch' && lastGood) { render(lastGood, true); return; }
    if (code === 'fetch') { showMessage('Нет связи с сервером. Попробуй позже.'); return; }
    if (code === 'nodata') { lastGood = null; showMessage('Снимок ещё не опубликован.'); return; }
    if (code === 'decrypt' || code === 'badkey') { lastGood = null; showMessage('Ключ не подходит'); return; }
    if (code === 'nosubtle') { showMessage('Этот браузер не умеет расшифровывать снимок.'); return; }
    showMessage('Снимок не читается');
  }

  async function load() {
    if (loading) { return; }
    loading = true;
    try {
      var key = readKey();
      if (!key) {
        lastGood = null;
        showMessage('Открой дашборд по ссылке из бота');
        return;
      }
      if (!KEY_RE.test(key)) {
        lastGood = null;
        showMessage('Ключ не подходит');
        return;
      }
      var env = await fetchEnvelope();
      var snap = await decryptSnapshot(env, key);
      lastGood = snap;
      render(snap, false);
    } catch (e) {
      handleError(e);
    } finally {
      loading = false;
    }
  }

  /* ---------- Telegram init ---------- */

  function stripInitParamsEk() {
    try {
      var raw = window.sessionStorage.getItem('initParams');
      if (!raw) { return; }
      var obj = JSON.parse(raw);
      if (obj && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, 'ek')) {
        delete obj.ek;
        window.sessionStorage.setItem('initParams', JSON.stringify(obj));
      }
    } catch (e) {
      /* not JSON or storage blocked */
    }
  }

  function init() {
    if (TG) {
      try { TG.ready(); } catch (e) { /* ignore */ }
      try { TG.expand(); } catch (e) { /* ignore */ }
      stripInitParamsEk();
      if (typeof TG.onEvent === 'function') {
        TG.onEvent('themeChanged', applyTheme);
        TG.onEvent('activated', function () { load(); });
        TG.onEvent('visibilitychange', function (p) {
          if (!p || p.isVisible) { load(); }
        });
      }
      if (hasNativeBack() && typeof TG.BackButton.onClick === 'function') {
        TG.BackButton.onClick(goBack);
      }
    }

    applyTheme();
    if (window.matchMedia) {
      var mq = window.matchMedia('(prefers-color-scheme: dark)');
      if (mq.addEventListener) { mq.addEventListener('change', applyTheme); }
    }

    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') { load(); }
    });
    window.setInterval(function () {
      if (document.visibilityState === 'visible') { load(); }
    }, REFRESH_MS);

    showMessage('Загружаю…');
    load();
  }

  init();
})();
