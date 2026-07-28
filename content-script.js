(function () {
  'use strict';

  // --- Guard: only transform Chrome's raw text-file view of a .log file ---
  if (document.documentElement.dataset.disponereApplied) return;
  if (!['file:', 'http:', 'https:'].includes(location.protocol)) return;
  if (!location.pathname.toLowerCase().endsWith('.log')) return;
  // Chrome's local-file MIME sniffing varies by OS/distro — Linux's
  // shared-mime-info database reports "text/x-log" for .log files rather
  // than "text/plain". Accept any plain-text-ish sniffed type but still
  // reject "text/html" etc. so authored file:// pages are left untouched.
  if (document.contentType !== 'text/plain' && !/^text\/x-/.test(document.contentType)) return;
  if (document.doctype !== null) return;
  const body = document.body;
  if (!body || body.children.length !== 1) return;
  const pre = body.firstElementChild;
  if (!pre || pre.tagName !== 'PRE' || pre.parentElement !== body) return;

  document.documentElement.dataset.disponereApplied = '1';
  document.documentElement.classList.add('disponere-active');

  const rawText = pre.textContent;
  const lines = rawText.split(/\r\n|\r|\n/);
  // Drop a single trailing empty line caused by a final newline in the file.
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop();

  // --- Parsing ---
  const LEVEL_RE = /\b(ERROR|ERR|WARN|WARNING|INFO|DEBUG|DBG|TRACE|TRC)\b/;
  const LEVEL_MAP = {
    ERROR: 'error', ERR: 'error',
    WARN: 'warn', WARNING: 'warn',
    INFO: 'info',
    DEBUG: 'debug', DBG: 'debug',
    TRACE: 'trace', TRC: 'trace',
  };
  const LEVEL_LABEL = { error: 'ERROR', warn: 'WARN', info: 'INFO', debug: 'DEBUG', trace: 'TRACE' };
  const ALL_LEVELS = ['error', 'warn', 'info', 'debug', 'trace', 'success'];

  // Fallback for access-log-style lines (Apache/Nginx common/combined format)
  // which have no real severity field, only an HTTP status code:
  // host - - [date] "request" status size "referer" "user-agent"
  const ACCESS_LOG_STATUS_RE = /"[^"]*"\s+(\d{3})(?=\s|$)/;

  function levelForStatus(status) {
    if (status >= 500) return 'error';
    if (status >= 400) return 'warn';
    if (status >= 300) return 'info';
    if (status >= 200) return 'success';
    return null;
  }

  const TS_PATTERNS = [
    { re: /^\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3})/, kind: 'log4j' },
    { re: /^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)/, kind: 'iso' },
    { re: /^\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/, kind: 'syslog' },
    { re: /^\s*\[?(\d{13}|\d{10})\]?(?=[\s\]]|$)/, kind: 'epoch' },
  ];

  function parseTimestamp(str, kind) {
    try {
      if (kind === 'log4j') return new Date(str.replace(',', '.'));
      if (kind === 'iso') return new Date(str.replace(' ', 'T'));
      if (kind === 'epoch') return new Date(str.length === 10 ? Number(str) * 1000 : Number(str));
      if (kind === 'syslog') {
        const now = new Date();
        const withYear = `${str} ${now.getFullYear()}`;
        let d = new Date(withYear);
        if (d.getTime() > now.getTime() + 86400000) {
          d = new Date(`${str} ${now.getFullYear() - 1}`);
        }
        return d;
      }
    } catch (e) { /* fall through */ }
    return null;
  }

  function relativeTime(date) {
    if (!date || isNaN(date.getTime())) return '';
    const diffMs = Date.now() - date.getTime();
    const diffSec = Math.round(diffMs / 1000);
    const abs = Math.abs(diffSec);
    if (abs < 5) return 'just now';
    if (abs < 60) return `${abs}s ${diffSec >= 0 ? 'ago' : 'from now'}`;
    const diffMin = Math.round(diffSec / 60);
    if (Math.abs(diffMin) < 60) return `${Math.abs(diffMin)}m ${diffMin >= 0 ? 'ago' : 'from now'}`;
    const diffHr = Math.round(diffMin / 60);
    if (Math.abs(diffHr) < 24) return `${Math.abs(diffHr)}h ${diffHr >= 0 ? 'ago' : 'from now'}`;
    const diffDay = Math.round(diffHr / 24);
    if (Math.abs(diffDay) < 30) return `${Math.abs(diffDay)}d ${diffDay >= 0 ? 'ago' : 'from now'}`;
    return date.toLocaleString();
  }

  function escapeHtml(str) {
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  const lnWidth = String(lines.length).length;

  const rows = [];
  let currentLevel = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let level = null;
    let badgeText = null;
    const levelMatch = line.match(LEVEL_RE);
    if (levelMatch) {
      level = LEVEL_MAP[levelMatch[1]];
      currentLevel = level;
      badgeText = LEVEL_LABEL[level];
    } else if (!/^[ \t]/.test(line)) {
      // Not an indented continuation of the previous record (e.g. a stack
      // trace frame) — this is an unrelated line, so stop inheriting.
      currentLevel = null;
    }
    let classLevel = level || currentLevel || null;

    // No real severity level found (and not inheriting one from a stack
    // trace above) — see if this looks like an access-log line instead.
    if (!classLevel) {
      const statusMatch = line.match(ACCESS_LOG_STATUS_RE);
      if (statusMatch) {
        const statusLevel = levelForStatus(Number(statusMatch[1]));
        if (statusLevel) {
          classLevel = statusLevel;
          badgeText = statusMatch[1];
        }
      }
    }

    let tsRaw = null, tsDate = null, rest = line;
    for (const { re, kind } of TS_PATTERNS) {
      const m = line.match(re);
      if (m) {
        tsRaw = m[1];
        tsDate = parseTimestamp(tsRaw, kind);
        rest = line.slice(m[0].length);
        break;
      }
    }

    rows.push({
      lineNumber: i + 1,
      badgeText,               // text shown in the badge span, or null
      classLevel: classLevel || 'none', // level bucket used for coloring
      message: line,          // full original line (used for search)
      tsRaw,
      tsTitle: tsDate ? `${tsDate.toLocaleString()} · ${relativeTime(tsDate)}` : null,
      restText: rest,
      el: null,
    });
  }

  // --- Render ---
  const html = rows.map((r) => {
    const parts = [`<div class="log-row lvl-${r.classLevel}" data-i="${r.lineNumber - 1}">`];
    parts.push(`<span class="ln">${r.lineNumber}</span>`);
    if (r.tsRaw) {
      parts.push(`<span class="ts" title="${escapeHtml(r.tsTitle || '')}">${escapeHtml(r.tsRaw)}</span>`);
    }
    if (r.badgeText) {
      parts.push(`<span class="lvl">${escapeHtml(r.badgeText)}</span>`);
    }
    parts.push(`<span class="msg">${escapeHtml(r.tsRaw ? r.restText : r.message)}</span>`);
    parts.push('</div>');
    return parts.join('');
  }).join('');

  const filename = decodeURIComponent(location.pathname.split('/').pop());

  document.title = filename;
  body.innerHTML = `
    <div class="disponere-root" style="--ln-width: ${lnWidth}ch;">
      <div class="disponere-toolbar">
        <span class="toolbar-file" title="${escapeHtml(location.pathname)}">${escapeHtml(filename)}</span>
        <span class="toolbar-count">${rows.length.toLocaleString()} lines</span>
        <span class="toolbar-spacer"></span>
        <div class="toolbar-search">
          <input type="text" class="search-input" placeholder="Search..." />
          <span class="search-count"></span>
        </div>
        <div class="toolbar-chips">
          ${ALL_LEVELS.map(
            (lvl) => `<button class="chip chip-${lvl}" data-level="${lvl}">${lvl === 'success' ? '2XX' : LEVEL_LABEL[lvl]}</button>`
          ).join('')}
        </div>
        <button class="wrap-toggle" title="Toggle line wrapping">Wrap</button>
      </div>
      <div class="disponere-rows">${html}</div>
    </div>
  `;

  const root = document.querySelector('.disponere-root');
  const rowsContainer = document.querySelector('.disponere-rows');
  const rowEls = rowsContainer.querySelectorAll('.log-row');
  rowEls.forEach((el, i) => { rows[i].el = el; });

  // --- Settings persistence ---
  const DEFAULTS = { wrapEnabled: true, disabledLevels: [] };
  function applyWrap(enabled) {
    root.classList.toggle('wrap-on', enabled);
  }
  function applyDisabledLevels(disabled) {
    ALL_LEVELS.forEach((lvl) => {
      root.classList.toggle(`hide-${lvl}`, disabled.includes(lvl));
      const chip = root.querySelector(`.chip-${lvl}`);
      if (chip) chip.classList.toggle('chip-off', disabled.includes(lvl));
    });
  }

  let disabledLevels = DEFAULTS.disabledLevels.slice();

  if (chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(DEFAULTS, (stored) => {
      applyWrap(stored.wrapEnabled);
      disabledLevels = stored.disabledLevels || [];
      applyDisabledLevels(disabledLevels);
    });
  } else {
    applyWrap(DEFAULTS.wrapEnabled);
    applyDisabledLevels(disabledLevels);
  }

  root.querySelector('.wrap-toggle').addEventListener('click', () => {
    const enabled = !root.classList.contains('wrap-on');
    applyWrap(enabled);
    if (chrome.storage && chrome.storage.local) {
      chrome.storage.local.set({ wrapEnabled: enabled });
    }
  });

  root.querySelectorAll('.chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      const lvl = chip.dataset.level;
      const idx = disabledLevels.indexOf(lvl);
      if (idx === -1) disabledLevels.push(lvl); else disabledLevels.splice(idx, 1);
      applyDisabledLevels(disabledLevels);
      if (chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({ disabledLevels });
      }
    });
  });

  // --- Search ---
  const searchInput = root.querySelector('.search-input');
  const searchCount = root.querySelector('.search-count');
  let searchDebounce = null;

  function highlightSegment(text, query) {
    if (!query) return escapeHtml(text);
    const lower = text.toLowerCase();
    const q = query.toLowerCase();
    let out = '';
    let pos = 0;
    let idx;
    while ((idx = lower.indexOf(q, pos)) !== -1) {
      out += escapeHtml(text.slice(pos, idx));
      out += `<mark>${escapeHtml(text.slice(idx, idx + q.length))}</mark>`;
      pos = idx + q.length;
    }
    out += escapeHtml(text.slice(pos));
    return out;
  }

  function runSearch(query) {
    let matches = 0;
    for (const r of rows) {
      const msgEl = r.el.querySelector('.msg');
      const haystack = r.tsRaw ? r.restText : r.message;
      if (!query) {
        r.el.classList.remove('search-hidden');
        msgEl.innerHTML = escapeHtml(haystack);
        continue;
      }
      const isMatch = haystack.toLowerCase().includes(query.toLowerCase());
      r.el.classList.toggle('search-hidden', !isMatch);
      if (isMatch) {
        matches++;
        msgEl.innerHTML = highlightSegment(haystack, query);
      }
    }
    searchCount.textContent = query ? `${matches.toLocaleString()} match${matches === 1 ? '' : 'es'}` : '';
  }

  searchInput.addEventListener('input', () => {
    clearTimeout(searchDebounce);
    const query = searchInput.value;
    searchDebounce = setTimeout(() => runSearch(query), 150);
  });
})();
