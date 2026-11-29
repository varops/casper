'use strict';
// Casper's local dashboard. Every string the API returns is untrusted (model
// output, transcripts, logs): the page is built with createElement and text
// nodes only, never by parsing HTML.
(() => {
  const S = { csrf: null, version: '', cleanup: [] };
  let leaving = false; // redirecting to /login: stay quiet
  let chatPane = null; // the chat survives visits to other pages
  const $ = (id) => document.getElementById(id);

  // ---- DOM helpers ----------------------------------------------------------

  // el('a', {href: '#x', class: 'c', onclick: fn}, 'text', child, [more]).
  // Strings become text nodes; null/false children and attributes are skipped.
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (tag === 'button') node.type = 'button';
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
      else if (['value', 'checked', 'disabled', 'hidden'].includes(k)) node[k] = v;
      else node.setAttribute(k, v === true ? '' : String(v));
    }
    return add(node, children);
  }

  function add(node, children) {
    for (const c of children) {
      if (c === null || c === undefined || c === false) continue;
      if (Array.isArray(c)) add(node, c);
      else node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  const str = (v) => (typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v));
  const text = (v) => (v === null || v === undefined || v === '' ? '—' : String(v));
  const list = (v) => (Array.isArray(v) ? v : []);
  const head = (title, ...extra) => el('div', { class: 'page-head' }, el('h1', null, title), ...extra);
  const panelHead = (title, ...extra) => el('div', { class: 'panel-head' }, el('h2', null, title), ...extra);
  const panel = (title, ...children) => el('section', { class: 'panel' }, title ? panelHead(title) : null, ...children);
  const empty = (msg) => el('p', { class: 'empty' }, msg);
  const loading = (msg) => el('p', { class: 'loading' }, msg || 'Loading…');
  const grow = () => el('span', { class: 'grow' });

  function table(headers, rows) {
    return el('div', { class: 'table-wrap' },
      el('table', null,
        el('thead', null, el('tr', null, headers.map((h) => el('th', null, h)))),
        el('tbody', null, rows)));
  }

  function kv(rows) {
    return el('dl', { class: 'kv' }, rows.map(([k, v]) => [el('dt', null, k), el('dd', null, text(v))]));
  }

  // A colour for a status word.
  function tone(s) {
    const v = str(s).toLowerCase();
    if (/(fail|error|broken|refus|denied|invalid)/.test(v)) return 'bad';
    if (/\b(paused|disabled|skipped|warn\w*)\b/.test(v)) return 'warn';
    if (/\b(ok|loaded|active|running|enabled|success\w*|done|scheduled)\b/.test(v)) return 'ok';
    return null;
  }

  // ---- API and messages -----------------------------------------------------

  class ApiError extends Error {
    constructor(message, status) {
      super(message);
      this.status = status;
    }
  }

  function toLogin() {
    leaving = true;
    location.href = '/login';
    return new ApiError('signed out', 401);
  }

  async function api(method, path, body) {
    const init = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
    if (method !== 'GET') {
      init.headers['Content-Type'] = 'application/json';
      if (S.csrf) init.headers['X-CSRF-Token'] = S.csrf;
      init.body = JSON.stringify(body || {});
    }
    const res = await fetch(path, init);
    if (res.status === 401) throw toLogin();
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new ApiError(errorText(data, res.status), res.status);
    return data || {};
  }

  const errorText = (data, status) =>
    (data && typeof data.error === 'string' && data.error) || `request failed (HTTP ${status})`;

  // GET for one panel: on failure the error replaces the panel's contents.
  async function getInto(box, title, path) {
    try {
      return await api('GET', path);
    } catch (e) {
      if (!leaving) box.replaceChildren(panelHead(title), el('p', { class: 'bad' }, e.message));
      return null;
    }
  }

  let bannerTimer = null;
  function banner(message, kind) {
    if (leaving) return;
    clearTimeout(bannerTimer);
    $('banner-text').textContent = message;
    $('banner').className = kind === 'ok' ? 'banner ok' : 'banner';
    $('banner').hidden = false;
    if (kind === 'ok') bannerTimer = setTimeout(hideBanner, 6000);
  }
  const hideBanner = () => { $('banner').hidden = true; };
  const showError = (e) => banner(e && e.message ? e.message : str(e), 'error');
  const showOk = (msg) => banner(msg, 'ok');

  // Run an action with its button disabled; errors go to the banner.
  async function busy(button, fn) {
    if (button) button.disabled = true;
    try {
      return await fn();
    } catch (e) {
      return showError(e);
    } finally {
      if (button) button.disabled = false;
    }
  }

  // A button that asks "Really remove?" on the first click.
  function confirmButton(label, onConfirm) {
    let armed = false;
    let timer = null;
    const reset = () => {
      armed = false;
      b.textContent = label;
      b.classList.remove('armed');
    };
    const b = el('button', {
      class: 'danger',
      onclick: () => {
        if (!armed) {
          armed = true;
          b.textContent = 'Really remove?';
          b.classList.add('armed');
          timer = setTimeout(reset, 4000);
          return;
        }
        clearTimeout(timer);
        reset();
        busy(b, onConfirm);
      },
    }, label);
    return b;
  }

  // ---- routing ----------------------------------------------------------------

  const routes = {
    status: viewStatus, chat: viewChat, sessions: viewSessions, analytics: viewAnalytics, jobs: viewJobs,
    skills: viewSkills, mcp: viewMcp, channels: viewChannels, gateway: viewGateway, hooks: viewHooks,
    plugins: viewPlugins, memory: viewMemory, config: viewConfig, profiles: viewProfiles, logs: viewLogs,
  };

  function route() {
    const hash = location.hash.replace(/^#/, '');
    const cut = hash.indexOf('/');
    const name = cut < 0 ? hash : hash.slice(0, cut);
    let arg = cut < 0 ? '' : hash.slice(cut + 1);
    try { arg = decodeURIComponent(arg); } catch (_) { arg = ''; }
    if (!Object.prototype.hasOwnProperty.call(routes, name)) return { name: 'status', arg: null };
    return { name, arg: arg || null };
  }

  function render() {
    for (const stop of S.cleanup.splice(0)) {
      try { stop(); } catch (_) { /* ignore */ }
    }
    hideBanner();
    const { name, arg } = route();
    for (const a of document.querySelectorAll('#nav a')) {
      const on = a.getAttribute('href') === '#' + name;
      a.classList.toggle('active', on);
      if (on) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    document.body.classList.toggle('chat-mode', name === 'chat');
    const view = $('view');
    view.className = 'view-' + name;
    // A fresh page per render: late answers for a page left behind land in
    // its detached element and never show.
    const page = el('div', { class: 'page' });
    view.replaceChildren(page);
    Promise.resolve()
      .then(() => routes[name](page, arg))
      .catch((e) => {
        if (leaving) return;
        showError(e);
        page.append(el('p', { class: 'bad' }, e && e.message ? e.message : str(e)));
      });
  }

  // ---- status -----------------------------------------------------------------

  async function viewStatus(page) {
    const wait = loading();
    page.append(head('Status', grow(), el('button', { onclick: render }, 'Refresh')), wait);
    const s = await api('GET', '/api/status');
    wait.remove();
    const c = s.counts || {};
    const jobs = c.jobs === undefined || c.jobs === null ? null
      : String(c.jobs) + (c.jobs_paused ? ` (${c.jobs_paused} paused)` : '');
    const platforms = list(s.platforms).length ? list(s.platforms).map(str).join(', ') : null;
    page.append(el('div', { class: 'cols' },
      panel('Casper', kv([
        ['version', s.version], ['profile', s.profile], ['home', s.home], ['workspace', s.workspace],
        ['model', s.model], ['approve', s.approve], ['sandbox', s.sandbox],
      ])),
      panel('Activity', kv([
        ['gateway', s.gateway], ['platforms', platforms], ['sessions', c.sessions], ['jobs', jobs],
        ['board cards', c.board_cards], ['dashboard', S.version],
      ]))));
    const plugins = list(s.plugins);
    page.append(panel('Plugins', plugins.length
      ? table(['name', 'version', 'status'], plugins.map((p) => el('tr', null,
        el('td', null, text(p.name)), el('td', null, text(p.version)),
        el('td', { class: tone(p.status) }, text(p.status)))))
      : empty('No plugins.')));
    const errors = list(s.errors).map(str);
    page.append(panel('Recent errors', errors.length ? el('pre', null, errors.join('\n')) : empty('No recent errors.')));
  }

  // ---- transcripts (shared by Chat and Sessions) ------------------------------

  const LONG = 2000;

  function msgNode(kind, content, images) {
    const textNode = document.createTextNode(content || '');
    const node = el('div', { class: 'msg ' + kind },
      el('div', { class: 'who' }, kind === 'user' ? 'you ›' : 'casper ›'),
      el('div', { class: 'body' }, textNode),
      images > 0 ? el('div', { class: 'images' }, images === 1 ? '1 image' : `${images} images`) : null);
    return { node, textNode };
  }

  function toolLine(name, summary, state) {
    const label = el('span', { class: 'tool-state' });
    const sum = el('span', { class: 'tool-summary' }, summary);
    const node = el('div', { class: 'tool-line' }, '› ', el('span', { class: 'tool-name' }, name), ' ', sum, label);
    const line = {
      name, node, summary: sum, state: null,
      set(s) {
        line.state = s;
        node.className = 'tool-line' + (s ? ' s-' + s : '');
        label.textContent = s || '';
      },
    };
    line.set(state);
    return line;
  }

  function collapsed(role, content) {
    const long = content.length > LONG;
    const cut = () => content.slice(0, LONG) + '…';
    const pre = el('pre', null, long ? cut() : content);
    let full = false;
    const toggle = long ? el('button', {
      class: 'link small',
      onclick: () => {
        full = !full;
        pre.textContent = full ? content : cut();
        toggle.textContent = full ? 'show less' : 'show all';
      },
    }, 'show all') : null;
    const label = role === 'tool' ? 'tool output' : role || 'message';
    return el('details', { class: 'collapsed' },
      el('summary', null, `${label} · ${content.length} characters`), pre, toggle);
  }

  function renderMessage(m) {
    const role = str(m && m.role);
    const content = str(m && m.content);
    const images = Number(m && m.images) || 0;
    if (role === 'user') return [msgNode('user', content, images).node];
    if (role === 'assistant') {
      const out = [];
      if (content.trim() || images) out.push(msgNode('assistant', content, images).node);
      for (const t of list(m.tools)) out.push(toolLine(str(t.name), str(t.summary), null).node);
      return out;
    }
    return [collapsed(role, content)];
  }

  // Server-sent events from a fetch response: onEvent(name, data) per frame.
  async function readEvents(res, onEvent) {
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    const frame = (chunk) => {
      let name = 'message';
      const data = [];
      for (const line of chunk.split('\n')) {
        if (!line || line.startsWith(':')) continue; // keepalive comments
        const cut = line.indexOf(':');
        const field = cut < 0 ? line : line.slice(0, cut);
        let value = cut < 0 ? '' : line.slice(cut + 1);
        if (value.startsWith(' ')) value = value.slice(1);
        if (field === 'event') name = value;
        else if (field === 'data') data.push(value);
      }
      if (!data.length) return;
      let payload;
      try { payload = JSON.parse(data.join('\n')); } catch (_) { return; }
      onEvent(name, payload || {});
    };
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true }).replace(/\r/g, '');
      let cut;
      while ((cut = buf.indexOf('\n\n')) >= 0) {
        frame(buf.slice(0, cut));
        buf = buf.slice(cut + 2);
      }
    }
    buf += decoder.decode();
    if (buf.trim()) frame(buf);
  }

  // ---- chat -------------------------------------------------------------------

  function viewChat(page, arg) {
    if (chatPane && arg && arg !== chatPane.session) {
      if (chatPane.busy) {
        banner('A reply is still running in this chat; wait for it or press Stop before opening another session.');
      } else {
        chatPane = null;
      }
    }
    if (!chatPane) chatPane = createChatPane(arg);
    const want = chatPane.session ? '#chat/' + encodeURIComponent(chatPane.session) : '#chat';
    if (location.hash !== want) history.replaceState(null, '', want);
    page.append(chatPane.node);
    chatPane.attached();
  }

  function newChat() {
    if (chatPane && chatPane.busy) return;
    chatPane = createChatPane(null);
    history.replaceState(null, '', '#chat');
    render();
  }

  function createChatPane(initial) {
    const p = { session: initial || null, busy: false, controller: null, follow: true, scrollPos: 0, cards: new Map() };
    const title = el('span', { class: 'chat-title' });
    const stop = el('button', { class: 'danger', hidden: true, onclick: () => p.controller && p.controller.abort() }, 'Stop');
    const fresh = el('button', { onclick: newChat }, 'New chat');
    const log = el('div', { class: 'transcript', 'aria-live': 'polite' });
    const input = el('textarea', { rows: 3, placeholder: 'Message Casper (Enter sends, Shift+Enter for a new line)', 'aria-label': 'Message' });
    const send = el('button', { class: 'primary', onclick: submit }, 'Send');
    p.node = el('section', { class: 'chat' },
      el('div', { class: 'chat-head' }, title, grow(), stop, fresh),
      log,
      el('div', { class: 'composer' }, input, send));

    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        submit();
      }
    });
    log.addEventListener('scroll', () => {
      p.scrollPos = log.scrollTop;
      p.follow = log.scrollHeight - log.scrollTop - log.clientHeight < 60;
    });

    p.attached = () => {
      log.scrollTop = p.follow ? log.scrollHeight : p.scrollPos;
      if (!p.busy) input.focus();
    };

    const scroll = () => { if (p.follow) log.scrollTop = log.scrollHeight; };
    const show = (...nodes) => { add(log, nodes); scroll(); };
    const notice = (msg) => el('div', { class: 'notice' }, msg);
    const errLine = (msg) => el('div', { class: 'err-line' }, msg);
    const setTitle = () => { title.textContent = p.session ? 'session ' + p.session : 'new chat'; };

    function setSession(id) {
      if (!id || id === p.session) return;
      p.session = id;
      setTitle();
      if (chatPane === p && route().name === 'chat') history.replaceState(null, '', '#chat/' + encodeURIComponent(id));
    }

    function setBusy(on) {
      p.busy = on;
      input.disabled = on;
      send.disabled = on;
      fresh.disabled = on;
      stop.hidden = !on;
      const link = document.querySelector('#nav a[href="#chat"]');
      if (link) link.classList.toggle('busy', on);
      if (!on && p.node.isConnected) input.focus();
    }

    async function loadHistory() {
      const note = notice('Loading the conversation…');
      show(note);
      send.disabled = true;
      p.loading = true;
      try {
        const t = await api('GET', '/api/sessions/' + encodeURIComponent(p.session));
        note.remove();
        const msgs = list(t.messages);
        show(msgs.length ? msgs.map(renderMessage) : notice('No messages yet.'));
      } catch (e) {
        note.remove();
        show(errLine(e.message));
      } finally {
        p.loading = false;
        if (!p.busy) send.disabled = false;
      }
    }

    async function submit() {
      const words = input.value.trim();
      if (!words || p.busy || p.loading) return undefined;
      input.value = '';
      p.follow = true;
      show(msgNode('user', words).node);
      setBusy(true);
      const turn = newTurn();
      p.controller = new AbortController();
      const headers = { 'Content-Type': 'application/json', Accept: 'text/event-stream' };
      if (S.csrf) headers['X-CSRF-Token'] = S.csrf;
      try {
        const res = await fetch('/api/chat', {
          method: 'POST', credentials: 'same-origin', headers,
          body: JSON.stringify({ session: p.session, text: words }),
          signal: p.controller.signal,
        });
        if (res.status === 401) return void toLogin();
        if (!res.ok) {
          show(errLine(errorText(await res.json().catch(() => null), res.status)));
          if (!input.value) input.value = words; // to try again
          return undefined;
        }
        await readEvents(res, turn.handle);
        if (!turn.ended) show(errLine('The connection closed before the reply finished.'));
      } catch (e) {
        if (e && e.name === 'AbortError') show(notice('Stopped.'));
        else show(errLine(e && e.message ? e.message : str(e)));
      } finally {
        p.controller = null;
        for (const card of p.cards.values()) card.close('Closed: the turn ended.');
        p.cards.clear();
        setBusy(false);
      }
    }

    // One turn's stream: assistant text in bubbles, tool lines between them.
    function newTurn() {
      const t = { ended: false, bubble: null, last: null, toolSinceLast: false, thinking: null, tools: [] };
      const pause = () => { t.bubble = null; t.thinking = null; };
      const bubble = () => {
        if (!t.bubble) {
          t.bubble = msgNode('assistant', '');
          t.last = t.bubble;
          t.toolSinceLast = false;
          show(t.bubble.node);
        }
        return t.bubble;
      };

      function thinking(more) {
        if (!t.thinking) {
          t.thinking = document.createTextNode('');
          show(el('details', { class: 'thinking' }, el('summary', null, 'thinking'),
            el('div', { class: 'thinking-body' }, t.thinking)));
        }
        t.thinking.appendData(more);
        scroll();
      }

      function tool(d) {
        const name = str(d.name);
        const summary = str(d.summary);
        const state = ['running', 'done', 'failed', 'refused'].includes(d.state) ? d.state : 'running';
        let line = null;
        if (state !== 'running') {
          for (let i = t.tools.length - 1; i >= 0 && !line; i--) {
            if (t.tools[i].name === name && t.tools[i].state === 'running') line = t.tools[i];
          }
        }
        if (line) {
          if (summary) line.summary.textContent = summary;
        } else {
          line = toolLine(name, summary, null);
          t.tools.push(line);
          show(line.node);
        }
        line.set(state);
        pause();
        t.toolSinceLast = true;
      }

      function done(d) {
        t.ended = true;
        if (typeof d.session === 'string') setSession(d.session);
        const final = str(d.text);
        // The final text is the last reply's, masked: it replaces what that
        // reply streamed, unless tools ran since (then it is new text).
        const target = t.last && !t.toolSinceLast ? t.last : null;
        if (target) {
          if (final) target.textNode.data = final;
        } else if (final) {
          bubble().textNode.data = final;
        }
        const u = d.usage || {};
        const tokens = (Number(u.prompt_tokens) || 0) + (Number(u.completion_tokens) || 0);
        let foot = `${tokens} tokens`;
        if (typeof u.cost_usd === 'number' && u.cost_usd > 0) foot += ` · $${u.cost_usd.toFixed(4)}`;
        show(el('div', { class: 'usage', title: `${Number(u.prompt_tokens) || 0} prompt + ${Number(u.completion_tokens) || 0} completion` }, foot));
        pause();
      }

      t.handle = (name, d) => {
        switch (name) {
          case 'session': setSession(str(d.session)); break;
          case 'delta':
            if (typeof d.text === 'string') {
              t.thinking = null;
              bubble().textNode.appendData(d.text);
              scroll();
            }
            break;
          case 'reasoning': if (typeof d.text === 'string') thinking(d.text); break;
          case 'tool': tool(d); break;
          case 'notice': pause(); show(notice(str(d.text))); break;
          case 'approval': pause(); t.toolSinceLast = true; show(approvalCard(d)); break;
          case 'clarify': pause(); t.toolSinceLast = true; show(clarifyCard(d)); break;
          case 'resolved': {
            const card = p.cards.get(str(d.id));
            if (card) card.resolve();
            break;
          }
          case 'done': done(d); break;
          case 'error': t.ended = true; pause(); show(errLine(str(d.message) || 'the turn failed')); break;
          default: break;
        }
      };
      return t;
    }

    // An approval or question waiting for an answer.
    function registerCard(id, card, status) {
      const controls = () => card.querySelectorAll('button, input, textarea');
      const entry = {
        open: true,
        choosing: null,
        close(label) {
          if (!entry.open) return;
          entry.open = false;
          card.classList.add('closed');
          for (const c of controls()) c.disabled = true;
          status.textContent = label;
          p.cards.delete(id);
        },
        resolve() { entry.close(entry.choosing || 'Answered.'); },
        async answer(body, label) {
          if (!entry.open || entry.choosing) return;
          entry.choosing = label;
          for (const c of controls()) c.disabled = true;
          try {
            await api('POST', '/api/chat/answer', body);
            entry.close(label);
          } catch (e) {
            if (e.status === 410) {
              entry.close('Closed: already answered or withdrawn.');
            } else {
              entry.choosing = null;
              if (entry.open) for (const c of controls()) c.disabled = false;
              showError(e);
            }
          }
        },
      };
      p.cards.set(id, entry);
      return entry;
    }

    function approvalCard(d) {
      const id = str(d.id);
      const status = el('div', { class: 'card-status' });
      const card = el('div', { class: d.dangerous ? 'card dangerous' : 'card' });
      const entry = registerCard(id, card, status);
      const kind = d.dangerous ? 'warn' : 'primary';
      const choose = (choice, label) => () => entry.answer({ id, choice }, label);
      const scope = d.scope === null || d.scope === undefined ? null : str(d.scope);
      add(card, [
        el('div', { class: 'card-title' }, 'Allow ', el('code', null, str(d.tool) || 'this tool'), '?',
          d.dangerous ? el('span', { class: 'tag warn' }, 'dangerous') : null),
        d.reason ? el('p', null, str(d.reason)) : null,
        d.detail ? el('pre', null, str(d.detail)) : null,
        el('div', { class: 'actions' },
          el('button', { class: kind, onclick: choose('once', 'Allowed once.') }, 'Allow once'),
          scope !== null ? el('button', { class: kind, onclick: choose('session', 'Allowed for this session.') },
            scope ? `Allow for this session (${scope})` : 'Allow for this session') : null,
          el('button', { class: 'danger', onclick: choose('deny', 'Denied.') }, 'Deny')),
        status,
      ]);
      return card;
    }

    function clarifyCard(d) {
      const id = str(d.id);
      const status = el('div', { class: 'card-status' });
      const card = el('div', { class: 'card' }, el('div', { class: 'card-title' }, 'Casper asks'));
      const entry = registerCard(id, card, status);
      const sendAnswers = () => entry.answer({ id, answers: getters.map((g) => g()) }, 'Answers sent.');
      const getters = list(d.questions).map((q) => {
        const choices = list(q.choices).map(str);
        const free = el('input', { type: 'text', placeholder: choices.length ? 'or type an answer' : 'your answer' });
        free.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); sendAnswers(); } });
        const block = el('div', { class: 'question' }, el('div', null, str(q.question)));
        card.append(block);
        if (q.multi_select) {
          const boxes = choices.map(() => el('input', { type: 'checkbox' }));
          block.append(el('div', { class: 'choices' }, boxes.map((b, i) => el('label', { class: 'choice' }, b, choices[i]))), free);
          return () => {
            const picked = choices.filter((_, i) => boxes[i].checked);
            if (free.value.trim()) picked.push(free.value.trim());
            return picked.length ? picked.join(', ') : null;
          };
        }
        let chosen = null;
        const mark = () => buttons.forEach((b, i) => b.classList.toggle('selected', choices[i] === chosen));
        const buttons = choices.map((c) => el('button', { onclick: () => { chosen = chosen === c ? null : c; free.value = ''; mark(); } }, c));
        free.addEventListener('input', () => { if (free.value) { chosen = null; mark(); } });
        if (buttons.length) block.append(el('div', { class: 'choices' }, buttons));
        block.append(free);
        return () => free.value.trim() || chosen || null;
      });
      card.append(
        el('div', { class: 'actions' },
          el('button', { class: 'primary', onclick: sendAnswers }, 'Send answers'),
          el('button', { class: 'quiet', onclick: () => entry.answer({ id, cancel: true }, 'Skipped.') }, 'Skip')),
        status);
      return card;
    }

    setTitle();
    if (p.session) loadHistory();
    return p;
  }

  // ---- sessions ---------------------------------------------------------------

  const sessionLink = (id) => el('a', { href: '#sessions/' + encodeURIComponent(str(id)) }, str(id));

  async function viewSessions(page, arg) {
    if (arg) return viewTranscript(page, arg);
    const q = el('input', { type: 'search', placeholder: 'search all conversations', 'aria-label': 'Search' });
    const hits = el('div', { class: 'hits' });
    const hitsPanel = panel('Search results', hits);
    hitsPanel.hidden = true;
    const clear = el('button', { class: 'quiet', onclick: () => { q.value = ''; hitsPanel.hidden = true; hits.replaceChildren(); } }, 'Clear');
    const form = el('form', { class: 'row', onsubmit: (e) => { e.preventDefault(); search(); } },
      q, el('button', { type: 'submit' }, 'Search'), clear);
    let archived = false;
    const toggle = el('button', { class: 'quiet', onclick: () => { archived = !archived; loadList(); } }, 'Show archived');
    const recent = el('section', { class: 'panel' }, panelHead('Recent', grow(), toggle), loading());
    page.append(head('Sessions', grow(), form), hitsPanel, recent);

    async function search() {
      const words = q.value.trim();
      if (!words) { hitsPanel.hidden = true; return; }
      hitsPanel.hidden = false;
      hits.replaceChildren(loading('Searching…'));
      try {
        const r = await api('GET', '/api/sessions/search?q=' + encodeURIComponent(words) + '&limit=50');
        const found = list(r.hits);
        hits.replaceChildren(...(found.length ? found.map((h) => el('div', { class: 'hit' },
          el('div', { class: 'row' }, sessionLink(h.session), el('span', { class: 'dim' }, str(h.role)),
            h.when ? el('span', { class: 'dim' }, str(h.when)) : null),
          el('div', { class: 'snippet' }, str(h.snippet)))) : [empty('No matches.')]));
      } catch (e) {
        hits.replaceChildren(el('p', { class: 'bad' }, e.message));
      }
    }

    async function loadList() {
      recent.querySelector('h2').textContent = archived ? 'Archived' : 'Recent';
      toggle.textContent = archived ? 'Show recent' : 'Show archived';
      recent.lastChild.replaceWith(loading());
      const r = await api('GET', '/api/sessions?limit=100' + (archived ? '&archived=1' : ''));
      const sessions = list(r.sessions);
      recent.lastChild.replaceWith(sessions.length
        ? table(['session', 'last active', 'from', 'messages', 'model'], sessions.map((s) => el('tr', null,
          el('td', null,
            el('a', { href: '#sessions/' + encodeURIComponent(str(s.id)) }, str(s.label) || str(s.id)),
            s.pinned ? el('span', { class: 'dim small' }, ' · pinned') : null,
            el('div', { class: 'dim small' }, str(s.id))),
          el('td', null, text(s.updated)), el('td', null, text(s.origin)),
          el('td', null, text(s.messages)), el('td', null, text(s.model)))))
        : empty(archived ? 'No archived sessions.' : 'No sessions yet.'));
    }
    await loadList();
    return undefined;
  }

  async function viewTranscript(page, id) {
    const enc = encodeURIComponent(id);
    const title = el('h1', null, 'Session');
    const actions = el('span', { class: 'row' });
    page.append(el('div', { class: 'page-head' }, title, el('code', null, id), grow(),
      el('a', { class: 'button', href: '#chat/' + enc }, 'Continue in chat'),
      el('a', { class: 'button', href: `/api/sessions/${enc}/export?format=md`, download: '' }, 'Export Markdown'),
      el('a', { class: 'button', href: `/api/sessions/${enc}/export?format=json`, download: '' }, 'Export JSON'),
      el('a', { class: 'button', href: `/api/sessions/${enc}/export?format=html`, download: '' }, 'Export HTML'),
      actions));
    const wait = loading();
    page.append(wait);
    const t = await api('GET', '/api/sessions/' + enc);
    wait.remove();
    if (t.title) title.textContent = str(t.title);
    const act = (label, action, done) => el('button', { class: 'quiet', onclick: (e) => busy(e.target, async () => {
      await api('POST', `/api/sessions/${enc}/${action}`, {});
      showOk(done);
      route();
    }) }, label);
    actions.append(
      t.archived ? act('Unarchive', 'unarchive', 'Back in the list.') : act('Archive', 'archive', 'Archived: it leaves the list and stays searchable.'),
      t.pinned ? act('Unpin', 'unpin', 'Unpinned.') : act('Pin', 'pin', 'Pinned: housekeeping keeps it.'));
    const msgs = list(t.messages);
    const marks = [t.archived ? 'archived' : null, t.pinned ? 'pinned' : null, t.parent ? 'branched from ' + str(t.parent) : null].filter(Boolean);
    page.append(
      el('div', { class: 'dim' }, `${text(t.origin)} · model ${text(t.model)} · created ${text(t.created)} · last active ${text(t.updated)} · ${msgs.length} messages${marks.length ? ' · ' + marks.join(' · ') : ''}`),
      panel(null, el('div', { class: 'transcript-static' }, msgs.length ? msgs.map(renderMessage) : empty('No messages.'))));
  }

  // ---- jobs and the board -----------------------------------------------------

  const field = (label, control, cls) => el('label', { class: cls ? 'field ' + cls : 'field' }, el('span', null, label), control);

  async function viewJobs(page) {
    const jobsBox = el('section', { class: 'panel' }, panelHead('Scheduled jobs'), loading());
    const editBox = el('section', { class: 'panel', hidden: true });
    const runsBox = el('section', { class: 'panel', hidden: true });
    const boardBox = el('section', { class: 'panel' }, panelHead('Board'), loading());
    page.append(head('Jobs'), jobsBox, editBox, runsBox, newJobPanel(), boardBox);
    loadBoard(boardBox, null);
    const closeBtn = (box) => el('button', { class: 'quiet', onclick: () => { box.hidden = true; } }, 'Close');

    function editJob(j) {
      const id = str(j.id);
      const name = el('input', { type: 'text', value: str(j.name) });
      const schedule = el('input', { type: 'text', placeholder: `now: ${str(j.schedule)} (leave empty to keep)` });
      const prompt = el('textarea', { rows: 4 });
      prompt.value = str(j.prompt);
      const deliver = el('input', { type: 'text', placeholder: 'telegram, matrix:!room:server, or none' });
      deliver.value = str(j.deliver).startsWith('stored only') ? '' : str(j.deliver);
      const skills = el('input', { type: 'text', placeholder: 'skills loaded for each run, comma-separated', value: list(j.skills).map(str).join(', ') });
      const model = el('input', { type: 'text', placeholder: 'model or provider:model (empty: the default)', value: str(j.model) });
      const start = { name: name.value, prompt: prompt.value, deliver: deliver.value, skills: skills.value, model: model.value };
      const save = el('button', { type: 'submit', class: 'primary' }, 'Save changes');
      const form = el('form', {
        class: 'form-grid',
        onsubmit: (e) => {
          e.preventDefault();
          // Only what changed is sent (the prompt shown is masked).
          const body = {};
          if (name.value !== start.name) body.name = name.value.trim();
          if (schedule.value.trim()) body.schedule = schedule.value.trim();
          if (prompt.value !== start.prompt) body.prompt = prompt.value.trim();
          if (deliver.value !== start.deliver) body.deliver = deliver.value.trim() || 'none';
          if (skills.value !== start.skills) body.skills = skills.value;
          if (model.value !== start.model) body.model = model.value.trim();
          if (!Object.keys(body).length) { showError('Nothing changed.'); return; }
          busy(save, async () => {
            await api('POST', '/api/jobs/' + encodeURIComponent(id), body);
            showOk(`Job ${str(j.name) || id} changed.`);
            editBox.hidden = true;
            await loadJobs();
          });
        },
      }, field('Name', name), field('Schedule', schedule), field('Prompt', prompt, 'wide'), field('Deliver to', deliver),
      field('Skills', skills), field('Model', model),
      el('div', { class: 'field' }, el('span', null, ' '), el('div', null, save)));
      editBox.replaceChildren(panelHead('Edit ' + (str(j.name) || id), grow(), closeBtn(editBox)), form);
      editBox.hidden = false;
      editBox.scrollIntoView({ block: 'nearest' });
    }

    async function showRuns(j) {
      const id = str(j.id);
      await busy(null, async () => {
        const r = await api('GET', `/api/jobs/${encodeURIComponent(id)}/runs?limit=30`);
        const runs = list(r.runs);
        runsBox.replaceChildren(panelHead('Runs of ' + (str(j.name) || id), grow(), closeBtn(runsBox)),
          runs.length ? table(['started', 'status', 'took', 'delivery', 'output'], runs.map((x) => el('tr', null,
            el('td', { class: 'small' }, text(x.started)), el('td', { class: tone(x.status) }, text(x.status)),
            el('td', null, x.seconds === null || x.seconds === undefined ? '—' : `${num(x.seconds)}s`),
            el('td', { class: 'small' }, text(x.delivery)),
            el('td', { class: 'small', title: str(x.output) || null }, str(x.output).length > 160 ? str(x.output).slice(0, 160) + '…' : text(x.output))))) : empty('No runs yet.'));
        runsBox.hidden = false;
        runsBox.scrollIntoView({ block: 'nearest' });
      });
    }

    async function loadJobs() {
      const r = await getInto(jobsBox, 'Scheduled jobs', '/api/jobs');
      if (!r) return;
      const jobs = list(r.jobs);
      const rows = jobs.map((j) => {
        const id = str(j.id);
        const act = (button, action, done) => busy(button, async () => {
          const res = await api('POST', `/api/jobs/${encodeURIComponent(id)}/${action}`, {});
          showOk(res && res.message ? str(res.message) : `Job ${j.name ? str(j.name) : id} ${done}.`);
          await loadJobs();
        });
        const paused = j.state === 'paused';
        const prompt = str(j.prompt);
        return el('tr', null,
          el('td', { title: prompt || null },
            j.name ? el('div', null, str(j.name)) : null,
            el('div', { class: 'dim small' }, id),
            prompt ? el('div', { class: 'dim small' }, prompt.length > 100 ? prompt.slice(0, 100) + '…' : prompt) : null),
          el('td', null, text(j.schedule)),
          el('td', { class: tone(j.state) }, text(j.state)),
          el('td', null, text(j.next_run)),
          el('td', null, el('span', { class: tone(j.last_status) }, text(j.last_status)),
            j.last_run ? el('div', { class: 'dim small' }, str(j.last_run)) : null,
            el('div', { class: 'dim small' }, `${Number(j.runs) || 0} runs`)),
          el('td', null, text(j.deliver)),
          el('td', { class: 'actions' },
            paused ? null : el('button', { onclick: (e) => act(e.currentTarget, 'run', 'is due now') }, 'Run now'),
            el('button', { class: 'quiet', onclick: () => editJob(j) }, 'Edit'),
            el('button', { class: 'quiet', onclick: () => showRuns(j) }, 'History'),
            paused ? el('button', { onclick: (e) => act(e.currentTarget, 'resume', 'resumed') }, 'Resume')
              : el('button', { onclick: (e) => act(e.currentTarget, 'pause', 'paused') }, 'Pause'),
            confirmButton('Remove', () => act(null, 'remove', 'removed'))));
      });
      jobsBox.replaceChildren(
        panelHead('Scheduled jobs', r.timezone ? el('span', { class: 'dim small' }, 'times in ' + str(r.timezone)) : null,
          grow(), el('button', { class: 'quiet', onclick: loadJobs }, 'Reload')),
        jobs.length ? table(['job', 'schedule', 'state', 'next run', 'last', 'deliver', ''], rows) : empty('No scheduled jobs.'));
    }

    function newJobPanel() {
      const name = el('input', { type: 'text', placeholder: 'optional' });
      const schedule = el('input', { type: 'text', required: true, placeholder: 'every 2h · daily 09:00 · 0 9 * * 1-5 · in 30m' });
      const prompt = el('textarea', { rows: 3, required: true, placeholder: 'What Casper should do each time' });
      const deliver = el('input', { type: 'text', placeholder: 'optional: telegram, matrix:!room:server' });
      const skills = el('input', { type: 'text', placeholder: 'optional: skills, comma-separated' });
      const model = el('input', { type: 'text', placeholder: 'optional: model or provider:model' });
      const submit = el('button', { type: 'submit', class: 'primary' }, 'Create job');
      const result = el('p', { class: 'dim', hidden: true });
      const create = () => busy(submit, async () => {
        const job = await api('POST', '/api/jobs', {
          name: name.value.trim(), schedule: schedule.value.trim(), prompt: prompt.value.trim(), deliver: deliver.value.trim(),
          skills: skills.value.trim(), model: model.value.trim(),
        });
        const j = job.job && typeof job.job === 'object' ? job.job : job;
        const parts = ['Created job', j.name || j.id ? str(j.name || j.id) : null,
          j.schedule ? `(${str(j.schedule)})` : null, j.next_run ? `· next run ${str(j.next_run)}` : null];
        result.textContent = parts.filter(Boolean).join(' ') + '.';
        result.hidden = false;
        name.value = ''; schedule.value = ''; prompt.value = ''; deliver.value = ''; skills.value = ''; model.value = '';
        await loadJobs();
      });
      const form = el('form', { class: 'form-grid', onsubmit: (e) => { e.preventDefault(); create(); } },
        field('Name', name), field('Schedule', schedule), field('Prompt', prompt, 'wide'),
        field('Deliver to', deliver), field('Skills', skills), field('Model', model),
        el('div', { class: 'field' }, el('span', null, ' '), el('div', null, submit)));
      return el('section', { class: 'panel' }, panelHead('New job'), form, result);
    }

    await loadJobs();
  }

  async function loadBoard(box, slug) {
    const r = await getInto(box, 'Board', '/api/kanban' + (slug ? '?board=' + encodeURIComponent(slug) : ''));
    if (!r) return;
    const b = r.board || {};
    const current = str(b.slug) || slug;
    const columns = list(b.columns).map(str);
    const cards = list(r.cards);
    for (const c of cards) if (!columns.includes(str(c.status))) columns.push(str(c.status));
    const boards = list(r.boards).map(str);
    const reload = () => loadBoard(box, current);
    let picker = null;
    if (boards.length > 1) {
      picker = el('select', { 'aria-label': 'Board', onchange: () => loadBoard(box, picker.value) },
        boards.map((s) => el('option', { value: s }, s)));
      picker.value = current;
    }
    const card = (c) => {
      const status = str(c.status);
      const move = el('select', { 'aria-label': 'Move card' },
        el('option', { value: '' }, 'move to…'),
        columns.filter((x) => x !== status).map((x) => el('option', { value: x }, x)));
      move.addEventListener('change', () => {
        const column = move.value;
        if (!column) return;
        move.disabled = true;
        busy(null, async () => {
          await api('POST', `/api/kanban/cards/${encodeURIComponent(str(c.id))}/move`, { column });
          await reload();
        }).finally(() => { move.disabled = false; move.value = ''; });
      });
      const meta = [c.assignee ? str(c.assignee) : 'unassigned'];
      if (c.priority !== null && c.priority !== undefined) meta.push('priority ' + str(c.priority));
      return el('div', { class: 'kcard', title: str(c.description) || null },
        el('div', { class: 'title' }, `#${str(c.id)} ${str(c.title)}`),
        el('div', { class: 'meta' }, meta.join(' · ')),
        move);
    };
    const cols = columns.map((col) => {
      const mine = cards.filter((c) => str(c.status) === col);
      return el('div', { class: 'column' },
        el('h3', null, el('span', null, col), el('span', null, String(mine.length))),
        mine.length ? mine.map(card) : el('p', { class: 'empty small' }, 'empty'));
    });
    box.replaceChildren(
      panelHead('Board' + (b.name ? ' · ' + str(b.name) : ''), grow(), picker,
        el('button', { class: 'quiet', onclick: reload }, 'Reload')),
      cols.length ? el('div', { class: 'board' }, cols) : empty('This board has no columns.'));
  }

  // ---- skills and proposals ---------------------------------------------------

  function diffView(diff) {
    return el('pre', { class: 'diff' }, str(diff).split('\n').map((line) => {
      let cls = null;
      if (line.startsWith('+++') || line.startsWith('---')) cls = 'dim';
      else if (line.startsWith('+')) cls = 'add';
      else if (line.startsWith('-')) cls = 'del';
      else if (line.startsWith('@@')) cls = 'hunk';
      return el('span', { class: cls }, line + '\n');
    }));
  }

  async function viewSkills(page) {
    const skillsBox = el('section', { class: 'panel' }, panelHead('Installed'), loading());
    const skillDetail = el('section', { class: 'panel', hidden: true });
    const propBox = el('section', { class: 'panel' }, panelHead('Proposals'), loading());
    const propDetail = el('section', { class: 'panel', hidden: true });
    const hubBox = el('section', { class: 'panel' });
    const curatorBox = el('section', { class: 'panel' }, panelHead('Curator'), loading());
    page.append(head('Skills'), skillsBox, skillDetail, hubBox, propBox, propDetail, curatorBox);
    hubPanel(hubBox, () => loadSkills());
    loadCurator();

    async function loadCurator() {
      const r = await getInto(curatorBox, 'Curator', '/api/curator');
      if (!r) return;
      const archived = list(r.archived).map(str);
      curatorBox.replaceChildren(panelHead('Curator', el('span', { class: 'dim small' }, 'retires skills nobody uses')),
        kv([['last run', r.last_run], ['runs', r.runs], ['last result', r.last_summary], ['archived skills', archived.join(', ') || null]]));
    }
    const closeBtn = (box) => el('button', { class: 'quiet', onclick: () => { box.hidden = true; } }, 'Close');

    async function openSkill(name) {
      await busy(null, async () => {
        const s = await api('GET', '/api/skills/' + encodeURIComponent(name));
        skillDetail.replaceChildren(
          panelHead(str(s.name) || name, grow(), closeBtn(skillDetail)),
          s.description ? el('p', null, str(s.description)) : null,
          kv([['origin', s.origin], ['path', s.path]]),
          el('pre', null, str(s.body)),
          // The notes kept beside a read-only skill, loaded with it.
          ...(s.notes ? [
            el('h4', null, s.notes_stale
              ? 'Local notes (written for an earlier version of this skill: check them)'
              : 'Local notes'),
            el('pre', null, str(s.notes))] : []));
        skillDetail.hidden = false;
        skillDetail.scrollIntoView({ block: 'nearest' });
      });
    }

    async function openProposal(id) {
      await busy(null, async () => {
        const pr = await api('GET', '/api/proposals/' + encodeURIComponent(id));
        const decide = (verdict) => (e) => busy(e.currentTarget, async () => {
          const res = await api('POST', `/api/proposals/${encodeURIComponent(id)}/${verdict}`, {});
          showOk(str(res.message) || (verdict === 'accept' ? 'Accepted.' : 'Rejected.'));
          propDetail.hidden = true;
          await loadProposals();
          if (verdict === 'accept') await loadSkills();
        });
        // What accepting writes, all of it: a new skill's text and its
        // files, or an update's diff.
        const isNew = str(pr.kind) === 'create';
        const isNotes = str(pr.kind) === 'notes';
        // Notes an update overtook: what goes is shown as a diff.
        const trims = isNotes && pr.trims === true;
        const files = list(pr.files).map((f) => [
          el('h4', null, str(f.path)),
          el('pre', null, str(f.content))]).flat();
        propDetail.replaceChildren(
          panelHead(`${trims ? 'trim the notes on the read-only skill' : isNotes ? 'notes on the read-only skill' : isNew ? 'new skill' : 'update to'} ${str(pr.name)}`.trim() || id, grow(), closeBtn(propDetail)),
          pr.description ? el('p', null, str(pr.description)) : null,
          kv([['id', pr.id || id], ['why', pr.rationale], ['scores', pr.scores]].filter(([, v]) => str(v))),
          (isNew || (isNotes && !trims)) ? el('pre', null, str(pr.body)) : (pr.diff ? diffView(pr.diff) : empty('No diff.')),
          ...files,
          el('div', { class: 'row' },
            el('button', { class: 'primary', onclick: decide('accept') }, 'Accept'),
            el('button', { class: 'danger', onclick: decide('reject') }, 'Reject')));
        propDetail.hidden = false;
        propDetail.scrollIntoView({ block: 'nearest' });
      });
    }

    async function loadProposals() {
      const r = await getInto(propBox, 'Proposals', '/api/proposals');
      if (!r) return;
      const props = list(r.proposals);
      propBox.replaceChildren(panelHead('Proposals'), props.length
        ? table(['proposal', 'kind', 'description', 'scores'], props.map((pr) => el('tr', null,
          el('td', null, el('button', { class: 'link', onclick: () => openProposal(str(pr.id)) }, str(pr.name) || str(pr.id)),
            el('div', { class: 'dim small' }, str(pr.id))),
          el('td', null, text(pr.kind)), el('td', null, text(pr.description)), el('td', null, text(pr.scores)))))
        : empty('No proposals waiting.'));
    }

    async function loadSkills() {
      const r = await getInto(skillsBox, 'Installed', '/api/skills');
      if (!r) return;
      const skills = list(r.skills);
      const toggle = (s) => (e) => busy(e.currentTarget, async () => {
        const verdict = s.enabled === false ? 'enable' : 'disable';
        const res = await api('POST', `/api/skills/${encodeURIComponent(str(s.name))}/${verdict}`, {});
        showOk(str(res.message));
        await loadSkills();
      });
      skillsBox.replaceChildren(panelHead('Installed'), skills.length
        ? table(['name', 'description', 'version', 'origin', 'source', ''], skills.map((s) => el('tr', { class: s.enabled === false ? 'off' : null },
          el('td', null, el('button', { class: 'link', onclick: () => openSkill(str(s.name)) }, str(s.name))),
          el('td', null, text(s.description)), el('td', null, text(s.version)),
          el('td', null, text(s.origin)), el('td', null, text(s.source)),
          el('td', { class: 'actions' }, s.enabled === false
            ? el('button', { onclick: toggle(s) }, 'Turn on')
            : el('button', { class: 'quiet', onclick: toggle(s) }, 'Turn off')))))
        : empty('No skills installed.'));
    }

    loadProposals();
    await loadSkills();
  }

  // Search the skills hub, preview a skill (the scan, its files) and install
  // exactly what was previewed.
  function hubPanel(box, installed) {
    const q = el('input', { type: 'search', placeholder: 'search the hub', 'aria-label': 'Search the hub' });
    const source = el('input', { type: 'text', placeholder: 'or a source: owner/repo/skill, a URL, an archive', spellcheck: 'false', 'aria-label': 'Source' });
    const results = el('div');
    const preview = el('div');
    const showPreview = (src) => busy(null, async () => {
      const p = await api('POST', '/api/hub/preview', { source: src });
      const findings = list(p.findings);
      const force = el('input', { type: 'checkbox' });
      const install = el('button', {
        class: 'primary', disabled: num(p.failures) > 0,
        onclick: (e) => busy(e.currentTarget, async () => {
          const res = await api('POST', '/api/hub/install', { source: src, confirm: str(p.hash), force: force.checked });
          showOk(str(res.message));
          preview.replaceChildren();
          if (installed) await installed();
        }),
      }, p.dangerous ? 'Install despite the findings' : 'Install');
      preview.replaceChildren(el('div', { class: 'notice-box' },
        el('h3', null, `${str(p.name)} ${str(p.version)}`),
        p.description ? el('p', null, str(p.description)) : null,
        kv([['from', `${str(p.source)} (${str(p.kind)})`], ['files', `${list(p.files).length}: ${list(p.files).slice(0, 12).join(', ')}`],
          ['scripts', list(p.scripts).join(', ') || null], ['content hash', p.hash]]),
        list(p.lint).length ? el('ul', { class: 'small' }, list(p.lint).map((l) => el('li', { class: l.severity === 'fail' ? 'bad' : 'warn' }, `lint ${str(l.severity)} ${str(l.field)}: ${str(l.message)}`))) : null,
        findings.length ? table(['level', 'rule', 'where', 'what'], findings.map((f) => el('tr', null,
          el('td', { class: f.level === 'DANGER' ? 'bad' : 'warn' }, text(f.level)), el('td', null, text(f.rule)),
          el('td', { class: 'small' }, `${str(f.file)}${num(f.line) ? ':' + num(f.line) : ''}`), el('td', null, text(f.message))))) : el('p', { class: 'ok' }, 'The scan found nothing.'),
        num(p.failures) ? el('p', { class: 'bad' }, 'It fails the lint: fix it at its source.') : null,
        el('div', { class: 'row' }, p.dangerous ? el('label', { class: 'row' }, force, 'I read the findings') : null, install)));
    });
    const search = el('button', {
      onclick: (e) => busy(e.currentTarget, async () => {
        const r = await api('GET', '/api/hub?q=' + encodeURIComponent(q.value.trim()));
        const hits = list(r.hits);
        results.replaceChildren(
          list(r.errors).length ? el('p', { class: 'warn small' }, list(r.errors).map(str).join('; ')) : null,
          hits.length ? table(['skill', 'about', 'hub', ''], hits.map((h) => el('tr', null,
            el('td', { class: 'small' }, text(h.identifier)), el('td', null, `${str(h.name)}${h.description ? ' — ' + str(h.description) : ''}`),
            el('td', null, text(h.hub)), el('td', { class: 'actions' }, el('button', { onclick: () => showPreview(str(h.identifier)) }, 'Preview')))))
            : empty('Nothing found.'));
      }),
    }, 'Search');
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') search.click(); });
    box.replaceChildren(panelHead('Install from the hub'),
      el('p', { class: 'dim small' }, 'Nothing is installed without a preview: the same checks and scan as `casper skills install`.'),
      el('div', { class: 'row' }, q, search), results,
      el('div', { class: 'row' }, source, el('button', { onclick: () => { if (source.value.trim()) showPreview(source.value.trim()); } }, 'Preview')),
      preview);
  }

  // ---- charts (plain SVG; one series each, the accent; text in text tokens) ----

  const SVGNS = 'http://www.w3.org/2000/svg';
  function svg(tag, attrs, ...children) {
    const node = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v !== null && v !== undefined && v !== false) node.setAttribute(k, String(v));
    }
    for (const c of children) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  const fmt = (v) => num(v).toLocaleString('en-US');
  const compact = (v) => {
    const n = num(v);
    if (n >= 1e9) return (n / 1e9).toFixed(1).replace(/\.0$/, '') + 'B';
    if (n >= 1e6) return (n / 1e6).toFixed(1).replace(/\.0$/, '') + 'M';
    if (n >= 1e4) return (n / 1e3).toFixed(0) + 'K';
    return fmt(n);
  };
  const usd = (v) => (v === null || v === undefined ? '—' : '$' + num(v).toFixed(num(v) < 1 ? 4 : 2));

  // A bar with a 4px rounded data-end and a square base (x, y: top-left).
  function barPath(x, y, w, h, horizontal) {
    const r = Math.min(4, horizontal ? h / 2 : w / 2, horizontal ? w : h);
    if (h <= 0 || w <= 0) return '';
    if (horizontal) {
      return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
    }
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  function kpi(label, value, detail) {
    return el('div', { class: 'kpi' },
      el('div', { class: 'kpi-label' }, label),
      el('div', { class: 'kpi-value' }, value),
      detail ? el('div', { class: 'kpi-detail dim small' }, detail) : null);
  }

  // Columns over time: [{label, value, title}], one series.
  function columnChart(points, caption) {
    if (!points.length) return empty('Nothing in this window.');
    const height = 160;
    const top = 16;
    const bottom = 22;
    const slot = Math.max(8, Math.min(32, Math.floor(720 / points.length)));
    const barW = Math.min(24, Math.max(3, slot - 2));
    const width = Math.max(240, points.length * slot + 40);
    const max = Math.max(1, ...points.map((p) => num(p.value)));
    const plot = height - top - bottom;
    const chart = svg('svg', { class: 'chart', viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': caption, preserveAspectRatio: 'xMinYMin meet' });
    chart.append(svg('line', { class: 'axis', x1: 32, y1: top + plot + 0.5, x2: width - 4, y2: top + plot + 0.5 }));
    chart.append(svg('text', { class: 'tick', x: 28, y: top + 4, 'text-anchor': 'end' }, compact(max)));
    chart.append(svg('text', { class: 'tick', x: 28, y: top + plot, 'text-anchor': 'end' }, '0'));
    points.forEach((p, i) => {
      const v = num(p.value);
      const h = Math.round((v / max) * plot);
      const x = 36 + i * slot + Math.floor((slot - barW) / 2);
      const g = svg('g', { class: 'mark' }, svg('title', null, p.title || `${p.label}: ${fmt(v)}`));
      // The hit target is the whole slot, taller than the bar.
      g.append(svg('rect', { class: 'hit', x: 36 + i * slot, y: top, width: slot, height: plot }));
      if (h > 0) g.append(svg('path', { class: 'bar', d: barPath(x, top + plot - h, barW, h, false) }));
      chart.append(g);
    });
    const first = points[0].label;
    const last = points[points.length - 1].label;
    chart.append(svg('text', { class: 'tick', x: 36, y: height - 6 }, first));
    if (points.length > 1) chart.append(svg('text', { class: 'tick', x: width - 4, y: height - 6, 'text-anchor': 'end' }, last));
    return el('div', { class: 'chart-wrap' }, chart);
  }

  // Horizontal bars: [{label, value, text}], one series, value at the tip.
  function barList(rows, unit) {
    if (!rows.length) return empty('Nothing in this window.');
    const rowH = 26;
    const labelW = 170;
    const width = 560;
    const max = Math.max(1, ...rows.map((r) => num(r.value)));
    const span = width - labelW - 90;
    const chart = svg('svg', { class: 'chart bars', viewBox: `0 0 ${width} ${rows.length * rowH + 4}`, role: 'img', 'aria-label': unit });
    rows.forEach((r, i) => {
      const y = i * rowH + 4;
      const w = Math.max(r.value > 0 ? 2 : 0, Math.round((num(r.value) / max) * span));
      const label = str(r.label);
      const g = svg('g', { class: 'mark' }, svg('title', null, `${label}: ${r.text || fmt(r.value)} ${unit}`));
      g.append(svg('rect', { class: 'hit', x: 0, y, width, height: rowH - 2 }));
      g.append(svg('text', { class: 'label', x: labelW - 8, y: y + 15, 'text-anchor': 'end' }, label.length > 24 ? label.slice(0, 23) + '…' : label));
      if (w > 0) g.append(svg('path', { class: 'bar', d: barPath(labelW, y + 4, w, 14, true) }));
      g.append(svg('text', { class: 'value', x: labelW + w + 6, y: y + 15 }, r.text || fmt(r.value)));
      chart.append(g);
    });
    return el('div', { class: 'chart-wrap' }, chart);
  }

  // The same rows as a table, for reading exact values.
  const asTable = (headers, rows) => el('details', { class: 'as-table' }, el('summary', null, 'Show as a table'),
    table(headers, rows.map((r) => el('tr', null, r.map((c) => el('td', null, text(c)))))));

  // ---- analytics ----------------------------------------------------------------

  async function viewAnalytics(page) {
    const days = el('select', { 'aria-label': 'Window' }, [7, 30, 90, 365].map((n) => el('option', { value: String(n) }, `last ${n} days`)));
    days.value = '30';
    const box = el('div', { class: 'stack' }, loading());
    page.append(head('Analytics', grow(), days, el('button', { onclick: () => load() }, 'Refresh')), box);

    async function load() {
      const r = await api('GET', '/api/analytics?days=' + encodeURIComponent(days.value));
      const s = r.sessions || {};
      const m = r.messages || {};
      const t = r.tokens || {};
      const c = r.cost || {};
      const a = r.approvals || {};
      const daily = list(r.days_active).map((d) => ({
        label: str(d.day).slice(5), value: num(d.user_messages),
        title: `${str(d.day)}: ${fmt(d.user_messages)} messages, ${fmt(d.sessions)} sessions`,
      }));
      const models = list(r.models);
      const tools = list(r.tools).slice(0, 12);
      const origins = list((r.sessions || {}).by_origin);
      const busiest = list(r.days_active).slice().sort((x, y) => num(y.user_messages) - num(x.user_messages)).slice(0, 5);
      box.replaceChildren(
        el('div', { class: 'kpis' },
          kpi('sessions', fmt(s.active), `${fmt(s.new)} new`),
          kpi('messages', fmt(num(m.user) + num(m.assistant)), `${fmt(m.user)} from you · ${fmt(m.tool)} tool results`),
          kpi('tokens', compact(num(t.prompt) + num(t.completion)), `${compact(t.prompt)} in · ${compact(t.completion)} out`),
          kpi('cost now', usd(c.usd_at_current_prices), `${usd(c.usd_recorded)} when spent` + (num(c.unpriced_turns) ? ` · ${fmt(c.unpriced_turns)} turns unpriced` : '')),
          kpi('approvals', fmt(num(a.auto) + num(a.asked)), `${fmt(a.auto)} automatic · ${a.asked === null || a.asked === undefined ? '?' : fmt(a.asked)} asked · ${fmt(num(a.refused) + num(a.refused_by_policy))} refused`)),
        panel('Messages per day', columnChart(daily, 'Messages you sent per day'),
          asTable(['day', 'messages', 'sessions'], list(r.days_active).map((d) => [d.day, fmt(d.user_messages), fmt(d.sessions)]))),
        el('div', { class: 'cols' },
          panel('Models (turns)', barList(models.map((x) => ({ label: x.model, value: num(x.turns), text: `${fmt(x.turns)} · ${usd(x.usd_at_current_prices)}` })), 'turns'),
            asTable(['model', 'turns', 'prompt', 'completion', 'cached', 'cost now'], models.map((x) => [x.model, fmt(x.turns), fmt(x.prompt_tokens), fmt(x.completion_tokens), fmt(x.cached_tokens), usd(x.usd_at_current_prices)]))),
          panel('Tools (calls)', barList(tools.map((x) => ({ label: x.tool, value: num(x.calls) })), 'calls'),
            asTable(['tool', 'calls'], list(r.tools).map((x) => [x.tool, fmt(x.calls)])))),
        el('div', { class: 'cols' },
          panel('Approvals', barList([
            { label: 'automatic', value: num(a.auto) },
            { label: 'asked a person', value: num(a.asked) },
            { label: 'refused', value: num(a.refused) },
            { label: 'refused by policy', value: num(a.refused_by_policy) },
          ], 'calls')),
          panel('Where sessions came from', barList(origins.map((o) => ({ label: o.origin, value: num(o.sessions) })), 'sessions'))),
        panel('Busiest days', busiest.length ? table(['day', 'messages', 'sessions'], busiest.map((d) => el('tr', null,
          el('td', null, text(d.day)), el('td', null, fmt(d.user_messages)), el('td', null, fmt(d.sessions))))) : empty('No activity.')));
    }
    days.addEventListener('change', () => busy(null, load));
    await load();
  }

  // ---- MCP ------------------------------------------------------------------------

  async function viewMcp(page) {
    const box = el('section', { class: 'panel' }, panelHead('Servers'), loading());
    const addBox = el('section', { class: 'panel' });
    page.append(head('MCP servers', grow(), el('button', { onclick: () => load() }, 'Refresh')), box, addBox);

    async function act(button, name, action) {
      await busy(button, async () => {
        const res = await api('POST', `/api/mcp/${encodeURIComponent(name)}/${action}`, {});
        showOk(str(res.message) || 'Done.');
        await load();
      });
    }

    function loginNotice(name, notice) {
      if (!notice) return null;
      const out = el('div', { class: 'notice-box' });
      if (notice.url) {
        const paste = el('input', { type: 'text', placeholder: 'the address the browser ended on (if it did not come back by itself)', spellcheck: 'false' });
        out.append(
          el('p', null, 'Open this address to sign in: ', el('a', { href: str(notice.url), target: '_blank', rel: 'noopener noreferrer' }, 'sign in to ' + name)),
          el('p', { class: 'dim small' }, `The browser returns to ${str(notice.redirect_uri)} on the machine Casper runs on. From another machine it ends on an error page: paste that page's address here.`),
          el('div', { class: 'row' }, paste, el('button', {
            onclick: (e) => busy(e.currentTarget, async () => {
              const res = await api('POST', `/api/mcp/${encodeURIComponent(name)}/paste`, { url: paste.value.trim() });
              paste.value = '';
              showOk(str(res.message));
              setTimeout(load, 2000);
            }),
          }, 'Send')));
      } else if (notice.code) {
        out.append(el('p', null, 'Open ', el('a', { href: str(notice.device_uri), target: '_blank', rel: 'noopener noreferrer' }, str(notice.device_uri)),
          ' and enter the code ', el('code', null, str(notice.code))));
      } else if (notice.ignored) {
        out.append(el('p', { class: 'warn' }, 'Ignored: ' + str(notice.ignored)));
      }
      return out;
    }

    async function load() {
      const r = await getInto(box, 'Servers', '/api/mcp');
      if (!r) return;
      const servers = list(r.servers);
      const rows = servers.map((s) => {
        const name = str(s.name);
        const tools = list(s.tools);
        const login = s.login || {};
        const actions = [
          s.enabled ? el('button', { onclick: (e) => act(e.currentTarget, name, 'refresh') }, 'Refresh') : null,
          s.enabled && s.auth === 'oauth' ? el('button', {
            onclick: (e) => busy(e.currentTarget, async () => {
              await api('POST', `/api/mcp/${encodeURIComponent(name)}/login`, {});
              await load();
            }),
          }, 'Sign in') : null,
          s.auth === 'oauth' ? el('button', { class: 'quiet', onclick: (e) => act(e.currentTarget, name, 'logout') }, 'Sign out') : null,
          s.enabled ? el('button', { class: 'quiet', onclick: (e) => act(e.currentTarget, name, 'disable') }, 'Turn off')
            : el('button', { onclick: (e) => act(e.currentTarget, name, 'enable') }, 'Turn on'),
          confirmButton('Remove', () => act(null, name, 'remove')),
        ];
        return el('tr', null,
          el('td', null, el('div', null, name), login.outcome ? el('div', { class: 'small ' + (tone(login.outcome) || 'dim') }, str(login.outcome)) : null,
            login.notice && !login.outcome ? loginNotice(name, login.notice) : null),
          el('td', { class: 'small' }, text(s.transport)),
          el('td', null, text(s.auth)),
          el('td', { class: tone(s.status) }, text(s.status)),
          el('td', null, tools.length ? el('details', null, el('summary', null, `${tools.length} tools`),
            el('ul', { class: 'plain small' }, tools.map((t) => el('li', { title: str(t.description) || null }, str(t.name))))) : '—'),
          el('td', { class: 'actions' }, actions));
      });
      const pluginServers = list(r.plugin_servers).map((p) => str(p.name));
      box.replaceChildren(panelHead('Servers', r.file ? el('span', { class: 'dim small' }, str(r.file)) : null, grow(),
        el('button', { class: 'quiet', onclick: load }, 'Reload')),
      servers.length ? table(['server', 'connects to', 'auth', 'status', 'tools', ''], rows) : empty('No MCP servers configured.'),
      pluginServers.length ? el('p', { class: 'dim small' }, 'From plugins (managed with the plugin): ' + pluginServers.join(', ')) : null,
      el('p', { class: 'dim small' }, 'Changes apply to new conversations; a running gateway picks them up when it restarts.'));
      renderAdd(list(r.catalog));
    }

    function renderAdd(catalog) {
      const name = el('input', { type: 'text', placeholder: 'name (or a catalog name)', list: 'mcp-catalog', required: true, spellcheck: 'false' });
      const datalist = el('datalist', { id: 'mcp-catalog' }, catalog.map((c) => el('option', { value: str(c.name) }, str(c.description))));
      const kind = el('select', { 'aria-label': 'Kind' }, el('option', { value: 'catalog' }, 'from the catalog'),
        el('option', { value: 'url' }, 'remote (URL)'), el('option', { value: 'command' }, 'local (command)'));
      const target = el('input', { type: 'text', placeholder: 'https://… or a program', spellcheck: 'false' });
      const args = el('input', { type: 'text', placeholder: 'arguments (space-separated)', spellcheck: 'false' });
      const oauth = el('input', { type: 'checkbox' });
      const submit = el('button', { type: 'submit', class: 'primary' }, 'Add server');
      const form = el('form', {
        class: 'form-grid',
        onsubmit: (e) => {
          e.preventDefault();
          const body = { name: name.value.trim() };
          if (kind.value === 'url') { body.url = target.value.trim(); if (oauth.checked) body.auth = 'oauth'; }
          if (kind.value === 'command') { body.command = target.value.trim(); body.args = args.value.trim() ? args.value.trim().split(/\s+/) : []; }
          busy(submit, async () => {
            const res = await api('POST', '/api/mcp', body);
            showOk(str(res.message) || 'Added.');
            name.value = ''; target.value = ''; args.value = ''; oauth.checked = false;
            await load();
          });
        },
      }, field('Name', name), field('Kind', kind), field('URL or program', target), field('Arguments', args),
      el('label', { class: 'field' }, el('span', null, 'Sign-in'), el('span', { class: 'row' }, oauth, 'OAuth (remote servers)')),
      el('div', { class: 'field' }, el('span', null, ' '), el('div', null, submit)));
      addBox.replaceChildren(panelHead('Add a server'), datalist,
        el('p', { class: 'dim small' }, 'Secrets never go here: save them in Config → Secrets and write ${NAME} in headers or environment (edit mcp.json for those).'), form);
    }
    await load();
  }

  // ---- channels ---------------------------------------------------------------------

  async function viewChannels(page) {
    const box = el('div', { class: 'stack' }, loading());
    page.append(head('Channels', grow(), el('button', { onclick: () => load() }, 'Refresh')), box);

    function platformPanel(p) {
      const platform = str(p.platform);
      const settings = list(p.settings).map((s) => {
        const key = str(s.key);
        let input;
        if (key === 'progress') {
          input = el('select', { 'aria-label': key }, ['', 'off', 'new', 'all', 'verbose'].map((v) => el('option', { value: v }, v || 'default')));
          input.value = str(s.value);
        } else if (key === 'require_mention') {
          input = el('select', { 'aria-label': key }, ['', 'on', 'off'].map((v) => el('option', { value: v }, v || 'default')));
          input.value = ['true', 'yes', '1', 'on'].includes(str(s.value).toLowerCase()) ? 'on' : (str(s.value) ? 'off' : '');
        } else {
          input = el('input', { type: 'text', value: str(s.value), placeholder: 'not set', spellcheck: 'false', 'aria-label': key });
        }
        const save = el('button', {
          onclick: (e) => busy(e.currentTarget, async () => {
            const res = await api('POST', `/api/channels/${platform}`, { key, value: input.value });
            showOk(str(res.message));
            await load();
          }),
        }, 'Save');
        const effective = s.effective !== null && s.effective !== undefined && str(s.effective) !== str(s.value)
          ? el('span', { class: 'warn small' }, `in effect: ${str(s.effective)} ($${str(s.variable)})`) : el('span', { class: 'dim small' }, '$' + str(s.variable));
        return el('tr', null, el('td', null, el('code', null, key.replace(/_/g, ' '))), el('td', null, input), el('td', null, effective), el('td', { class: 'actions' }, save));
      });
      const secretName = el('select', { 'aria-label': 'Secret' }, list(p.secrets).map((s) => el('option', { value: str(s.name) }, str(s.name))));
      const secretValue = el('input', { type: 'password', autocomplete: 'new-password', placeholder: 'value (never shown again)', 'aria-label': 'Value' });
      const secretBtn = el('button', { type: 'submit', class: 'primary' }, 'Save secret');
      const secretForm = el('form', {
        class: 'row',
        onsubmit: (e) => {
          e.preventDefault();
          const body = { name: secretName.value, value: secretValue.value };
          secretValue.value = '';
          busy(secretBtn, async () => {
            const res = await api('POST', `/api/channels/${platform}/secret`, body);
            showOk(str(res.message));
            await load();
          });
        },
      }, secretName, secretValue, secretBtn);
      return el('section', { class: 'panel' },
        panelHead(platform, el('span', { class: 'tag ' + (p.configured ? 'ok' : '') }, p.configured ? 'configured' : 'not configured'),
          p.pairing ? el('span', { class: 'tag' }, 'pairing on') : null),
        table(['setting', 'value', '', ''], settings),
        el('div', { class: 'secrets-line' }, list(p.secrets).map((s) => el('span', { class: 'tag ' + (s.set ? 'ok' : '') }, `${str(s.name)}: ${s.set ? 'set' : 'not set'}`))),
        secretForm);
    }

    async function load() {
      const r = await api('GET', '/api/channels');
      const decide = (code, platform, verdict) => (e) => busy(e.currentTarget, async () => {
        const res = await api('POST', `/api/pairing/${encodeURIComponent(code)}/${verdict}`, { platform });
        showOk(str(res.message));
        await load();
      });
      const pending = list(r.pending);
      const approved = list(r.approved);
      box.replaceChildren(
        r.note ? el('p', { class: 'dim' }, str(r.note)) : null,
        ...list(r.platforms).map(platformPanel),
        panel('Pairing requests', pending.length ? table(['code', 'platform', 'user', 'expires', ''], pending.map((p) => el('tr', null,
          el('td', null, el('code', null, str(p.code))), el('td', null, text(p.platform)), el('td', null, text(p.user)), el('td', { class: 'small' }, text(p.expires)),
          el('td', { class: 'actions' }, el('button', { class: 'primary', onclick: decide(str(p.code), str(p.platform), 'approve') }, 'Approve'),
            el('button', { class: 'danger', onclick: decide(str(p.code), str(p.platform), 'deny') }, 'Deny')))))
          : empty('No codes waiting.'),
        approved.length ? el('details', null, el('summary', null, `${approved.length} approved by pairing`),
          table(['platform', 'user', 'when', 'by'], approved.map((a) => el('tr', null, el('td', null, text(a.platform)), el('td', null, text(a.user)),
            el('td', { class: 'small' }, text(a.at)), el('td', null, text(a.by)))))) : null));
    }
    await load();
  }

  // ---- gateway -----------------------------------------------------------------------

  async function viewGateway(page) {
    const box = el('section', { class: 'panel' }, panelHead('Gateway'), loading());
    const profiles = el('section', { class: 'panel' });
    const logs = el('pre', { class: 'logs' });
    page.append(head('Gateway', grow(), el('button', { onclick: () => load() }, 'Refresh')), box, profiles,
      panel('Gateway log', el('div', { class: 'row' }, el('button', { class: 'quiet', onclick: () => loadLogs() }, 'Reload'),
        el('span', { class: 'dim small' }, 'the last 200 lines, secrets masked')), logs));

    const control = (verb) => async (button) => busy(button, async () => {
      const res = await api('POST', '/api/gateway/' + verb, {});
      showOk(str(res.message));
      await load();
    });

    async function loadLogs() {
      try {
        const r = await api('GET', '/api/logs?source=gateway&lines=200');
        const rows = list(r.lines).map(str);
        logs.textContent = rows.length ? rows.join('\n') : '(empty)';
        logs.scrollTop = logs.scrollHeight;
      } catch (e) {
        logs.textContent = e.message;
      }
    }

    async function load() {
      const r = await getInto(box, 'Gateway', '/api/gateway');
      if (!r) return;
      const t = r.this || {};
      const stop = confirmButton('Stop', () => control('stop')(null));
      box.replaceChildren(panelHead('Gateway', el('span', { class: tone(t.state) || 'dim' }, text(t.state))),
        kv([['service', r.summary], ['unit', t.unit], ['platforms', list(t.platforms).join(', ') || null],
          ['running', list(t.running).map((p) => `pid ${p.pid} (${str(p.what)})`).join(', ') || null], ['boot prompt', r.boot_prompt]]),
        r.installed ? el('div', { class: 'row' },
          el('button', { class: 'primary', onclick: (e) => control('start')(e.currentTarget) }, 'Start'),
          el('button', { onclick: (e) => control('restart')(e.currentTarget) }, 'Restart'), stop)
          : el('p', { class: 'dim' }, 'No gateway service is installed for this profile: `casper gateway install` sets one up.'));
      const rows = list(r.profiles);
      profiles.replaceChildren(panelHead('Every profile'), rows.length ? table(['profile', 'state', 'service', 'platforms'], rows.map((p) => el('tr', null,
        el('td', null, str(p.profile) + (p.current ? ' (this)' : '')), el('td', { class: tone(p.state) }, text(p.state)),
        el('td', { class: 'small' }, p.service ? `${str(p.unit)} (${str(p.service)})` : 'none'), el('td', null, list(p.platforms).join(', ') || '—'))))
        : empty('No profile has a gateway.'));
    }
    loadLogs();
    await load();
  }

  // ---- hooks ---------------------------------------------------------------------------

  async function viewHooks(page) {
    const box = el('section', { class: 'panel' }, panelHead('Hooks'), loading());
    const testBox = el('section', { class: 'panel' });
    const out = el('div');
    page.append(head('Hooks', grow(), el('button', { onclick: () => load() }, 'Refresh')), box, testBox);

    async function load() {
      const r = await getInto(box, 'Hooks', '/api/hooks');
      if (!r) return;
      const hooks = list(r.hooks);
      const hooksTable = hooks.length ? table(['#', 'event', 'command', 'tools', 'timeout', 'from', 'consent'], hooks.map((h) => el('tr', null,
        el('td', null, text(h.number)), el('td', null, el('code', null, str(h.event))), el('td', { class: 'small' }, el('code', null, str(h.command))),
        el('td', null, list(h.tools).join(', ') || 'all'), el('td', null, `${num(h.timeout)}s${h.block_on_error ? ', blocks on failure' : ''}`),
        el('td', null, text(h.source)), el('td', { class: h.runs ? 'ok' : 'bad' }, text(h.consent)))))
        : empty('No hooks: [[hooks]] in config.toml runs your commands on events.');
      const webhooks = list(r.webhooks);
      box.replaceChildren(panelHead('Hooks'), hooksTable,
        el('p', { class: 'dim small' }, str(r.note)),
        panelHead('Event webhooks'),
        webhooks.length ? table(['URL', 'events', 'retries'], webhooks.map((w) => el('tr', null,
          el('td', null, text(w.url)), el('td', null, list(w.events).join(', ') || 'every event'), el('td', null, text(w.retries)))))
          : empty('No event webhooks ([[event_webhooks]] in config.toml).'),
        list(r.problems).length ? el('ul', { class: 'bad' }, list(r.problems).map((p) => el('li', null, str(p)))) : null);
      const event = el('select', { 'aria-label': 'Event' }, list(r.events).map((e) => el('option', { value: str(e) }, str(e))));
      const tool = el('input', { type: 'text', value: 'bash', 'aria-label': 'Tool', spellcheck: 'false' });
      const run = el('button', {
        class: 'primary',
        onclick: (e) => busy(e.currentTarget, async () => {
          const res = await api('POST', '/api/hooks/test', { event: event.value, tool: tool.value.trim() || 'bash' });
          const results = list(res.results);
          out.replaceChildren(results.length ? table(['command', 'outcome', 'output'], results.map((x) => el('tr', null,
            el('td', { class: 'small' }, el('code', null, str(x.command))), el('td', { class: x.broken ? 'bad' : 'ok' }, text(x.outcome)),
            el('td', { class: 'small' }, [x.stdout ? el('div', null, 'stdout: ' + str(x.stdout)) : null, x.stderr ? el('div', null, 'stderr: ' + str(x.stderr)) : null]))))
            : empty(`No hooks for ${str(res.event)}.`),
          el('details', null, el('summary', null, 'The made-up event'), el('pre', null, JSON.stringify(res.payload, null, 2))));
        }),
      }, 'Run the hooks');
      testBox.replaceChildren(panelHead('Try an event'),
        el('p', { class: 'dim small' }, 'Runs the hooks of one event exactly as a real one would, with a made-up event.'),
        el('div', { class: 'row' }, event, tool, run), out);
    }
    await load();
  }

  // ---- plugins ---------------------------------------------------------------------------

  async function viewPlugins(page) {
    const box = el('section', { class: 'panel' }, panelHead('Plugins'), loading());
    const pagesBox = el('section', { class: 'panel' });
    page.append(head('Plugins', grow(), el('button', { onclick: () => load() }, 'Refresh')), pagesBox, box);
    async function load() {
      const r = await getInto(box, 'Plugins', '/api/plugins');
      if (!r) return;
      const plugins = list(r.plugins);
      box.replaceChildren(panelHead('Installed'), plugins.length ? table(['plugin', 'version', 'status', 'source', 'permissions'], plugins.map((p) => el('tr', null,
        el('td', null, el('div', null, str(p.name)), p.description ? el('div', { class: 'dim small' }, str(p.description)) : null),
        el('td', null, text(p.version)), el('td', { class: tone(p.status) }, text(p.status)), el('td', { class: 'small' }, text(p.source)),
        el('td', null, el('details', null, el('summary', null, 'show'), el('pre', { class: 'small' }, list(p.permissions).map(str).join('\n')))))))
        : empty('No plugins (`casper plugins install <source>`).'),
      el('p', { class: 'dim small' }, 'Install, enable and remove plugins with `casper plugins`, where their permissions are shown before you say yes.'));
      const pages = list(r.pages);
      pagesBox.replaceChildren(panelHead('Plugin pages'), pages.length
        ? el('ul', { class: 'plain' }, pages.map((p) => el('li', null,
          p.url ? el('a', { href: str(p.url), target: '_blank', rel: 'noopener noreferrer' }, str(p.title)) : str(p.title),
          el('span', { class: 'dim small' }, ` — plugin ${str(p.plugin)}`))))
        : empty('No enabled plugin adds a page.'),
      el('p', { class: 'dim small' }, 'Plugin pages run sandboxed in an origin of their own: they cannot use your sign-in or change anything here.'));
    }
    await load();
  }

  // ---- profiles ------------------------------------------------------------------------------

  async function viewProfiles(page) {
    const box = el('section', { class: 'panel' }, panelHead('Profiles'), loading());
    page.append(head('Profiles'), box);
    async function load() {
      const r = await getInto(box, 'Profiles', '/api/profiles');
      if (!r) return;
      const switchTo = (name, write) => async (e) => {
        let body = { name };
        if (write) {
          const typed = el('input', { type: 'text', placeholder: name, spellcheck: 'false', 'aria-label': 'Profile name' });
          const go = el('button', {
            class: 'danger',
            onclick: (ev) => busy(ev.currentTarget, async () => {
              body = { name, write: true, confirm: typed.value.trim() };
              const res = await api('POST', '/api/profiles/switch', body);
              showOk(str(res.message));
              await refreshSession();
              await load();
            }),
          }, 'Change it from here');
          box.append(el('div', { class: 'notice-box' }, el('p', null, `Changes made while profile ${name} is shown go to it (its settings, jobs, skills, memory). Type its name to confirm.`), el('div', { class: 'row' }, typed, go)));
          typed.focus();
          return;
        }
        await busy(e.currentTarget, async () => {
          const res = await api('POST', '/api/profiles/switch', body);
          showOk(str(res.message));
          await refreshSession();
          await load();
        });
      };
      box.replaceChildren(panelHead('Profiles', el('span', { class: 'dim small' }, `dashboard started in ${str(r.started)}`)),
        r.other ? el('div', { class: 'row' }, el('p', { class: r.write ? 'warn' : 'dim' }, `Showing ${str(r.shown)}${r.write ? ' — changes go to it' : ', read-only'}. Chat stays with ${str(r.started)}.`),
          el('button', { class: 'primary', onclick: switchTo(str(r.started), false) }, 'Back to ' + str(r.started))) : null,
        table(['profile', 'home', 'gateway', ''], list(r.profiles).map((p) => {
          const name = str(p.name);
          const shown = name === str(r.shown);
          return el('tr', null, el('td', null, name + (shown ? ' (shown)' : '')), el('td', { class: 'small' }, text(p.home)), el('td', { class: 'small' }, text(p.gateway)),
            el('td', { class: 'actions' }, shown && !(r.other && !r.write) ? null : name === str(r.started)
              ? el('button', { class: 'primary', onclick: switchTo(name, false) }, 'Back to this one')
              : [el('button', { onclick: switchTo(name, false) }, 'Show (read-only)'), el('button', { class: 'quiet', onclick: switchTo(name, true) }, 'Show and change…')]));
        })));
    }
    await load();
  }

  // ---- memory -----------------------------------------------------------------

  async function viewMemory(page) {
    page.append(head('Memory'));
    const r = await api('GET', '/api/memory');
    const grid = el('div', { class: 'cols' });
    for (const [scope, about] of [['memory', 'what Casper keeps in mind'], ['user', 'what Casper knows about you']]) {
      const box = el('section', { class: 'panel' });
      grid.append(box);
      memoryPanel(box, scope, about, r[scope] || {});
    }
    page.append(grid);
  }

  function memoryPanel(box, scope, about, data) {
    const entries = list(data.entries).map(str);
    const used = Number(data.used) || 0;
    const limit = Number(data.limit) || 0;
    const ratio = limit ? used / limit : 0;
    const edit = (body, button) => busy(button, async () => {
      const next = await api('POST', '/api/memory/' + scope, body);
      memoryPanel(box, scope, about, next || {});
    });

    // Indices sent to the API are 0-based; the list shows 1-based numbers.
    const entry = (words, index) => {
      const li = el('li');
      const view = () => li.replaceChildren(
        el('div', { class: 'entry-text' }, words),
        el('div', { class: 'row' },
          el('button', { class: 'quiet', onclick: editing }, 'Edit'),
          confirmButton('Remove', () => edit({ action: 'remove', index }))));
      const editing = () => {
        const area = el('textarea', { rows: Math.min(12, Math.max(2, words.split('\n').length + 1)) });
        area.value = words;
        li.replaceChildren(area, el('div', { class: 'row' },
          el('button', { class: 'primary', onclick: (e) => edit({ action: 'replace', index, text: area.value.trim() }, e.currentTarget) }, 'Save'),
          el('button', { class: 'quiet', onclick: view }, 'Cancel')));
        area.focus();
      };
      view();
      return li;
    };

    const addArea = el('textarea', { rows: 2, placeholder: 'A new entry' });
    const addBtn = el('button', {
      class: 'primary',
      onclick: (e) => {
        const words = addArea.value.trim();
        if (words) edit({ action: 'add', text: words }, e.currentTarget);
      },
    }, 'Add entry');
    box.replaceChildren(
      panelHead(str(data.file) || scope, el('span', { class: 'dim small' }, about), grow(),
        el('span', { class: 'dim small' }, `${used} / ${limit} characters`)),
      el('progress', { max: limit || 1, value: Math.min(used, limit || 1), class: ratio >= 1 ? 'full' : ratio >= 0.85 ? 'high' : null }),
      entries.length ? el('ol', { class: 'entries' }, entries.map(entry)) : empty('No entries.'),
      el('div', { class: 'stack' }, addArea, el('div', { class: 'row' }, addBtn)));
  }

  // ---- config -----------------------------------------------------------------

  async function viewConfig(page) {
    const settings = el('section', { class: 'panel' }, panelHead('Settings'), loading());
    const secrets = el('section', { class: 'panel' }, panelHead('Secrets'));
    page.append(head('Config'), settings, secrets);
    const ui = { filter: '', all: false };

    async function load() {
      const r = await api('GET', '/api/config');
      renderSettings(r);
      renderSecrets(r);
    }

    function row(k) {
      const key = str(k.key);
      const hasValue = k.value !== null && k.value !== undefined;
      const input = el('input', {
        class: 'value', type: k.secret ? 'password' : 'text', spellcheck: 'false',
        autocomplete: k.secret ? 'new-password' : 'off', 'aria-label': key,
        placeholder: k.secret ? (hasValue ? str(k.value) + ' (type a new value)' : 'secret') : 'not set',
        value: k.secret || !hasValue ? '' : str(k.value),
      });
      const save = el('button', {
        onclick: (e) => {
          const value = input.value;
          if (k.secret && !value) { showError('Type the new value first.'); return; }
          busy(e.currentTarget, async () => {
            const res = await api('POST', '/api/config', { key, value });
            showOk(str(res.message) || `Saved ${key}.`);
            await load();
          });
        },
      }, 'Save');
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') save.click(); });
      const unset = el('button', {
        class: 'danger', disabled: !hasValue,
        onclick: (e) => busy(e.currentTarget, async () => {
          const res = await api('POST', '/api/config/unset', { key });
          showOk(str(res.message) || `Unset ${key}.`);
          await load();
        }),
      }, 'Unset');
      let note = null;
      if (k.env !== null && k.env !== undefined) {
        note = el('span', { class: 'warn small' }, `overridden by $${str(k.variable)}=${str(k.env)}`);
      } else if (k.variable) {
        note = el('span', { class: 'dim small' }, '$' + str(k.variable));
      }
      return el('tr', null, el('td', null, el('code', null, key)), el('td', null, input),
        el('td', null, note), el('td', { class: 'actions' }, save, unset));
    }

    function renderSettings(r) {
      const keys = list(r.keys);
      const filter = el('input', { type: 'search', placeholder: 'filter keys', value: ui.filter, 'aria-label': 'Filter keys' });
      const all = el('input', { type: 'checkbox', checked: ui.all });
      const tbody = el('tbody');
      const draw = () => {
        ui.filter = filter.value;
        ui.all = all.checked;
        const words = ui.filter.trim().toLowerCase();
        const shown = keys.filter((k) => {
          if (words) return str(k.key).toLowerCase().includes(words);
          return ui.all || (k.value !== null && k.value !== undefined) || (k.env !== null && k.env !== undefined);
        });
        tbody.replaceChildren(...(shown.length ? shown.map(row)
          : [el('tr', null, el('td', { colspan: 4, class: 'empty' }, 'No keys to show.'))]));
      };
      filter.addEventListener('input', draw);
      all.addEventListener('change', draw);
      draw();
      const others = list(r.other_env_files).map(str);
      settings.replaceChildren(
        panelHead('Settings', r.file ? el('span', { class: 'dim small' }, str(r.file)) : null, grow(),
          filter, el('label', { class: 'row' }, all, 'show all keys')),
        r.note ? el('p', { class: 'dim' }, str(r.note)) : null,
        el('div', { class: 'table-wrap' }, el('table', null,
          el('thead', null, el('tr', null, ['key', 'value', 'environment', ''].map((h) => el('th', null, h)))), tbody)),
        others.length ? el('p', { class: 'dim small' }, 'Also read: ' + others.join(', ')) : null);
    }

    function renderSecrets(r) {
      const creds = list(r.credentials);
      const name = el('input', { type: 'text', placeholder: 'OPENAI_API_KEY', autocomplete: 'off', spellcheck: 'false', required: true, 'aria-label': 'Name' });
      // new-password: browsers must not autofill a saved password here.
      const value = el('input', { type: 'password', autocomplete: 'new-password', required: true, placeholder: 'value', 'aria-label': 'Value' });
      const btn = el('button', { type: 'submit', class: 'primary' }, 'Save');
      const form = el('form', {
        class: 'row',
        onsubmit: (e) => {
          e.preventDefault();
          const body = { name: name.value.trim(), value: value.value };
          value.value = ''; // never keep the secret in the page
          busy(btn, async () => {
            const res = await api('POST', '/api/config/secret', body);
            showOk(str(res.message) || `Saved ${body.name}.`);
            name.value = '';
            await load();
          });
        },
      }, name, value, btn);
      secrets.replaceChildren(
        panelHead('Secrets', r.credentials_file ? el('span', { class: 'dim small' }, str(r.credentials_file)) : null),
        el('p', { class: 'dim' }, 'Written to credentials.env (mode 0600). Values are never shown here.'),
        creds.length ? table(['name', ''], creds.map((c) => el('tr', null,
          el('td', null, el('button', { class: 'link', onclick: () => { name.value = str(c.name); value.focus(); } }, str(c.name))),
          el('td', null, c.set ? el('span', { class: 'tag ok' }, 'set') : el('span', { class: 'tag' }, 'not set')))))
          : empty('No credentials known.'),
        form);
    }

    await load();
  }

  // ---- logs -------------------------------------------------------------------

  function viewLogs(page) {
    const source = el('select', { 'aria-label': 'Source' },
      ['errors', 'agent', 'gateway', 'audit', 'tui'].map((s) => el('option', { value: s }, s)));
    const lines = el('select', { 'aria-label': 'Lines' },
      [100, 200, 500, 1000].map((n) => el('option', { value: String(n) }, `${n} lines`)));
    lines.value = '200';
    const auto = el('input', { type: 'checkbox' });
    const info = el('span', { class: 'dim small' });
    const out = el('pre', { class: 'logs' });
    let timer = null;
    let inflight = false;
    let first = true;

    async function load() {
      if (inflight) return;
      inflight = true;
      try {
        const r = await api('GET', `/api/logs?source=${encodeURIComponent(source.value)}&lines=${encodeURIComponent(lines.value)}`);
        const rows = list(r.lines).map(str);
        const atEnd = out.scrollHeight - out.scrollTop - out.clientHeight < 40;
        out.textContent = rows.length ? rows.join('\n') : '(empty)';
        if (first || atEnd) out.scrollTop = out.scrollHeight;
        first = false;
        info.textContent = 'updated ' + new Date().toLocaleTimeString();
      } catch (e) {
        showError(e);
      } finally {
        inflight = false;
      }
    }

    source.addEventListener('change', () => { first = true; load(); });
    lines.addEventListener('change', load);
    auto.addEventListener('change', () => {
      clearInterval(timer);
      timer = auto.checked ? setInterval(load, 5000) : null;
    });
    S.cleanup.push(() => clearInterval(timer));
    page.append(
      head('Logs', grow(), source, lines, el('button', { onclick: load }, 'Refresh'),
        el('label', { class: 'row' }, auto, 'auto-refresh every 5s'), info),
      out);
    return load();
  }

  // ---- start ------------------------------------------------------------------

  // The CSRF token, who signed in, and whether another profile is shown
  // read-only (a bar says so on every page).
  async function refreshSession() {
    const s = await api('GET', '/api/session');
    S.csrf = typeof s.csrf === 'string' ? s.csrf : null;
    S.version = str(s.version);
    $('version').textContent = (S.version ? 'v' + S.version : '') + (s.user ? ' · ' + str(s.user) : '');
    const bar = $('readonly');
    if (bar) {
      bar.hidden = !s.read_only;
      $('readonly-text').textContent = s.read_only ? str(s.read_only) : '';
    }
  }

  async function init() {
    $('banner-close').addEventListener('click', hideBanner);
    $('signout').addEventListener('click', async () => {
      try {
        await api('POST', '/logout', {});
      } catch (_) { /* signed out either way */ }
      leaving = true;
      location.href = '/login';
    });
    try {
      await refreshSession();
    } catch (e) {
      if (!leaving) showError(e);
    }
    if (leaving) return;
    window.addEventListener('hashchange', render);
    render();
  }

  init();
})();
