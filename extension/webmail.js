'use strict';
/*
 * MailShield dans Gmail et Outlook.com : lit le mail ouvert directement dans la page (aucune connexion Google,
 * aucun envoi), affiche un bandeau au-dessus du mail, un panneau détaillé à la demande,
 * surligne les zones à risque et explique chaque lien au survol.
 */
(function () {
  if (window.__mailshieldWebmail) return; window.__mailshieldWebmail = true;
  var A = globalThis.MSAnalyse;
  var COLORS = { danger: '#c0262d', prudence: '#b45309', aucun: '#1f7a4a' };
  var BG = { danger: '#fdecea', prudence: '#fff6e0', aucun: '#eaf6ef' };
  var current = null; // { key, msg, report, band, markEl }
  var L = globalThis.MSLecons;
  var api = typeof browser !== 'undefined' ? browser : chrome;
  var settings = { mode: 'simple', judge: false };
  var trusted = []; // adresses exactes que la personne connaît (sur cet ordinateur seulement)
  // Une adresse peut être usurpée : la confiance ne joue pas si la messagerie a mis le mail en spam ou affiche un avertissement.
  function isTrusted(msg) { return !!msg.fromEmail && !msg.spam && !msg.warned && trusted.indexOf(msg.fromEmail.toLowerCase()) !== -1; }
  function setTrust(email, on) {
    email = String(email || '').toLowerCase(); if (!email) return;
    var list = trusted.filter(function (e) { return e !== email; }); if (on) list.push(email);
    trusted = list; try { api.storage.local.set({ trusted: list }); } catch (e) {}
    if (current) { current.key = ''; run(); }
  }
  var judged = {}; // clés des mails déjà jugés dans cette page
  // Avis de l'IA à la demande : état par mail (consent1, loading, result, consent2, error), dans cette page seulement.
  var ai = { enabled: false, consent1: false, st: {} };
  try {
    api.runtime.sendMessage({ type: 'ms-ai-status' }).then(function (r) { ai.enabled = !!(r && r.enabled); if (ai.enabled && current) refreshBand(); }, function () {});
    api.storage.local.get('aiConsent1').then(function (o) { ai.consent1 = !!o.aiConsent1; });
    api.storage.onChanged.addListener(function (ch) { if (ch.aiConsent1) ai.consent1 = !!ch.aiConsent1.newValue; });
  } catch (e) {}
  try {
    api.storage.local.get(['mode', 'judge', 'rules', 'trusted']).then(function (o) { trusted = Array.isArray(o.trusted) ? o.trusted : []; if (o.rules) globalThis.MSScam.applyRules(o.rules); if (o.mode) settings.mode = o.mode; settings.judge = !!o.judge; if (current) { current.key = ''; schedule(); } });
    api.storage.onChanged.addListener(function (ch) { if (ch.trusted) trusted = Array.isArray(ch.trusted.newValue) ? ch.trusted.newValue : []; if (ch.rules) globalThis.MSScam.applyRules(ch.rules.newValue); if (ch.mode) settings.mode = ch.mode.newValue; if (ch.judge) settings.judge = !!ch.judge.newValue; if (current) { current.key = ''; schedule(); } });
  } catch (e) {}

  // ---------- Couche flottante (bulle + panneau) dans un shadow DOM isolé de Gmail ----------
  var layer = document.createElement('div');
  layer.id = 'mailshield-layer';
  layer.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483600';
  var shadow = layer.attachShadow({ mode: 'closed' });
  var style = document.createElement('style');
  style.textContent = [
    ':host{all:initial}*{box-sizing:border-box;font-family:system-ui,"Segoe UI",Roboto,Arial,sans-serif}',
    '.tip{position:fixed;max-width:360px;background:#111827;color:#fff;border-radius:10px;padding:11px 14px;font-size:16px;line-height:1.45;box-shadow:0 8px 24px #0005;display:none;pointer-events:none}',
    '.tip b.l-danger{color:#fca5a5}.tip b.l-prudence{color:#fcd34d}.tip b.l-aucun{color:#86efac}.tip .host{font-weight:700;word-break:break-all}.tip .r{margin-top:4px;color:#e5e7eb}',
    '.panel{position:fixed;top:80px;right:16px;width:380px;max-height:calc(100vh - 110px);overflow:auto;background:#fff;color:#1f2937;border:1px solid #e2e8f0;border-radius:16px;box-shadow:0 16px 40px #0f172a40;pointer-events:auto;display:none;font-size:16px;line-height:1.5}',
    '.ph{position:sticky;top:0;background:#0f2b4d;color:#fff;padding:10px 14px;font-weight:700;display:flex;justify-content:space-between;align-items:center}',
    '.ph button{background:none;border:0;color:#fff;font-size:22px;cursor:pointer;line-height:1}',
    '.pc{padding:14px}.top{display:flex;gap:14px;align-items:center}.word{font-size:28px;font-weight:800;line-height:1.1}.num{color:#64748b;font-size:15px;margin-top:2px}',
    '.cumul{font-size:15px;font-weight:600;color:#374151;margin:2px 0 10px}.bars{margin:14px 0 4px}.bars .row{margin:8px 0}.bars .lab{display:flex;justify-content:space-between;font-size:15px}.bar{height:9px;border-radius:6px;background:#e5e7eb;overflow:hidden;margin-top:3px}.bar i{display:block;height:100%;border-radius:6px}',
    'h3{font-size:17px;margin:14px 0 6px}ul,ol{margin:0;padding-left:20px}li{margin:5px 0}',
    '.btn{display:block;width:100%;margin-top:10px;padding:10px;border:0;border-radius:10px;font-weight:700;font-size:16px;cursor:pointer;background:#eef2ff;color:#1d4ed8}',
    '.note{font-size:15px;color:#64748b;margin-top:12px}',
    'button:focus-visible{outline:3px solid #60a5fa;outline-offset:2px}',
    '.gl{border-bottom:1px dotted currentColor;cursor:help}',
    '.modes{display:flex;gap:2px;background:#ffffff26;border-radius:8px;padding:2px;margin-left:auto;margin-right:8px}.modes button{font-size:15px;font-weight:600;padding:3px 8px;border-radius:6px;color:#fff;background:none}.modes button.on{background:#fff;color:#0f2b4d}',
    '.intro{margin:14px 0 6px}.lesson{border:1px solid #c7d2fe;background:#eef2ff;border-radius:12px;padding:10px 12px;margin-top:8px}',
    '.lesson summary{font-weight:700;color:#1e3a8a;cursor:pointer;list-style:none}.lesson summary::-webkit-details-marker{display:none}.lesson summary:before{content:"▸ "}.lesson[open] summary:before{content:"▾ "}',
    '.step{display:flex;gap:10px;margin:8px 0 2px}.n{flex:none;width:22px;height:22px;border-radius:50%;background:#1d4ed8;color:#fff;font-weight:700;display:flex;align-items:center;justify-content:center;font-size:14px}',
    '.btn.main{background:#1d4ed8;color:#fff}.checked li::marker{content:"✓  ";color:#1f7a4a}',
    '.dim{position:fixed;border-radius:10px;box-shadow:0 0 0 9999px rgba(15,23,42,.55);transition:all .5s ease;display:none;pointer-events:none}',
    '.cursor{position:fixed;width:34px;height:34px;transition:left .9s cubic-bezier(.4,0,.2,1),top .9s cubic-bezier(.4,0,.2,1);display:none;pointer-events:none;filter:drop-shadow(0 3px 4px #0006)}',
    '.cursor.click{animation:clk .35s ease 2}@keyframes clk{50%{transform:scale(.8)}}',
    '.tb{position:fixed;width:360px;background:#1d4ed8;color:#fff;border-radius:14px;padding:14px 16px;box-shadow:0 14px 34px #0006;display:none;pointer-events:auto;font-size:16px;line-height:1.5}',
    '.tb .tt{font-weight:800;font-size:18px;margin-bottom:4px}.tb .nav{display:flex;justify-content:space-between;align-items:center;margin-top:12px;gap:8px}',
    '.tb button{border:0;border-radius:8px;padding:8px 12px;font-weight:700;cursor:pointer;font-size:15px}.tb .next{background:#fff;color:#1d4ed8}.tb .quit{background:none;color:#dbeafe}',
    '@media (prefers-reduced-motion: reduce){.dim,.cursor{transition:none!important}.cursor.click{animation:none!important}}',
    '.tb .dots i{display:inline-block;width:8px;height:8px;border-radius:50%;background:#93c5fd;margin-right:4px}.tb .dots i.on{background:#fff}'
  ].join('\n');
  var tip = el('div', null, 'tip');
  var panel = el('div', null, 'panel');
  panel.setAttribute('role', 'dialog'); panel.setAttribute('aria-label', 'Détail MailShield');
  var dim = el('div', null, 'dim'), tb = el('div', null, 'tb');
  var cursor = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  cursor.setAttribute('class', 'cursor'); cursor.setAttribute('viewBox', '0 0 24 24');
  cursor.innerHTML = '<path d="M4 2l15 9.5-6.6 1.3 3.9 7.4-2.7 1.4-3.9-7.4L4 18.6z" fill="#fff" stroke="#111827" stroke-width="1.6" stroke-linejoin="round"/>';
  shadow.append(style, tip, panel, dim, cursor, tb);
  document.documentElement.appendChild(layer);

  function el(tag, text, cls) { var e = document.createElement(tag); if (text != null) e.textContent = String(text); if (cls) e.className = cls; return e; }

  // ---------- Lecture du mail affiché ----------
  function visible(n) { if (!n || !n.isConnected) return false; var r = n.getBoundingClientRect(); return r.width > 20 && r.height > 10; }

  var IS_GMAIL = location.host === 'mail.google.com';
  var EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;

  function readMessage() { return IS_GMAIL ? readGmail() : readOutlook(); }

  function readGmail() {
    var main = document.querySelector('[role="main"]'); if (!main) return null;
    var blocks = Array.prototype.filter.call(main.querySelectorAll('.adn'), function (b) { return visible(b.querySelector('.a3s')); });
    if (!blocks.length) return null;
    var box = blocks[blocks.length - 1]; // le dernier message déplié de la conversation
    var body = box.querySelector('.a3s');
    var who = box.querySelector('.gD[email]') || box.querySelector('[email]');
    var subjectEl = Array.prototype.find.call(main.querySelectorAll('h2.hP, h2'), visible);
    var id = box.getAttribute('data-legacy-message-id') || box.getAttribute('data-message-id') || '';
    return finishMsg({
      client: 'Gmail', box: box, body: body, senderEl: who, addrEl: box.querySelector('.go') || who,
      fromName: who ? (who.getAttribute('name') || who.textContent || '') : '',
      fromEmail: who ? who.getAttribute('email') || '' : '',
      subject: subjectEl ? subjectEl.textContent.trim() : '',
      spam: /#spam\b/.test(location.hash) || isGmailSpam(main), id: id,
      insert: function (band) { if (box.parentNode) box.parentNode.insertBefore(band, box); else box.insertBefore(band, box.firstChild); }
    });
  }

  // Mail ouvert depuis une recherche : Gmail affiche quand même « Signaler comme non-spam » / « Report not spam ».
  function isGmailSpam(main) {
    return Array.prototype.some.call(main.querySelectorAll('button,[role="button"]'), function (b) { return /non[- ]spam|not spam/i.test(b.textContent || '') && visible(b); });
  }

  // Outlook.com / Outlook sur le web : les noms de classes changent souvent, on s'appuie
  // sur les libellés d'accessibilité et sur la forme des adresses mail.
  function readOutlook() {
    var bodies = Array.prototype.filter.call(document.querySelectorAll('[aria-label="Corps du message"],[aria-label="Message body"],[aria-label="Corpo del messaggio"],[role="main"] [role="document"]'), visible);
    if (!bodies.length) return null;
    var body = bodies[bodies.length - 1];
    // Remonte jusqu'au bloc qui contient aussi l'en-tête (une adresse mail hors du corps).
    var box = body, addrEl = null;
    for (var i = 0; i < 8 && box.parentElement && !addrEl; i++) {
      box = box.parentElement;
      addrEl = findAddress(box, body);
    }
    if (!addrEl) return null;
    var em = (addrEl.getAttribute('title') || '').match(EMAIL_RE) || (addrEl.getAttribute('aria-label') || '').match(EMAIL_RE) || (addrEl.textContent || '').match(EMAIL_RE);
    var email = em ? em[0] : '';
    var full = (addrEl.textContent || '').trim();
    var name = full.replace(EMAIL_RE, '').replace(/[<>]/g, '').trim();
    if (!name) { var lab = (addrEl.getAttribute('aria-label') || addrEl.getAttribute('title') || ''); name = lab.replace(EMAIL_RE, '').replace(/[<>]|^(De|From)\s*:?/gi, '').trim(); }
    var scope = document.querySelector('[role="main"]') || document;
    var subjectEl = Array.prototype.find.call(scope.querySelectorAll('[role="heading"][aria-level="2"],[role="heading"]'), function (h) { return visible(h) && !body.contains(h) && h.textContent.trim().length > 1; });
    return finishMsg({
      client: 'Outlook', box: box, body: body, senderEl: addrEl, addrEl: addrEl,
      fromName: name, fromEmail: email, subject: subjectEl ? subjectEl.textContent.trim() : '',
      spam: /junkemail|courrierindesirable/i.test(location.pathname), id: '',
      insert: function (band) { box.insertBefore(band, box.firstChild); }
    });
  }
  function findAddress(scope, body) {
    var cands = scope.querySelectorAll('[title*="@"],[aria-label*="@"],span,button,div');
    for (var i = 0; i < cands.length && i < 4000; i++) {
      var n = cands[i];
      if (body.contains(n) || n.closest('.mailshield-band')) continue;
      var t = (n.getAttribute('title') || '') + ' ' + (n.getAttribute('aria-label') || '');
      if (EMAIL_RE.test(t) && visible(n)) return n;
      if (n.children.length === 0 && EMAIL_RE.test(n.textContent || '') && (n.textContent || '').length < 120 && visible(n)) return n;
    }
    return null;
  }
  function finishMsg(m) {
    var body = m.body;
    m.links = Array.prototype.map.call(body.querySelectorAll('a[href]'), function (a) { return { href: a.href, text: a.textContent }; });
    var text = body.innerText || body.textContent || '';
    // Mail très long : on garde le début ET la fin (un escroc peut repousser l'arnaque après un long remplissage).
    m.text = text.length > 60000 ? text.slice(0, 40000) + '\n' + text.slice(-20000) : text;
    var h = body.innerHTML; m.html = h.length > 200000 ? h.slice(0, 120000) + h.slice(-80000) : h;
    var head = (m.box && m.box.textContent || '').slice(0, 3000);
    m.warned = /Soyez prudent avec ce message|Be careful with this message|n'a pas pu être vérifié|could not verify|usurp|spoof/i.test(head.replace(text, ''));
    m.key = [m.id, m.fromEmail, m.subject, text.length].join('|');
    return m;
  }

  // ---------- Nettoyage des marques posées dans Gmail ----------
  function clearMarks() {
    document.querySelectorAll('[data-ms-hl]').forEach(function (s) {
      var p = s.parentNode; if (!p) return;
      while (s.firstChild) p.insertBefore(s.firstChild, s); p.removeChild(s); p.normalize();
    });
    document.querySelectorAll('[data-ms-mark]').forEach(function (n) { n.style.outline = ''; n.style.outlineOffset = ''; n.style.borderRadius = ''; n.removeAttribute('data-ms-mark'); });
    document.querySelectorAll('.mailshield-band').forEach(function (b) { b.remove(); });
  }

  function mark(node, level) {
    node.setAttribute('data-ms-mark', level);
    node.style.outline = '2px solid ' + COLORS[level]; node.style.outlineOffset = '2px'; node.style.borderRadius = '3px';
  }

  // Surligne les expressions pièges dans le corps du mail (hors liens).
  function highlightPhrases(body, report) {
    // « Données sensibles » en rouge seulement si le mail les DEMANDE (sinon une facture qui cite ses coordonnées bancaires serait surlignée).
    var asks = report && report.traps && (report.traps.indexOf('card-data') !== -1 || report.traps.indexOf('code-request') !== -1);
    var walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT, {
      acceptNode: function (n) {
        var p = n.parentElement; if (!p || !n.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        if (p.closest('a,script,style,[data-ms-hl]')) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    var nodes = [], n; while ((n = walker.nextNode()) && nodes.length < 2000) nodes.push(n);
    var count = 0;
    nodes.forEach(function (node) {
      if (count > 40) return;
      var txt = node.nodeValue, hits = [];
      A.PHRASES.forEach(function (ph, i) { if (ph.level === 'danger' && !asks) return; ph.re.lastIndex = 0; var m; while ((m = ph.re.exec(txt))) hits.push({ s: m.index, e: m.index + m[0].length, i: i }); });
      if (!hits.length) return;
      hits.sort(function (a, b) { return a.s - b.s; });
      var frag = document.createDocumentFragment(), pos = 0;
      hits.forEach(function (h) {
        if (h.s < pos) return;
        frag.appendChild(document.createTextNode(txt.slice(pos, h.s)));
        var ph = A.PHRASES[h.i], span = document.createElement('span');
        span.setAttribute('data-ms-hl', String(h.i)); span.textContent = txt.slice(h.s, h.e);
        span.style.cssText = ph.level === 'danger' ? 'background:#fde8e8;border-bottom:2px solid #dc2626;border-radius:2px' : 'background:#fff3bf;border-bottom:2px solid #f59e0b;border-radius:2px';
        frag.appendChild(span); pos = h.e; count++;
      });
      frag.appendChild(document.createTextNode(txt.slice(pos)));
      node.parentNode.replaceChild(frag, node);
    });
  }

  // ---------- Bandeau au-dessus du mail ----------
  function buildBand(report, msg) {
    var host = document.createElement('div'); host.className = 'mailshield-band';
    host.style.cssText = 'display:block;box-sizing:border-box;width:auto;max-width:960px;margin:8px 16px 12px 72px;';
    var sh = host.attachShadow({ mode: 'closed' });
    var css = document.createElement('style');
    css.textContent = [
      '*{box-sizing:border-box;font-family:system-ui,"Segoe UI",Roboto,Arial,sans-serif}',
      '.b{display:flex;gap:14px;align-items:center;border-radius:12px;border:2px solid;padding:12px 16px;font-size:16px;line-height:1.45;color:#1f2937}',
      '.b.small{padding:8px 14px;border-width:1px;font-size:15px}',
      '.light{display:flex;flex-direction:column;gap:4px}.light i{width:14px;height:14px;border-radius:50%;background:transparent;border:2px solid #9ca3af;box-sizing:border-box;display:block}',
      '.t{flex:1;min-width:0}.t b{font-size:20px}.chips{display:flex;gap:6px;margin-top:6px;flex-wrap:wrap}',
      '.chip{font-size:15px;border-radius:20px;padding:3px 11px;background:#fff;border:1px solid #e5c2bf}',
      '.acts{display:flex;flex-direction:column;gap:4px;align-items:flex-end}',
      'button{background:none;border:0;font-weight:700;color:#1d4ed8;cursor:pointer;font-size:16px;white-space:nowrap;padding:7px}',
      'button.show{background:#1d4ed8;color:#fff;border-radius:9px;padding:9px 15px}',
      '.q{font-size:18px;font-weight:800;margin:6px 0 8px}.choices{display:flex;gap:8px;flex-wrap:wrap}.choices button{border:2px solid #cbd5e1;background:#fff;color:#1f2937;border-radius:10px;padding:9px 16px}',
      '.fb{margin-top:6px;font-weight:600}',
      'button.trust{border:1px solid #94a3b8;background:#fff;color:#1f2937;border-radius:8px;padding:6px 12px;font-weight:600;font-size:15px}',
      'button.ai{background:#6d28d9;color:#fff;border-radius:9px;padding:9px 15px;margin-top:8px;font-size:16px}',
      '.aib{margin-top:8px;border:2px solid #a78bfa;background:#f5f3ff;border-radius:12px;padding:12px 16px;font-size:16px;line-height:1.45;color:#1f2937}',
      '.aib .h{font-weight:800;color:#5b21b6;font-size:18px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}',
      '.aib ul{margin:6px 0;padding-left:20px}.aib li{margin:3px 0}.aib .send{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap;align-items:center}',
      '.aib .send button{border-radius:8px;padding:8px 14px}.aib .go{background:#6d28d9;color:#fff}.aib .no{border:1px solid #94a3b8;background:#fff;color:#1f2937}',
      '.aib label{display:flex;gap:8px;align-items:center;margin-top:8px;font-size:15px;cursor:pointer}.aib input{width:16px;height:16px}',
      '.badge{font-size:15px;color:#fff;border-radius:20px;padding:2px 11px}.aib .foot{font-size:14px;color:#64748b;margin-top:8px}',
      '.aib details{margin-top:6px;font-size:15px}.aib pre{white-space:pre-wrap;max-height:160px;overflow:auto;background:#fff;border:1px solid #ddd6fe;border-radius:8px;padding:8px;font:12px/1.4 ui-monospace,monospace}',
      '.aib .wait{display:inline-block;width:14px;height:14px;border:2px solid #c4b5fd;border-top-color:#6d28d9;border-radius:50%;animation:sp 1s linear infinite}@keyframes sp{to{transform:rotate(360deg)}}'
    ].join('\n');
    sh.appendChild(css);
    var lv = report.level;

    // Option « À vous de juger » : la question passe avant le verdict.
    var known = isTrusted(msg);
    if (settings.judge && !judged[msg.key] && !known && lv !== 'danger') {
      var jb = el('div', null, 'b'); jb.style.background = '#eef2ff'; jb.style.borderColor = '#1d4ed8';
      var jt = el('div', null, 't'); jt.appendChild(el('div', '🛡 À vous de juger : selon vous, ce mail est-il fiable ?', 'q'));
      var ch = el('div', null, 'choices');
      [['fiable', '👍 Fiable'], ['nsp', '🤔 Je ne sais pas'], ['arnaque', '⚠ Arnaque']].forEach(function (c) {
        var bt = el('button', c[1]); bt.addEventListener('click', function () { answerJudge(c[0]); }); ch.appendChild(bt);
      });
      jt.appendChild(ch); jb.appendChild(jt); sh.appendChild(jb);
      return host;
    }

    var b = el('div', null, 'b' + (lv === 'aucun' ? ' small' : ''));
    b.setAttribute('role', lv === 'danger' ? 'alert' : 'status');
    b.style.background = BG[lv]; b.style.borderColor = COLORS[lv];
    if (lv !== 'aucun') {
      var light = el('div', null, 'light');
      light.setAttribute('role', 'img'); light.setAttribute('aria-label', lv === 'danger' ? 'Niveau rouge sur trois' : 'Niveau orange sur trois');
      ['danger', 'prudence', 'aucun'].forEach(function (k) { var i = el('i'); if (k === lv) { i.style.background = COLORS[k]; i.style.borderColor = COLORS[k]; } light.appendChild(i); });
      b.appendChild(light);
    }
    var t = el('div', null, 't');
    var title = el('b', lv === 'danger' ? (known ? 'Danger, même si vous connaissez cet expéditeur' : 'Danger : arnaque probable') : lv === 'prudence' ? 'Prudence : signes suspects' : (known ? '🛡 Expéditeur que vous connaissez' : '🛡 MailShield : aucun signal détecté'));
    title.style.color = COLORS[lv];
    t.appendChild(title);
    var dangerQuiz = lv === 'danger' && settings.judge && !judged[msg.key];
    if (dangerQuiz) {
      // Mode entraînement sur un mail Danger : le verdict s'affiche tout de suite, la question vient après.
      t.appendChild(el('div', 'Ne cliquez sur aucun lien. Question d’entraînement :'));
      t.appendChild(el('div', 'Auriez-vous repéré cette arnaque sans aide ?', 'q'));
      var dq = el('div', null, 'choices');
      [['oui', '👍 Oui'], ['nsp', '🤔 Pas sûr'], ['non', '👎 Non']].forEach(function (c) {
        var bt = el('button', c[1]); bt.addEventListener('click', function () { answerDanger(c[0]); }); dq.appendChild(bt);
      });
      t.appendChild(dq);
    } else if (lv === 'danger') t.appendChild(el('div', known ? 'Son compte a peut-être été piraté : ne cliquez sur rien et appelez-le avant de répondre.' : 'Ne cliquez sur aucun lien et ne donnez aucune information.'));
    if (lv === 'prudence' && known) t.appendChild(el('div', '✓ Expéditeur que vous connaissez (' + msg.fromEmail + ')', 'fb')).style.color = '#1f7a4a';
    if (lv === 'aucun' && known) t.appendChild(el('div', msg.fromEmail + ' · aucun signal grave'));
    if (lv === 'prudence') t.appendChild(el('div', 'Vérifiez avant de cliquer ou de répondre. Passez la souris sur les zones colorées, ou appuyez sur Tab pour les liens.'));
    if (lv !== 'aucun' && report.chips.length) {
      var chips = el('div', null, 'chips');
      report.chips.forEach(function (c) { chips.appendChild(el('span', c, 'chip')); });
      t.appendChild(chips);
    }
    if (lv === 'prudence' && ai.enabled && !ai.st[msg.key]) {
      var ab = el('button', '✨ Demander l’avis de l’IA', 'ai');
      ab.title = 'Un deuxième avis. Rien n’est envoyé sans votre accord.';
      ab.addEventListener('click', function () { if (ai.consent1) sendAI(1); else setAI({ step: 'consent1' }); });
      t.appendChild(ab);
    }
    if (judged[msg.key] && judged[msg.key].feedback) { var fb = el('div', judged[msg.key].feedback, 'fb'); fb.style.color = judged[msg.key].ok ? '#1f7a4a' : '#1d4ed8'; t.appendChild(fb); }
    b.appendChild(t);
    var acts = el('div', null, 'acts');
    if (lv !== 'aucun') { var show = el('button', '▶ Me montrer les pièges', 'show'); show.addEventListener('click', function () { startTour(); }); acts.appendChild(show); }
    if (known) { var un = el('button', 'Retirer de mes expéditeurs connus'); un.style.fontWeight = '600'; un.style.fontSize = '13px'; un.addEventListener('click', function () { setTrust(msg.fromEmail, false); }); acts.appendChild(un); }
    else if (lv !== 'danger' && msg.fromEmail && report.parts.expediteur < 25) { var tr = el('button', '✓ Je connais cet expéditeur', 'trust'); tr.title = 'Ses prochains mails afficheront « Expéditeur que vous connaissez ». Les alertes graves restent affichées.'; tr.addEventListener('click', function () { setTrust(msg.fromEmail, true); }); acts.appendChild(tr); }
    var more = el('button', 'Voir pourquoi >');
    more.setAttribute('aria-expanded', panel.style.display === 'block' ? 'true' : 'false');
    more.addEventListener('click', function () { lastOpener = more; togglePanel(); more.setAttribute('aria-expanded', panel.style.display === 'block' ? 'true' : 'false'); });
    acts.appendChild(more); b.appendChild(acts);
    sh.appendChild(b);
    if (lv === 'prudence' && ai.st[msg.key]) sh.appendChild(aiBox(msg, report, ai.st[msg.key]));
    return host;
  }

  // ---------- Avis de l'IA ----------
  function refreshBand() {
    if (!current || !current.band) return;
    var nb = buildBand(current.report, current.msg);
    if (current.band.parentNode) current.band.replaceWith(nb);
    current.band = nb;
  }
  function setAI(state) { if (!current) return; ai.st[current.msg.key] = state; refreshBand(); }
  function aiPayload(level, msg, report) {
    var p = { niveau: level, client: msg.client, expediteur: { nom: msg.fromName || '', adresse: msg.fromEmail || '' }, objet: msg.subject || '', sites: A.linkHosts(msg.links), local: { niveau: report.level, indices: report.chips } };
    if (level === 2) p.texte = A.masquer(String(msg.text || '').slice(0, 12000)).slice(0, 8000);
    return p;
  }
  // L'IA ne doit jamais faire visiter un site : on retire tout nom de site qui n'est pas un site officiel connu.
  function safeText(t) {
    return String(t || '').replace(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/\S*)?/gi, function (d) {
      var r = globalThis.MSScam.analyzeUrl('https://' + d.replace(/\/.*$/, ''));
      return r.ok && r.official && r.level === 'aucun' ? d.replace(/\/.*$/, '') : '[site retiré]';
    });
  }
  function sendAI(level) {
    if (!current) return;
    var key = current.msg.key, payload = aiPayload(level, current.msg, current.report);
    var prev = ai.st[key] && ai.st[key].result;
    setAI({ step: 'loading', level: level, result: prev });
    api.runtime.sendMessage({ type: 'ms-ai', payload: payload }).then(function (r) {
      var st = (!r || r.erreur) ? { step: 'error', level: level, error: (r && r.erreur) || 'Pas de réponse.', result: prev } : { step: 'result', level: level, result: r };
      ai.st[key] = st; if (current && current.msg.key === key) refreshBand();
    }, function () { ai.st[key] = { step: 'error', level: level, error: 'Pas de réponse de l’extension.', result: prev }; if (current && current.msg.key === key) refreshBand(); });
  }
  var VERDICT = { arnaque_probable: ['Arnaque probable', '#c0262d'], suspect: ['Prudence', '#b45309'], plutot_normal: ['Rien de plus repéré', '#1f7a4a'], incertain: ['Incertain', '#64748b'] };
  function aiBox(msg, report, st) {
    var box = el('div', null, 'aib');
    function buttons(goText, onGo, withCheck) {
      var row = el('div', null, 'send');
      var go = el('button', goText, 'go'), no = el('button', 'Annuler', 'no');
      var cb = null;
      go.addEventListener('click', function () { if (cb && cb.checked) { ai.consent1 = true; try { api.storage.local.set({ aiConsent1: true }); } catch (e) {} } onGo(); });
      no.addEventListener('click', function () { setAI(st.result ? { step: 'result', level: st.result.niveau, result: st.result } : null); });
      row.append(go, no); box.appendChild(row);
      if (withCheck) { var lab = el('label'); cb = document.createElement('input'); cb.type = 'checkbox'; lab.append(cb, document.createTextNode('Ne plus me demander pour l’avis rapide')); box.appendChild(lab); }
    }
    if (st.step === 'consent1') {
      box.appendChild(el('div', 'Envoyer l’en-tête de ce mail à l’IA pour un deuxième avis ?', 'h'));
      box.appendChild(el('div', 'Ce qui part, et rien d’autre :'));
      var ul = el('ul');
      ul.appendChild(el('li', 'Expéditeur : ' + ((msg.fromName ? msg.fromName + ' ' : '') + (msg.fromEmail ? '<' + msg.fromEmail + '>' : '(adresse introuvable)'))));
      ul.appendChild(el('li', 'Objet : ' + (msg.subject || '(aucun)')));
      var hosts = A.linkHosts(msg.links);
      ul.appendChild(el('li', 'Sites liés : ' + (hosts.length ? hosts.slice(0, 6).join(', ') + (hosts.length > 6 ? ' et ' + (hosts.length - 6) + ' autre(s)' : '') : 'aucun')));
      box.appendChild(ul);
      box.appendChild(el('div', 'Le texte du mail, votre adresse et les pièces jointes ne partent pas. MailShield ne conserve rien.'));
      buttons('Envoyer pour avis', function () { sendAI(1); }, true);
      return box;
    }
    if (st.step === 'consent2') {
      var len = A.masquer(String(msg.text || '').slice(0, 12000)).slice(0, 8000).length;
      box.appendChild(el('div', 'Envoyer aussi le texte du mail pour une analyse complète ?', 'h'));
      box.appendChild(el('div', 'Le texte (environ ' + len + ' caractères) part en plus de l’en-tête. Les numéros de carte, IBAN, téléphones, adresses mail et codes sont masqués avant l’envoi. Votre adresse et les pièces jointes ne partent pas. MailShield ne conserve pas le texte.'));
      var det = el('details'); det.appendChild(el('summary', 'Voir exactement le texte envoyé'));
      det.appendChild(el('pre', aiPayload(2, msg, report).texte)); box.appendChild(det);
      buttons('Envoyer le texte', function () { sendAI(2); }, false);
      return box;
    }
    var res = st.result;
    if (res) {
      var v = VERDICT[res.verdict] || VERDICT.incertain;
      var h = el('div', '✨ Avis de l’IA' + (res.niveau === 2 ? ' (analyse complète)' : ' (en-tête seulement)'), 'h');
      var bd = el('span', v[0], 'badge'); bd.style.background = v[1]; h.appendChild(bd); box.appendChild(h);
      if (res.verdict === 'arnaque_probable') box.style.borderColor = '#c0262d';
      var rl = el('ul'); (res.raisons || []).slice(0, 3).forEach(function (r) { rl.appendChild(el('li', safeText(r))); }); box.appendChild(rl);
      var cs = el('div'); var cb2 = el('b', 'Conseil : '); cb2.style.color = '#5b21b6'; cs.append(cb2, document.createTextNode(safeText(res.conseil))); box.appendChild(cs);
    }
    if (st.step === 'loading') {
      var w = el('div', null, 'send'); w.append(el('span', null, 'wait'), document.createTextNode(st.level === 2 ? ' L’IA lit le mail… (quelques secondes)' : ' L’IA examine l’en-tête… (quelques secondes)'));
      box.appendChild(w);
    }
    if (st.step === 'error') { var er = el('div', '⚠ ' + st.error); er.style.marginTop = '6px'; er.style.fontWeight = '600'; box.appendChild(er); }
    if (st.step === 'result' && res && res.niveau === 1 && res.verdict !== 'arnaque_probable') {
      var full = el('button', '🔎 Analyse complète (avec le texte du mail)', 'go');
      full.style.cssText = 'margin-top:10px;border-radius:8px;padding:8px 14px';
      full.addEventListener('click', function () { setAI({ step: 'consent2', result: res }); });
      box.appendChild(full);
    }
    if (st.step === 'error' && !res) { var cl = el('button', 'Fermer', 'no'); cl.style.cssText = 'margin-top:8px;border:1px solid #94a3b8;border-radius:8px;padding:6px 12px'; cl.addEventListener('click', function () { setAI(null); }); box.appendChild(cl); }
    var foot = 'L’IA peut se tromper. Elle peut renforcer une alerte, jamais l’effacer : ce mail reste orange.';
    if (res && res.restant) foot += ' Avis rapides restants aujourd’hui : ' + Math.max(0, res.restant.jour) + ' · analyses complètes ce mois-ci : ' + Math.max(0, res.restant.mois) + '.';
    box.appendChild(el('div', foot, 'foot'));
    return box;
  }

  // Réponse à « À vous de juger » : comparaison, bilan du mois (stocké sur cet ordinateur seulement).
  // Réponse à « Auriez-vous repéré cette arnaque sans aide ? » (mail Danger) : « Oui » compte comme bonne réponse.
  function answerDanger(choice) {
    if (!current) return;
    var ok = choice === 'oui';
    judged[current.key] = { ok: ok, feedback: ok ? 'Bien vu ! Gardez ce réflexe.' : 'Cliquez sur « Me montrer les pièges » pour apprendre à la repérer la prochaine fois.' };
    var month = new Date().toISOString().slice(0, 7), traps = current.report.traps;
    try {
      api.storage.local.get('stats').then(function (o) {
        var st = o.stats && o.stats.month === month ? o.stats : { month: month, total: 0, correct: 0, missed: {} };
        st.total++; if (ok) st.correct++; else traps.forEach(function (t) { st.missed[t] = (st.missed[t] || 0) + 1; });
        api.storage.local.set({ stats: st });
      });
    } catch (e) {}
    refreshBand();
  }
  function answerJudge(choice) {
    if (!current) return;
    var lv = current.report.level;
    var ok = lv === 'danger' ? choice === 'arnaque' : lv === 'prudence' ? choice !== 'fiable' : true;
    var fb = lv === 'aucun' ? (choice === 'fiable' ? 'Nous n’avons trouvé aucun signal non plus. Restez attentif : aucun outil ne voit tout.' : 'Ici, nous n’avons trouvé aucun signal. Votre prudence reste une bonne habitude : aucun outil ne voit tout.') : ok ? 'Votre avis : bien vu ! Regardez ci-dessous ce qui le confirme.'
      : lv === 'aucun' ? 'Votre avis était prudent : ici, nous n’avons trouvé aucun signal. La prudence reste une bonne habitude.'
      : 'Notre analyse est différente : cliquez sur « Me montrer les pièges » pour voir ce qui nous alerte.';
    judged[current.key] = { ok: ok, feedback: fb };
    var month = new Date().toISOString().slice(0, 7);
    // Sans signal, on ne connaît pas la « bonne » réponse : on ne compte pas ce mail dans le bilan.
    if (lv !== 'aucun') try {
      api.storage.local.get('stats').then(function (o) {
        var st = o.stats && o.stats.month === month ? o.stats : { month: month, total: 0, correct: 0, missed: {} };
        st.total++; if (ok) st.correct++;
        else current.report.traps.forEach(function (t) { st.missed[t] = (st.missed[t] || 0) + 1; });
        api.storage.local.set({ stats: st });
      });
    } catch (e) {}
    current.key = ''; run();
  }

  // ---------- Panneau détaillé ----------
  function donut(score, color) {
    var NS = 'http://www.w3.org/2000/svg', svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('width', '72'); svg.setAttribute('height', '72'); svg.setAttribute('viewBox', '0 0 36 36');
    svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', 'Indice de risque ' + score + ' sur 100');
    function c(stroke, dash) {
      var k = document.createElementNS(NS, 'circle');
      k.setAttribute('cx', '18'); k.setAttribute('cy', '18'); k.setAttribute('r', '15.9'); k.setAttribute('fill', 'none');
      k.setAttribute('stroke', stroke); k.setAttribute('stroke-width', '3.6');
      if (dash != null) { k.setAttribute('stroke-dasharray', dash + ' 100'); k.setAttribute('transform', 'rotate(-90 18 18)'); k.setAttribute('stroke-linecap', 'round'); }
      return k;
    }
    svg.appendChild(c('#e5e7eb')); if (score > 0) svg.appendChild(c(color, Math.max(2, score)));
    var tx = document.createElementNS(NS, 'text');
    tx.setAttribute('x', '18'); tx.setAttribute('y', '21'); tx.setAttribute('text-anchor', 'middle'); tx.setAttribute('font-size', '9');
    tx.setAttribute('font-weight', '800'); tx.setAttribute('fill', color); tx.textContent = String(score);
    svg.appendChild(tx); return svg;
  }

  function barColor(v) { return v >= 55 ? COLORS.danger : v >= 25 ? '#f59e0b' : '#22a06b'; }

  function para(tag, text, cls) { var e = el(tag, null, cls); e.appendChild(L.withGlossary(document, text)); return e; }

  function renderPanel(report, msg) {
    panel.replaceChildren();
    var head = el('div', null, 'ph'); head.appendChild(el('span', '🛡 MailShield'));
    var modes = el('div', null, 'modes');
    [['simple', 'Simple'], ['detail', 'Détaillé']].forEach(function (m) {
      var bt = el('button', m[1], settings.mode === m[0] ? 'on' : '');
      bt.addEventListener('click', function () { settings.mode = m[0]; try { api.storage.local.set({ mode: m[0] }); } catch (e) {} renderPanel(report, msg); });
      modes.appendChild(bt);
    });
    head.appendChild(modes);
    var x = el('button', '×'); x.setAttribute('aria-label', 'Fermer'); x.addEventListener('click', function () { togglePanel(false); });
    head.appendChild(x); panel.appendChild(head);
    var pc = el('div', null, 'pc');
    var top = el('div', null, 'top'); top.appendChild(donut(report.score, COLORS[report.level]));
    var w = el('div'); var word = el('div', report.label, 'word'); word.style.color = COLORS[report.level];
    w.appendChild(word); w.appendChild(el('div', 'Indice de risque : ' + report.score + ' / 100', 'num'));
    top.appendChild(w); pc.appendChild(top);

    var bars = el('div', null, 'bars');
    [['Expéditeur', report.parts.expediteur], ['Liens', report.parts.liens], ['Contenu', report.parts.contenu]].forEach(function (p) {
      var row = el('div', null, 'row'), lab = el('div', null, 'lab');
      lab.appendChild(el('span', p[0])); lab.appendChild(el('span', p[1] >= 55 ? 'risque élevé' : p[1] >= 25 ? 'à vérifier' : 'rien de suspect'));
      var bar = el('div', null, 'bar'), fill = el('i'); fill.style.width = Math.max(3, p[1]) + '%'; fill.style.background = barColor(p[1]);
      bar.appendChild(fill); row.append(lab, bar); bars.appendChild(row);
    });
    pc.appendChild(bars);
    // Verdict plus fort que chaque barre prise seule : on dit d'où il vient.
    var top = Math.max(report.parts.expediteur, report.parts.liens, report.parts.contenu);
    if ((report.level === 'danger' && top < 55) || (report.level === 'prudence' && top < 25)) {
      var why = report.critical ? 'Un indice grave suffit' : report.chips.indexOf('Classé en spam') !== -1 && report.score - 25 < (report.level === 'danger' ? 55 : 25) ? 'Classé en spam par votre messagerie' : 'Plusieurs indices se cumulent';
      pc.appendChild(el('div', why, 'cumul'));
    }

    if (report.level !== 'aucun') {
      // Fiches « Comment le repérer seul »
      var traps = report.traps.filter(function (t) { return L.LESSONS[t]; });
      if (traps.length) {
        pc.appendChild(para('div', 'Ce mail utilise ' + traps.length + (traps.length > 1 ? ' pièges' : ' piège') + '. Voici comment les reconnaître la prochaine fois, sans outil :', 'intro'));
        traps.forEach(function (t, k) {
          var lsn = L.LESSONS[t], d = el('details', null, 'lesson'); if (k < 2) d.open = true;
          d.appendChild(el('summary', 'Piège ' + (k + 1) + ' · ' + lsn.title));
          lsn.steps.forEach(function (st, n) { var row = el('div', null, 'step'); row.appendChild(el('div', String(n + 1), 'n')); row.appendChild(para('div', st)); d.appendChild(row); });
          pc.appendChild(d);
        });
      }
      var tourBtn = el('button', '▶ Me montrer les pièges sur le mail', 'btn main');
      tourBtn.addEventListener('click', function () { panel.style.display = 'none'; startTour(); });
      pc.appendChild(tourBtn);
    } else {
      // Mail sans signal : on explique ce qui a été vérifié (seulement ici, dans « Voir pourquoi »).
      pc.appendChild(el('h3', 'Ce que nous avons vérifié'));
      var ul0 = el('ul', null, 'checked');
      var dom = report.senderDomain || 'inconnue';
      ul0.appendChild(para('li', 'L’expéditeur écrit depuis l’adresse ' + dom + (report.senderOfficial ? ', qui appartient bien à « ' + report.senderOfficial + ' ».' : report.senderReasons.length ? '. Petit indice, trop faible pour une alerte : ' + report.senderReasons[0] : ', sans imitation d’un organisme connu.')));
      ul0.appendChild(para('li', report.checked.links ? report.checked.links + (report.checked.links > 1 ? ' liens vérifiés' : ' lien vérifié') + ', vers : ' + report.checked.linkHosts.join(', ') + '. Aucun lien déguisé.' : 'Aucun lien dans ce mail.'));
      ul0.appendChild(para('li', 'Aucune demande de code, de carte bancaire, d’argent ni de mot de passe.'));
      pc.appendChild(ul0);
      var tourOk = el('button', '▶ Me montrer comment vérifier un mail', 'btn main');
      tourOk.addEventListener('click', function () { panel.style.display = 'none'; startTour(); });
      pc.appendChild(tourOk);
    }

    if (settings.mode === 'detail' && report.level !== 'aucun') {
      var reasons = report.reasons.concat(report.legacyReasons.filter(function (r) { return report.reasons.indexOf(r) === -1; }));
      if (reasons.length) {
        pc.appendChild(el('h3', 'Détails techniques'));
        var ul = el('ul'); reasons.slice(0, 12).forEach(function (r) { ul.appendChild(para('li', r)); }); pc.appendChild(ul);
      }
    }
    if (report.actions.length) {
      pc.appendChild(el('h3', 'Que faire maintenant'));
      var ol = el('ol'); report.actions.forEach(function (a) { ol.appendChild(para('li', a)); }); pc.appendChild(ol);
    }
    var ask = el('button', 'Demander l’avis d’un proche', 'btn');
    ask.addEventListener('click', function () {
      var body = 'Bonjour, j’ai reçu ce mail. Peux-tu regarder avant que je fasse quoi que ce soit ?\n\nDe : ' + (msg.fromName || '') + ' <' + (msg.fromEmail || '') + '>\nObjet : ' + (msg.subject || '') + '\n\nAvis de MailShield : ' + report.label + (report.chips.length ? ' (' + report.chips.join(', ') + ')' : '');
      window.open('mailto:?subject=' + encodeURIComponent('Peux-tu vérifier ce mail ?') + '&body=' + encodeURIComponent(body));
    });
    pc.appendChild(ask);
    pc.appendChild(para('div', 'Analyse faite sur votre ordinateur : le contenu du mail n’est envoyé nulle part. MailShield repère des indices connus d’hameçonnage, il ne garantit rien. Les mots soulignés en pointillés sont expliqués au survol.', 'note'));
    panel.appendChild(pc);
  }

  // ---------- Visite guidée avec flèche animée ----------
  var tour = null;
  function tourSteps() {
    var r = current.report, m = current.msg, steps = [];
    var nameTxt = m.fromName || '', dom = r.senderDomain;
    var off = r.senderOfficial ? 'Cette adresse appartient bien à « ' + r.senderOfficial + ' ». ' : '';
    var claim = (r.senderReasons.join(' ').match(/Le site officiel est ([a-z0-9.-]+)/) || r.senderReasons.join(' ').match(/officiel \(([a-z0-9.-]+)\)/) || [])[1];
    var senderEl = current.markEl || m.addrEl || m.senderEl;
    if (senderEl) {
      if (r.level !== 'aucun' && r.parts.expediteur >= 25) steps.push({ el: senderEl, t: L.TOUR.sender, v: { name: nameTxt, dom: dom, officialSentence: claim ? 'Le vrai site est ' + claim + '. ' : '' } });
      else steps.push({ el: senderEl, t: L.TOUR.senderOk, v: { dom: dom, officialSentence: off } });
    }
    var links = Array.prototype.filter.call(m.body.querySelectorAll('a[href]'), function (a) { return r.linkVerdicts[a.href] && visible(a); });
    var bad = links.filter(function (a) { return r.linkVerdicts[a.href].level !== 'aucun'; });
    (bad.length ? bad.slice(0, 2) : links.slice(0, 1)).forEach(function (a) {
      var v = r.linkVerdicts[a.href];
      steps.push({ el: a, t: v.level === 'aucun' ? L.TOUR.linkOk : L.TOUR.link, v: { host: v.host, why: v.level === 'aucun' ? (v.official ? 'C’est un site officiel de « ' + v.official + ' ».' : 'Rien de suspect ici.') : (v.reasons[0] || '') + (v.imitates ? ' Le vrai site est ' + v.imitates.domain + '.' : '') } });
    });
    var seen = {};
    Array.prototype.forEach.call(m.body.querySelectorAll('[data-ms-hl]'), function (h) {
      var ph = A.PHRASES[+h.getAttribute('data-ms-hl')];
      if (seen[ph.level] || steps.length >= 5) return; seen[ph.level] = 1;
      steps.push({ el: h, t: L.TOUR.phrase, v: { why: 'Le mail parle de « ' + h.textContent + ' ». ' + ph.why } });
    });
    steps.push({ el: null, t: L.TOUR.end, v: {} });
    return steps;
  }

  function startTour() {
    if (!current) return;
    hideTip(); endTour();
    tour = { steps: tourSteps(), i: -1 };
    cursor.style.left = (window.innerWidth / 2) + 'px'; cursor.style.top = (window.innerHeight / 2) + 'px'; cursor.style.display = 'block';
    nextStep();
  }
  function endTour() {
    tour = null; dim.style.display = 'none'; cursor.style.display = 'none'; tb.style.display = 'none';
  }
  function placeOn(r) {
    dim.style.left = (r.left - 8) + 'px'; dim.style.top = (r.top - 6) + 'px'; dim.style.width = (r.width + 16) + 'px'; dim.style.height = (r.height + 12) + 'px';
  }
  function nextStep() {
    if (!tour) return;
    tour.i++;
    var st = tour.steps[tour.i]; if (!st) { endTour(); return; }
    tb.style.display = 'none';
    var go = function () {
      if (!tour) return;
      var r = st.el ? st.el.getBoundingClientRect() : null;
      if (r) {
        dim.style.display = 'block'; placeOn(r);
        cursor.style.left = (r.left + Math.min(r.width, 160) * 0.6) + 'px'; cursor.style.top = (r.top + r.height * 0.55) + 'px';
      } else {
        dim.style.display = 'none'; cursor.style.left = (window.innerWidth / 2) + 'px'; cursor.style.top = (window.innerHeight / 2 - 120) + 'px';
      }
      setTimeout(function () {
        if (!tour) return;
        cursor.classList.remove('click'); void cursor.getBoundingClientRect(); cursor.classList.add('click');
        tb.replaceChildren();
        tb.appendChild(el('div', st.t.title, 'tt'));
        tb.appendChild(para('div', L.fill(st.t.text, st.v)));
        var nav = el('div', null, 'nav'), dots = el('span', null, 'dots');
        tour.steps.forEach(function (_, k) { dots.appendChild(el('i', null, k === tour.i ? 'on' : '')); });
        var quit = el('button', 'Quitter', 'quit'); quit.addEventListener('click', endTour);
        var last = tour.i === tour.steps.length - 1;
        var nx = el('button', last ? 'Terminer ✓' : 'Étape suivante ▸', 'next'); nx.addEventListener('click', nextStep);
        nav.append(dots, quit, nx); tb.appendChild(nav);
        tb.style.display = 'block';
        var bw = 340, bh = tb.offsetHeight;
        if (r) {
          var below = r.bottom + 18 + bh < window.innerHeight;
          tb.style.left = Math.max(8, Math.min(r.left, window.innerWidth - bw - 8)) + 'px';
          tb.style.top = (below ? r.bottom + 18 : Math.max(8, r.top - bh - 18)) + 'px';
        } else { tb.style.left = (window.innerWidth / 2 - bw / 2) + 'px'; tb.style.top = (window.innerHeight / 2 - bh / 2) + 'px'; }
        nx.focus();
      }, 950);
    };
    if (st.el) { st.el.scrollIntoView({ behavior: 'smooth', block: 'center' }); setTimeout(go, 450); } else go();
  }
  document.addEventListener('keydown', function (e) { if (tour && e.key === 'Escape') endTour(); }, true);
  window.addEventListener('scroll', function () { if (tour && tour.steps[tour.i] && tour.steps[tour.i].el) placeOn(tour.steps[tour.i].el.getBoundingClientRect()); }, true);

  var lastOpener = null;
  function togglePanel(force) {
    if (!current) return;
    var show = force != null ? force : panel.style.display !== 'block';
    if (show) renderPanel(current.report, current.msg);
    panel.style.display = show ? 'block' : 'none';
    if (show) { var hd = panel.querySelector('.ph'); if (hd) { hd.setAttribute('tabindex', '-1'); hd.focus(); } }
    else if (lastOpener && lastOpener.isConnected) { lastOpener.setAttribute('aria-expanded', 'false'); lastOpener.focus(); }
  }
  // Échap ferme le panneau et rend la main au bouton « Voir pourquoi ».
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && panel.style.display === 'block' && !tour) togglePanel(false); }, true);

  // ---------- Bulles au survol ----------
  function showTip(x, y, level, title, lines) {
    tip.replaceChildren();
    var head = el('div'); var b = el('b', title, 'l-' + level); head.appendChild(b); tip.appendChild(head);
    lines.forEach(function (l) { var d = el('div', null, 'r'); if (l.host) { d.appendChild(document.createTextNode(l.pre)); d.appendChild(el('span', l.host, 'host')); } else d.textContent = l; tip.appendChild(d); });
    tip.style.display = 'block';
    var w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.min(x + 14, window.innerWidth - w - 8) + 'px';
    tip.style.top = (y + 18 + h > window.innerHeight ? y - h - 12 : y + 18) + 'px';
  }
  function hideTip() { tip.style.display = 'none'; }

  document.addEventListener('mousemove', function (ev) { explain(ev.target, ev.clientX, ev.clientY); }, true);
  // Même explication au clavier : la bulle s'ouvre quand un lien reçoit le focus (touche Tab).
  document.addEventListener('focusin', function (ev) {
    var t = ev.target; if (!(t instanceof Element) || !t.closest('a[href]')) return;
    var r = t.getBoundingClientRect(); explain(t, r.left, r.bottom - 10);
  }, true);
  document.addEventListener('focusout', function () { hideTip(); }, true);
  function explain(t, cx, cy) {
    var ev = { clientX: cx, clientY: cy };
    if (!current || !current.msg.body.isConnected) { hideTip(); return; }
    if (!(t instanceof Element)) return;
    var a = t.closest('a[href]');
    if (a && current.msg.body.contains(a)) {
      var v = current.report.linkVerdicts[a.href];
      if (!v) { hideTip(); return; }
      var title = v.level === 'danger' ? 'Lien dangereux' : v.level === 'prudence' ? 'Lien à vérifier' : (v.reasons.length ? 'Petit indice sur ce lien' : 'Aucun signal sur ce lien');
      var lines = [{ pre: 'Ce lien mène vraiment à : ', host: v.host }];
      if (v.official) lines.push('Site officiel reconnu : ' + v.official + '.');
      v.reasons.slice(0, 3).forEach(function (r) { lines.push(r); });
      showTip(ev.clientX, ev.clientY, v.level, title, lines); return;
    }
    var hl = t.closest('[data-ms-hl]');
    if (hl) { var ph = A.PHRASES[+hl.getAttribute('data-ms-hl')]; showTip(ev.clientX, ev.clientY, ph.level, ph.level === 'danger' ? 'Attention' : 'Point à vérifier', [ph.why]); return; }
    var snd = t.closest('[data-ms-mark]');
    if (snd && current.msg.senderEl && (snd === current.msg.senderEl || snd.contains(current.msg.senderEl) || current.msg.senderEl.contains(snd))) {
      showTip(ev.clientX, ev.clientY, snd.getAttribute('data-ms-mark'), 'Expéditeur suspect', current.report.senderReasons.slice(0, 3)); return;
    }
    hideTip();
  }

  // ---------- Boucle principale ----------
  function run() {
    var msg = readMessage();
    if (!msg) { if (current) { clearMarks(); current = null; panel.style.display = 'none'; } return; }
    if (current && current.key === msg.key && current.band.isConnected) return;
    clearMarks();
    var report = A.analyzeMail(msg);
    var band = buildBand(report, msg);
    var pendingJudge = settings.judge && !judged[msg.key] && !isTrusted(msg) && report.level !== 'danger';
    var markEl = null;
    // Au-dessus du message, sur toute la largeur (dans le message, Gmail le coince dans la colonne de l'avatar).
    msg.insert(band);
    if (report.level !== 'aucun' && !pendingJudge) {
      if (msg.senderEl && report.parts.expediteur >= 25) {
        var emailEl = msg.addrEl || msg.senderEl; markEl = emailEl;
        mark(emailEl, report.parts.expediteur >= 55 ? 'danger' : 'prudence');
        if (emailEl !== msg.senderEl) msg.senderEl.setAttribute('data-ms-mark', emailEl.getAttribute('data-ms-mark'));
      }
      msg.body.querySelectorAll('a[href]').forEach(function (a) { var v = report.linkVerdicts[a.href]; if (v && v.level !== 'aucun') mark(a, v.level); });
      highlightPhrases(msg.body, report);
    }
    if (!markEl) markEl = msg.addrEl || msg.senderEl;
    if (tour) endTour();
    current = { key: msg.key, msg: msg, report: report, band: band, markEl: markEl };
    if (panel.style.display === 'block') renderPanel(report, msg);
  }

  var timer = 0;
  function schedule() { clearTimeout(timer); timer = setTimeout(run, 450); }
  new MutationObserver(function (muts) {
    // Ignore nos propres modifications
    if (muts.every(function (m) { return m.target === layer || (m.target.closest && m.target.closest('.mailshield-band,[data-ms-hl]')); })) return;
    schedule();
  }).observe(document.body, { childList: true, subtree: true });
  window.addEventListener('hashchange', schedule);
  schedule();
})();
