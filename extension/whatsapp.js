'use strict';
/*
 * MailShield dans WhatsApp Web. Lit les messages affichés à l'écran, sur cet ordinateur
 * (rien n'est envoyé). N'analyse que les conversations avec un numéro inconnu (non enregistré).
 * - une étiquette sous chaque message reçu (rouge, orange, ou petite coche verte) ;
 * - un bandeau en haut de la conversation si l'ensemble ressemble à une arnaque.
 * On ne modifie pas le texte des messages : WhatsApp redessine souvent sa page.
 */
(function () {
  if (window.__mailshieldWA) return; window.__mailshieldWA = true;
  var S = globalThis.MSScam, L = globalThis.MSLecons;
  var api = typeof browser !== 'undefined' ? browser : chrome;
  var COLORS = { danger: '#c0262d', prudence: '#b45309', aucun: '#1f7a4a' };
  var CHIP = { parcel: 'Faux colis', 'small-fee': 'Petite somme à payer', fine: 'Fausse amende', health: 'Faux message santé', tax: 'Faux remboursement d’impôts', cpf: 'Arnaque au CPF', 'bank-alert': 'Fausse alerte bancaire', 'call-number': 'Numéro à rappeler', 'hi-mum': 'Faux proche', 'money-request': 'Demande d’argent pressante', urgency: 'Urgence', 'code-request': 'Demande de code', 'card-data': 'Demande de carte bancaire', investment: 'Faux placement', prize: 'Faux gain', job: 'Faux emploi', romance: 'Arnaque sentimentale', 'whatsapp-move': 'Autre messagerie', 'list-phrase': 'Formule d’arnaque signalée', link: 'Lien douteux', 'theme-plus-link': 'Thème d’arnaque + lien' };

  try {
    api.storage.local.get('rules').then(function (o) { if (o.rules) S.applyRules(o.rules); schedule(true); });
    api.storage.onChanged.addListener(function (ch) { if (ch.rules) { S.applyRules(ch.rules.newValue); schedule(true); } });
  } catch (e) {}

  // ---------- Couche flottante : bandeau + bulle (shadow DOM fermé, hors de la page WhatsApp) ----------
  var layer = document.createElement('div');
  layer.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483646';
  var shadow = layer.attachShadow({ mode: 'closed' });
  var css = document.createElement('style');
  css.textContent = [
    '*{box-sizing:border-box;font-family:system-ui,"Segoe UI",Roboto,Arial,sans-serif}',
    '.band{position:fixed;display:none;pointer-events:auto;border:2px solid;border-radius:12px;padding:10px 14px;font-size:14px;line-height:1.45;color:#1f2937;box-shadow:0 6px 18px #0002}',
    '.band b{display:block;font-size:15px}.band .x{position:absolute;right:8px;top:6px;border:0;background:none;font-size:18px;cursor:pointer;color:#475569}',
    '.band button.more{border:0;background:none;color:#1d4ed8;font-weight:700;cursor:pointer;padding:0;font-size:14px;margin-top:4px}',
    '.band ol,.band ul{margin:6px 0 0 18px;padding:0}.band li{margin:3px 0}',
    '.tip{position:fixed;display:none;max-width:320px;background:#111827;color:#fff;border-radius:10px;padding:10px 12px;font-size:13px;line-height:1.45;box-shadow:0 10px 26px #0005}',
    '.tip b{display:block;margin-bottom:3px}.tip .r{margin-top:4px}'
  ].join('\n');
  shadow.appendChild(css);
  var band = document.createElement('div'); band.className = 'band'; shadow.appendChild(band);
  var tip = document.createElement('div'); tip.className = 'tip'; shadow.appendChild(tip);
  (document.body || document.documentElement).appendChild(layer);
  function el(tag, text, cls) { var e = document.createElement(tag); if (text != null) e.textContent = String(text); if (cls) e.className = cls; return e; }

  // ---------- Lecture de la conversation ----------
  function visible(n) { if (!n || !n.isConnected) return false; var r = n.getBoundingClientRect(); return r.width > 10 && r.height > 8; }
  function chatTitle(main) {
    var h = main.querySelector('header'); if (!h) return '';
    var t = h.querySelector('span[title]') || h.querySelector('span[dir="auto"]');
    return t ? (t.getAttribute('title') || t.textContent || '').trim() : '';
  }
  // Numéro inconnu : le titre de la conversation est un numéro, pas un nom enregistré.
  function isUnknownNumber(title) { return /^\+?[0-9][0-9\s().-]{6,}$/.test(title); }

  function readChat() {
    var main = document.getElementById('main'); if (!main) return null;
    var title = chatTitle(main);
    var rows = Array.prototype.filter.call(main.querySelectorAll('.message-in'), visible).slice(-40);
    var msgs = rows.map(function (row) {
      var parts = Array.prototype.map.call(row.querySelectorAll('span.selectable-text'), function (s) { return s.innerText || s.textContent || ''; });
      var links = Array.prototype.map.call(row.querySelectorAll('a[href]'), function (a) { return a.href; });
      return { row: row, text: (parts.join('\n') + (links.length ? '\n' + links.join('\n') : '')).trim() };
    }).filter(function (m) { return m.text; });
    return { main: main, title: title, unknown: isUnknownNumber(title), msgs: msgs };
  }

  // ---------- Étiquettes sous les messages ----------
  function tagFor(row, res) {
    var host = row.querySelector(':scope > .ms-wa-tag');
    var sig = res.level + '|' + res.signals.map(function (s) { return s.id; }).join(',');
    if (host && host.getAttribute('data-sig') === sig) return;
    if (host) host.remove();
    host = document.createElement('div'); host.className = 'ms-wa-tag'; host.setAttribute('data-sig', sig);
    host.style.cssText = 'display:block;margin:2px 0 6px 12px;pointer-events:auto';
    var sh = host.attachShadow({ mode: 'closed' });
    var st = document.createElement('style');
    st.textContent = '.t{display:inline-flex;gap:5px;align-items:center;border-radius:99px;padding:2px 10px;font:700 12px/1.6 system-ui,"Segoe UI",Arial,sans-serif;color:#fff;cursor:help}.ok{background:#e7f6ec;color:#1f7a4a;font-weight:600;padding:0 8px}';
    sh.appendChild(st);
    var t;
    if (res.level === 'aucun') { t = el('span', '✓', 't ok'); t.title = 'MailShield : aucun signal dans ce message. Restez attentif : aucun outil ne voit tout.'; }
    else {
      var first = res.signals.slice().sort(function (a, b) { return b.points - a.points; })[0];
      t = el('span', '⚠ ' + (res.level === 'danger' ? 'Danger : arnaque probable' : 'Prudence') + (first && CHIP[first.id] ? ' · ' + CHIP[first.id] : ''), 't');
      t.style.background = COLORS[res.level];
      t.addEventListener('mouseenter', function (e) { showTip(t, res); });
      t.addEventListener('mouseleave', hideTip);
    }
    sh.appendChild(t);
    row.appendChild(host);
  }
  function showTip(anchor, res) {
    tip.replaceChildren();
    var first = res.signals.slice().sort(function (a, b) { return b.points - a.points; })[0];
    var lesson = first && L.LESSONS[first.id];
    var head = el('b', lesson ? lesson.title : (res.level === 'danger' ? 'Danger : arnaque probable' : 'Prudence : message suspect')); head.style.color = res.level === 'danger' ? '#fca5a5' : '#fcd34d';
    tip.appendChild(head);
    res.signals.slice(0, 3).forEach(function (s) { tip.appendChild(el('div', s.reason, 'r')); });
    if (lesson) tip.appendChild(el('div', '👉 ' + lesson.steps[lesson.steps.length - 1], 'r'));
    tip.style.display = 'block';
    var r = anchor.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.min(r.left, window.innerWidth - w - 8) + 'px';
    tip.style.top = (r.bottom + 8 + h > window.innerHeight ? r.top - h - 8 : r.bottom + 8) + 'px';
  }
  function hideTip() { tip.style.display = 'none'; }

  // ---------- Bandeau de conversation ----------
  var closedFor = {}, expanded = false, last = null;
  function renderBand(chat, res) {
    if (!res || res.level === 'aucun' || closedFor[chat.title]) { band.style.display = 'none'; return; }
    band.replaceChildren();
    band.style.borderColor = COLORS[res.level];
    band.style.background = res.level === 'danger' ? '#fdecea' : '#fff6e0';
    var ids = res.signals.map(function (s) { return s.id; });
    var main = ids.filter(function (i) { return L.LESSONS[i]; })[0];
    var title = el('b', '🛡 ' + (res.level === 'danger' ? 'Danger' : 'Prudence') + ' : ' + (main ? 'cette conversation ressemble à l’arnaque « ' + L.LESSONS[main].title.replace(/^(Le|La|L’|Les) /, '').toLowerCase() + ' »' : 'cette conversation présente des signes d’arnaque'));
    title.style.color = COLORS[res.level];
    band.appendChild(title);
    var acts = S.actionsFor(res).map(function (a) { return a.replace('Signalez le SMS en le transférant gratuitement au 33700, puis supprimez-le.', 'Signalez le contact dans WhatsApp (menu du contact > Signaler), puis bloquez-le.'); });
    band.appendChild(el('div', acts[1] || acts[0] || ''));
    var more = el('button', expanded ? 'Masquer ▴' : 'Voir pourquoi ▾', 'more');
    more.addEventListener('click', function () { expanded = !expanded; renderBand(chat, res); });
    band.appendChild(more);
    if (expanded) {
      var ul = el('ul'); res.signals.slice(0, 6).forEach(function (s) { ul.appendChild(el('li', s.reason)); }); band.appendChild(ul);
      band.appendChild(el('div', 'Que faire maintenant :')).style.marginTop = '8px';
      var ol = el('ol'); acts.forEach(function (a) { ol.appendChild(el('li', a)); }); band.appendChild(ol);
    }
    var x = el('button', '×', 'x'); x.setAttribute('aria-label', 'Fermer'); x.addEventListener('click', function () { closedFor[chat.title] = true; band.style.display = 'none'; });
    band.appendChild(x);
    band.style.display = 'block';
    place(chat);
  }
  function place(chat) {
    if (band.style.display !== 'block' || !chat || !chat.main.isConnected) return;
    var h = chat.main.querySelector('header'), r = chat.main.getBoundingClientRect();
    var top = h ? h.getBoundingClientRect().bottom + 8 : r.top + 8;
    band.style.left = (r.left + 16) + 'px'; band.style.width = Math.max(260, r.width - 32) + 'px'; band.style.top = top + 'px';
  }
  window.addEventListener('resize', function () { place(last); });

  // ---------- Boucle principale ----------
  function run(force) {
    var chat = readChat();
    if (!chat || !chat.unknown || !chat.msgs.length) { band.style.display = 'none'; last = null; return; }
    if (last && last.title !== chat.title) expanded = false;
    chat.msgs.forEach(function (m) {
      var r = S.analyzeMessage(m.text); if (!r.ok) return;
      // Un indice, même faible, ne doit jamais recevoir la coche verte.
      if (r.level === 'aucun' && r.signals.length) r = Object.assign({}, r, { level: 'prudence' });
      tagFor(m.row, r);
    });
    var all = S.analyzeMessage(chat.msgs.map(function (m) { return m.text; }).join('\n'));
    last = chat;
    renderBand(chat, all.ok ? all : null);
  }
  var timer = 0;
  function schedule() { clearTimeout(timer); timer = setTimeout(run, 500); }
  new MutationObserver(function (muts) {
    if (muts.every(function (m) { return m.target === layer || (m.target.closest && m.target.closest('.ms-wa-tag')) || Array.prototype.every.call(m.addedNodes, function (n) { return n.className === 'ms-wa-tag'; }) && m.removedNodes.length === 0; })) return;
    schedule();
  }).observe(document.body, { childList: true, subtree: true });
  schedule();
})();
