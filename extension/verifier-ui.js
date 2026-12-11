
(function () {
  'use strict';
  var S = window.MSScam;
  var $ = function (id) { return document.getElementById(id); };

  // Onglets
  var tabs = ['msg', 'url', 'call'];
  tabs.forEach(function (k) {
    $('t-' + k).addEventListener('click', function () {
      tabs.forEach(function (o) {
        $('t-' + o).setAttribute('aria-selected', String(o === k));
        $('p-' + o).hidden = o !== k;
      });
      $('result').textContent = '';
    });
  });

  // Questions d'appel (construites sans innerHTML)
  function addQuestions(list, host) {
    list.forEach(function (q) {
      var row = document.createElement('div'); row.className = 'q';
      var cb = document.createElement('input'); cb.type = 'checkbox'; cb.id = 'c-' + q.id; cb.dataset.id = q.id;
      var lb = document.createElement('label'); lb.htmlFor = cb.id; lb.textContent = q.q;
      row.appendChild(cb); row.appendChild(lb); host.appendChild(row);
    });
  }
  addQuestions(S.CALL_QUESTIONS, $('call-questions'));
  addQuestions(S.CALL_CONTEXT, $('call-context'));

  function el(tag, text, cls) { var e = document.createElement(tag); if (text) e.textContent = text; if (cls) e.className = cls; return e; }

  function render(r, sharedText) {
    var out = $('result'); out.textContent = '';
    if (!r.ok) { out.appendChild(el('p', r.error, 'err')); return; }
    var box = el('div', '', 'verdict ' + r.level);
    box.appendChild(el('h2', r.label));
    if (r.signals.length) {
      box.appendChild(el('p', r.level === 'danger' ? 'Ce que nous avons repéré :' : 'Points à vérifier :'));
      var ul = el('ul'); r.signals.forEach(function (s) { ul.appendChild(el('li', s.reason)); }); box.appendChild(ul);
    }
    if (r.note) box.appendChild(el('p', r.note));
    var acts = S.actionsFor(r);
    if (acts.length) {
      box.appendChild(el('p', 'Que faire maintenant :'));
      var ol = el('ol'); acts.forEach(function (a) { ol.appendChild(el('li', a)); }); box.appendChild(ol);
    }
    if (sharedText) {
      var b = el('button', 'Demander l’avis d’un proche', 'share');
      b.addEventListener('click', function () { askRelative(sharedText, r.label); });
      box.appendChild(b);
    }
    out.appendChild(box);
    box.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // Partage choisi par la personne : rien ne part sans son geste.
  function askRelative(text, label) {
    var body = 'Bonjour, j’ai reçu ceci. Est-ce que tu peux regarder avant que je fasse quoi que ce soit ?\n\n' + text + '\n\n(Avis de l’outil : ' + label + ')';
    if (navigator.share) { navigator.share({ text: body }).catch(function () {}); return; }
    location.href = 'mailto:?subject=' + encodeURIComponent('Peux-tu vérifier ce message ?') + '&body=' + encodeURIComponent(body);
  }

  document.querySelectorAll('[data-run]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var k = btn.dataset.run;
      if (k === 'msg') { var m = $('msg').value; render(S.analyzeMessage(m), m); }
      if (k === 'url') { var u = $('url').value; render(S.analyzeUrl(u), u); }
      if (k === 'call') {
        var ans = {}, picked = [];
        document.querySelectorAll('#p-call input[type=checkbox]').forEach(function (c) {
          ans[c.dataset.id] = c.checked;
          if (c.checked) picked.push('- ' + c.nextSibling.textContent);
        });
        render(S.analyzeCall(ans), picked.length ? 'Pendant un appel :\n' + picked.join('\n') : '');
      }
    });
  });

  // « Coller et vérifier » : un seul geste au lieu de coller puis cliquer.
  document.querySelectorAll('[data-paste]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var k = btn.dataset.paste, field = $(k);
      if (!navigator.clipboard || !navigator.clipboard.readText) { field.focus(); return; }
      navigator.clipboard.readText().then(function (t) {
        if (!t || !t.trim()) { field.focus(); return; }
        field.value = t; document.querySelector('[data-run="' + k + '"]').click();
      }).catch(function () { field.focus(); });
    });
  });

  // Lien ou texte transmis par le menu clic droit de l'extension (dans l'adresse locale, jamais envoyé).
  function fromHash() {
    var h = location.hash.slice(1), m;
    if ((m = h.match(/^url=(.*)$/))) { $('t-url').click(); $('url').value = decodeURIComponent(m[1]); document.querySelector('[data-run="url"]').click(); }
    else if ((m = h.match(/^text=(.*)$/))) { $('msg').value = decodeURIComponent(m[1]); document.querySelector('[data-run="msg"]').click(); }
  }
  // Listes mises à jour (stockées sur cet ordinateur par l'extension).
  var ext = typeof browser !== 'undefined' ? browser : (typeof chrome !== 'undefined' ? chrome : null);
  if (ext && ext.storage && ext.storage.local) ext.storage.local.get('rules').then(function (o) { if (o.rules) S.applyRules(o.rules); fromHash(); }, fromHash);
  else fromHash();
})();
