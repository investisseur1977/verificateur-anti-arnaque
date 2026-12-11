'use strict';
/*
 * Pas Dupe dans Outlook (version bureau) : volet épinglable + barre d'information au-dessus du mail.
 * Même moteur que l'extension (scam-checks.js, analyse.js, lecons.js). Le mail est analysé dans ce volet,
 * sur votre ordinateur : rien n'est envoyé. Écrit en ES5 pour les versions d'Outlook plus anciennes.
 */
(function () {
  var S = window.MSScam, A = window.MSAnalyse, L = window.MSLecons;
  var COLORS = { danger: '#c0262d', prudence: '#b45309', aucun: '#1f7a4a' };
  var app = document.getElementById('app');
  var BAR_KEY = 'pasdupe';
  var token = 0;

  // ---------- Expéditeurs connus (sur cet ordinateur seulement) ----------
  function getTrusted() { try { var v = JSON.parse(localStorage.getItem('ms-trusted') || '[]'); return Array.isArray(v) ? v : []; } catch (e) { return []; } }
  function setTrust(email, on) {
    var e = String(email || '').toLowerCase(), list = getTrusted().filter(function (x) { return x !== e; });
    if (on) list.push(e);
    try { localStorage.setItem('ms-trusted', JSON.stringify(list)); } catch (x) {}
  }
  function isTrusted(email) { return !!email && getTrusted().indexOf(String(email).toLowerCase()) !== -1; }

  // ---------- Listes d'arnaques signées (téléchargées depuis le site, rien n'est envoyé) ----------
  function loadRules() {
    try {
      var seen = +(localStorage.getItem('ms-regles-version') || 0);
      fetch('../regles.json', { cache: 'no-cache' }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
        return S.verifyRules(d, seen - 1).then(function (ok) {
          if (!ok) return;
          S.applyRules(d);
          try { localStorage.setItem('ms-regles-version', String(d.version)); } catch (e) {}
        });
      }).catch(function () {});
    } catch (e) {}
  }

  // ---------- Lecture du mail ouvert ----------
  function bodyAs(item, type, cb) {
    try { item.body.getAsync(type, function (r) { cb(r && r.status === 'succeeded' ? String(r.value || '') : ''); }); } catch (e) { cb(''); }
  }
  function readMail(item, done) {
    var from = item.from || item.sender || {};
    var mail = { client: 'Outlook', subject: String(item.subject || ''), fromName: String(from.displayName || ''), fromEmail: /@/.test(from.emailAddress || '') ? String(from.emailAddress).toLowerCase() : '', links: [], text: '', html: '' };
    bodyAs(item, Office.CoercionType.Html, function (html) {
      bodyAs(item, Office.CoercionType.Text, function (text) {
        if (text.length > 60000) text = text.slice(0, 40000) + '\n' + text.slice(-20000);
        mail.text = text;
        try {
          var doc = new DOMParser().parseFromString(html, 'text/html'); // analyse seulement : rien n'est exécuté ni chargé
          var as = doc.querySelectorAll('a[href]');
          for (var i = 0; i < as.length && i < 6000; i++) mail.links.push({ href: as[i].getAttribute('href'), text: (as[i].textContent || '').replace(/\s+/g, ' ').trim() });
          mail.html = html.length > 200000 ? html.slice(0, 200000) : html;
        } catch (e) {}
        done(mail);
      });
    });
  }

  // ---------- Barre d'information de Outlook (au-dessus du mail) ----------
  function barText(report) {
    var t;
    if (report.level === 'danger') t = 'Pas Dupe : Danger, arnaque probable. Ne cliquez sur aucun lien. Voir le volet Pas Dupe.';
    else if (report.level === 'prudence') t = 'Pas Dupe : Prudence. Ce mail présente des signes suspects' + (report.chips.length ? ' (' + report.chips.slice(0, 3).join(', ').toLowerCase() + ')' : '') + '. Voir le volet Pas Dupe.';
    else t = 'Pas Dupe : aucun signal détecté.';
    return t.length > 150 ? t.slice(0, 147) + '…' : t;
  }
  function setBar(item, report) {
    try {
      var nm = item.notificationMessages; if (!nm) return;
      var details = report.level === 'danger'
        ? { type: 'errorMessage', message: barText(report) }
        : { type: 'informationalMessage', message: barText(report), icon: 'Icon.16x16', persistent: false };
      nm.replaceAsync(BAR_KEY, details, function () {});
    } catch (e) {}
  }
  function clearBar(item) { try { item.notificationMessages.removeAsync(BAR_KEY, function () {}); } catch (e) {} }

  // ---------- Affichage dans le volet ----------
  function el(tag, text, cls) { var e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; }
  function para(tag, text, cls) { var e = el(tag, null, cls); e.appendChild(L.withGlossary(document, text)); return e; }
  function barColor(n) { return n >= 55 ? COLORS.danger : n >= 25 ? '#f59e0b' : '#1f7a4a'; }
  function level3(n) { return n >= 55 ? 'suspect' : n >= 25 ? 'à vérifier' : 'rien de suspect'; }

  function render(mail, report, item) {
    app.replaceChildren ? app.replaceChildren() : (app.innerHTML = '');
    var known = isTrusted(mail.fromEmail);
    var word = el('div', report.label, 'word'); word.style.color = COLORS[report.level]; app.appendChild(word);
    app.appendChild(el('div', 'Indice de risque : ' + report.score + ' / 100', 'num'));
    if (report.level === 'danger') app.appendChild(el('p', known ? 'Son compte a peut-être été piraté : ne cliquez sur rien et appelez-le avant de répondre.' : 'Ne cliquez sur aucun lien et ne donnez aucune information.'));
    if (known && report.level !== 'danger') app.appendChild(el('p', '✓ Expéditeur que vous connaissez (' + mail.fromEmail + ')', 'ok'));
    if (report.level !== 'aucun' && report.chips.length) {
      var chips = el('div', null, 'chips'); report.chips.forEach(function (c) { chips.appendChild(el('span', c, 'chip')); }); app.appendChild(chips);
    }
    var bars = el('div', null, 'bars');
    [['Expéditeur', report.parts.expediteur], ['Liens', report.parts.liens], ['Contenu', report.parts.contenu]].forEach(function (p) {
      var row = el('div', null, 'row'), lab = el('div', null, 'lab'); lab.appendChild(el('span', p[0])); lab.appendChild(el('span', level3(p[1])));
      var bar = el('div', null, 'bar'), fill = el('i'); fill.style.width = Math.max(3, p[1]) + '%'; fill.style.background = barColor(p[1]); bar.appendChild(fill); row.appendChild(lab); row.appendChild(bar); bars.appendChild(row);
    });
    app.appendChild(bars);
    var top = Math.max(report.parts.expediteur, report.parts.liens, report.parts.contenu);
    if ((report.level === 'danger' && top < 55) || (report.level === 'prudence' && top < 25)) {
      var why = report.critical ? 'Un indice grave suffit' : report.chips.indexOf('Classé en spam') !== -1 && report.score - 25 < (report.level === 'danger' ? 55 : 25) ? 'Classé en spam par votre messagerie' : 'Plusieurs indices se cumulent';
      app.appendChild(el('div', why, 'cumul'));
    }

    // Liens
    var bad = Object.keys(report.linkVerdicts).filter(function (k) { return report.linkVerdicts[k].level !== 'aucun'; });
    if (report.level !== 'aucun' || bad.length) {
      app.appendChild(el('h3', 'Les liens du mail'));
      if (bad.length) {
        var ul = el('ul', null, 'lk');
        bad.slice(0, 8).forEach(function (k) {
          var v = report.linkVerdicts[k], li = el('li'); li.appendChild(el('b', v.host)); li.appendChild(document.createTextNode(' : ' + (v.reasons[0] || 'à vérifier'))); ul.appendChild(li);
        });
        app.appendChild(ul);
      } else app.appendChild(el('p', report.checked.links ? 'Aucun lien déguisé n’a été repéré.' : 'Aucun lien dans ce mail.'));
    } else {
      app.appendChild(el('h3', 'Ce que nous avons vérifié'));
      var ul0 = el('ul');
      ul0.appendChild(para('li', 'L’expéditeur écrit depuis l’adresse ' + (report.senderDomain || 'inconnue') + (report.senderOfficial ? ', qui appartient bien à « ' + report.senderOfficial + ' ».' : report.senderReasons.length ? '. Petit indice, trop faible pour une alerte : ' + report.senderReasons[0] : ', sans imitation d’un organisme connu.')));
      ul0.appendChild(para('li', report.checked.links ? report.checked.links + (report.checked.links > 1 ? ' liens vérifiés' : ' lien vérifié') + ', vers : ' + report.checked.linkHosts.join(', ') + '. Aucun lien déguisé.' : 'Aucun lien dans ce mail.'));
      ul0.appendChild(para('li', 'Aucune demande de code, de carte bancaire, d’argent ni de mot de passe.'));
      app.appendChild(ul0);
    }

    // Fiches « Comment le repérer seul »
    if (report.level !== 'aucun') {
      var traps = report.traps.filter(function (t) { return L.LESSONS[t]; });
      if (traps.length) {
        app.appendChild(el('h3', 'Comprendre ' + (traps.length > 1 ? 'les pièges' : 'le piège')));
        traps.forEach(function (t, k) {
          var lsn = L.LESSONS[t], d = el('details', null, 'lesson'); if (k < 1) d.open = true;
          d.appendChild(el('summary', lsn.title));
          lsn.steps.forEach(function (st) { d.appendChild(para('p', st)); });
          app.appendChild(d);
        });
      }
    }
    if (report.actions.length) {
      app.appendChild(el('h3', 'Que faire ?'));
      var ol = el('ol'); report.actions.forEach(function (a) { ol.appendChild(para('li', a)); }); app.appendChild(ol);
    }

    // Actions
    var acts = el('div');
    if (known) {
      var un = el('button', 'Retirer de mes expéditeurs connus'); un.onclick = function () { setTrust(mail.fromEmail, false); render(mail, report, item); }; acts.appendChild(un);
    } else if (report.level !== 'danger' && mail.fromEmail && report.parts.expediteur < 25) {
      var tr = el('button', '✓ Je connais cet expéditeur'); tr.title = 'Ses prochains mails afficheront « Expéditeur que vous connaissez ». Les alertes graves restent affichées.';
      tr.onclick = function () { setTrust(mail.fromEmail, true); render(mail, report, item); }; acts.appendChild(tr);
    }
    var ask = el('button', 'Demander l’avis d’un proche');
    ask.onclick = function () {
      var body = 'Bonjour,<br>j’ai reçu ce mail. Peux-tu regarder avant que je fasse quoi que ce soit ?<br><br>De : ' + esc(mail.fromName) + ' &lt;' + esc(mail.fromEmail) + '&gt;<br>Objet : ' + esc(mail.subject) + '<br><br>Avis de Pas Dupe : ' + esc(report.label) + (report.chips.length ? ' (' + esc(report.chips.join(', ')) + ')' : '');
      try { Office.context.mailbox.displayNewMessageForm({ subject: 'Peux-tu vérifier ce mail ?', htmlBody: body }); } catch (e) {}
    };
    acts.appendChild(ask);
    app.appendChild(acts);

    if (report.level !== 'aucun') {
      var det = el('details'); det.style.marginTop = '12px'; det.appendChild(el('summary', 'Détails techniques'));
      var ulr = el('ul'); report.reasons.concat(report.legacyReasons.filter(function (r) { return report.reasons.indexOf(r) === -1; })).slice(0, 12).forEach(function (r) { ulr.appendChild(para('li', r)); });
      det.appendChild(ulr); app.appendChild(det);
    }
    app.appendChild(el('p', 'Analyse faite sur votre ordinateur : le contenu du mail n’est envoyé nulle part. Pas Dupe repère des indices connus d’hameçonnage, il ne garantit pas qu’un mail est fiable.', 'note'));
  }
  function esc(s) { return String(s || '').replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }

  // ---------- Cycle de vie ----------
  var lastItem = null;
  function run() {
    var item = Office.context.mailbox && Office.context.mailbox.item, my = ++token;
    if (lastItem && lastItem !== item) clearBar(lastItem);
    lastItem = item;
    if (!item) { app.innerHTML = ''; app.appendChild(el('div', 'Ouvrez un mail pour le vérifier.', 'empty')); return; }
    readMail(item, function (mail) {
      if (my !== token) return; // un autre mail a été ouvert entre-temps
      var report;
      try { report = A.analyzeMail(mail); } catch (e) { app.innerHTML = ''; app.appendChild(el('div', 'Ce mail n’a pas pu être analysé. Faites preuve de prudence.', 'empty')); return; }
      setBar(item, report);
      render(mail, report, item);
    });
  }

  Office.onReady(function () {
    loadRules();
    try { Office.context.mailbox.addHandlerAsync(Office.EventType.ItemChanged, run, function () {}); } catch (e) {}
    run();
  });
})();
