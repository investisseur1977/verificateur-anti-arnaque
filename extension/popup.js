'use strict';
var api = typeof browser !== 'undefined' ? browser : chrome;
var box = document.getElementById('sites');
api.storage.local.get('siteAlerts').then(function (o) { box.checked = o.siteAlerts !== false; });
box.addEventListener('change', function () { api.storage.local.set({ siteAlerts: box.checked }); });
document.getElementById('open').addEventListener('click', function () { api.tabs.create({ url: api.runtime.getURL('verifier.html') }); window.close(); });
var judge = document.getElementById('judge'), stat = document.getElementById('stat');
var NAMES = (typeof MSLecons !== 'undefined') ? MSLecons.LESSONS : {};
api.storage.local.get(['judge', 'stats', 'mode']).then(function (o) {
  judge.checked = !!o.judge;
  var month = new Date().toISOString().slice(0, 7), st = o.stats;
  if (st && st.month === month && st.total) {
    stat.hidden = false;
    stat.textContent = '📈 Ce mois-ci : ' + st.correct + ' bonne' + (st.correct > 1 ? 's' : '') + ' réponse' + (st.correct > 1 ? 's' : '') + ' sur ' + st.total + '.';
    var worst = Object.keys(st.missed || {}).sort(function (a, b) { return st.missed[b] - st.missed[a]; })[0];
    if (worst && NAMES[worst]) { stat.appendChild(document.createElement('br')); stat.appendChild(document.createTextNode('Point à travailler : ' + NAMES[worst].title.toLowerCase() + '.')); }
  }
  setMode(o.mode || 'simple');
});
judge.addEventListener('change', function () { api.storage.local.set({ judge: judge.checked }); });
function setMode(m) { document.querySelectorAll('.seg button').forEach(function (b) { b.className = b.dataset.m === m ? 'on' : ''; }); }
document.querySelectorAll('.seg button').forEach(function (b) { b.addEventListener('click', function () { api.storage.local.set({ mode: b.dataset.m }); setMode(b.dataset.m); }); });
// Date des listes d'arnaques signalées.
var rulesEl = document.getElementById('rules');
function showRules(o) {
  if (!o || !o.rules) { rulesEl.textContent = 'Listes d’arnaques signalées : pas encore téléchargées.'; return; }
  var d = (o.rules.date || '').split('-').reverse().join('/');
  rulesEl.textContent = 'Listes d’arnaques signalées : version du ' + d + '.';
}
api.storage.local.get(['rules']).then(showRules);
// Expéditeurs que vous connaissez.
function showTrusted(list) {
  list = Array.isArray(list) ? list : [];
  var box = document.getElementById('trustBox'), tl = document.getElementById('tl');
  box.hidden = !list.length; document.getElementById('tn').textContent = list.length; tl.replaceChildren();
  list.forEach(function (e) {
    var row = document.createElement('div'); row.className = 'trow';
    var t = document.createElement('span'); t.textContent = e;
    var x = document.createElement('button'); x.textContent = '×'; x.title = 'Retirer ' + e + ' de mes expéditeurs connus';
    x.addEventListener('click', function () { var n = list.filter(function (y) { return y !== e; }); api.storage.local.set({ trusted: n }); showTrusted(n); });
    row.append(t, x); tl.appendChild(row);
  });
}
api.storage.local.get('trusted').then(function (o) { showTrusted(o.trusted); });
// Accord permanent pour l'avis rapide de l'IA : peut être retiré ici.
var aiBox = document.getElementById('aiBox');
api.storage.local.get('aiConsent1').then(function (o) { aiBox.hidden = !o.aiConsent1; });
document.getElementById('aiOff').addEventListener('click', function () { api.storage.local.set({ aiConsent1: false }); aiBox.hidden = true; });
