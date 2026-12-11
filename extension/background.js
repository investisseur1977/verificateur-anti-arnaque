'use strict';
// Arrière-plan : alerte avant d'entrer sur un faux site, et menu « Vérifier ce lien / ce texte ».
// Aucune adresse visitée n'est envoyée ni conservée (seuls les sites que vous autorisez sont mémorisés).
if (typeof importScripts === 'function') importScripts('scam-checks.js');
var api = typeof browser !== 'undefined' ? browser : chrome;
var S = self.MSScam;

// ---------- Listes mises à jour ----------
// On TÉLÉCHARGE une liste publique une fois par jour. Rien n'est envoyé : la demande ne contient aucune donnée personnelle.
var RULES_URL = 'https://investisseur1977.github.io/verificateur-anti-arnaque/regles.json';
// Une liste n'est appliquée que si sa signature est valide et si elle est plus récente que celle déjà en place.
// Sinon on garde la précédente.
function loadStoredRules() {
  return api.storage.local.get('rules').then(function (o) {
    if (!o.rules) return;
    return S.verifyRules(o.rules, (+o.rules.version || 0) - 1).then(function (ok) { if (ok) S.applyRules(o.rules); });
  });
}
function updateRules() {
  return fetch(RULES_URL, { cache: 'no-cache', credentials: 'omit' }).then(function (r) {
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).then(function (data) {
    return api.storage.local.get('rules').then(function (o) {
      var have = o.rules && +o.rules.version || 0;
      return S.verifyRules(data, have).then(function (ok) {
        if (!ok) throw new Error('liste ignorée (signature absente ou invalide, ou version pas plus récente)');
        S.applyRules(data);
        return api.storage.local.set({ rules: data, rulesCheckedAt: new Date().toISOString() });
      });
    });
  }).catch(function (e) { console.warn('MailShield : listes non mises à jour', e.message); });
}
loadStoredRules();
if (api.alarms) {
  api.alarms.create('ms-rules', { periodInMinutes: 24 * 60, delayInMinutes: 1 });
  api.alarms.onAlarm.addListener(function (a) { if (a.name === 'ms-rules') updateRules(); });
}
api.runtime.onStartup && api.runtime.onStartup.addListener(updateRules);

// ---------- Avis de l'IA à la demande ----------
// Adresse de la fonction serveur (Scaleway). Vide tant qu'elle n'est pas déployée : le bouton n'apparaît pas.
// Rien n'est envoyé sans l'accord de la personne, donné dans le bandeau du mail.
var AI_URL = '';
function installId() {
  return api.storage.local.get('installId').then(function (o) {
    if (/^[a-f0-9]{32}$/.test(o.installId || '')) return o.installId;
    var b = new Uint8Array(16); crypto.getRandomValues(b);
    var id = Array.prototype.map.call(b, function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
    return api.storage.local.set({ installId: id }).then(function () { return id; });
  });
}
function askAI(payload) {
  if (!AI_URL) return Promise.resolve({ erreur: 'Le service d’avis n’est pas encore en service.' });
  return installId().then(function (id) {
    var ctl = new AbortController(); var to = setTimeout(function () { ctl.abort(); }, 30000);
    return fetch(AI_URL, { method: 'POST', credentials: 'omit', cache: 'no-store', signal: ctl.signal,
      headers: { 'Content-Type': 'application/json', 'X-MailShield-Install': id }, body: JSON.stringify(payload) })
      .then(function (r) { clearTimeout(to); return r.json().catch(function () { return {}; }).then(function (j) { return r.ok ? j : { erreur: j.erreur || ('Erreur ' + r.status) }; }); })
      .catch(function () { clearTimeout(to); return { erreur: 'Impossible de joindre le service d’avis. Vérifiez votre connexion.' }; });
  });
}

function getAllowed() { return api.storage.session.get('allowed').then(function (o) { return o.allowed || []; }); }

api.runtime.onInstalled.addListener(function () {
  updateRules();
  api.storage.local.get('siteAlerts').then(function (o) { if (o.siteAlerts === undefined) api.storage.local.set({ siteAlerts: true }); });
  api.contextMenus.removeAll(function () {
    api.contextMenus.create({ id: 'ms-link', title: 'Vérifier ce lien avec MailShield', contexts: ['link'] });
    api.contextMenus.create({ id: 'ms-text', title: 'Vérifier ce texte avec MailShield', contexts: ['selection'] });
  });
});

api.contextMenus.onClicked.addListener(function (info) {
  var hash = info.menuItemId === 'ms-link' ? 'url=' + encodeURIComponent(info.linkUrl || '') : 'text=' + encodeURIComponent(info.selectionText || '');
  api.tabs.create({ url: api.runtime.getURL('verifier.html#' + hash) });
});

// Vérifié deux fois : à l'adresse de départ, puis à l'adresse finale (après une redirection du serveur ou d'un lien raccourci).
api.webNavigation.onBeforeNavigate.addListener(checkNavigation);
api.webNavigation.onCommitted.addListener(checkNavigation);
function checkNavigation(d) {
  if (d.frameId !== 0 || !/^https?:/i.test(d.url)) return;
  var r = S.analyzeUrl(d.url);
  if (!r.ok || r.level !== 'danger') return;
  Promise.all([api.storage.local.get('siteAlerts'), getAllowed()]).then(function (v) {
    if (v[0].siteAlerts === false || v[1].indexOf(r.host) !== -1) return;
    api.tabs.update(d.tabId, { url: api.runtime.getURL('warning.html#' + encodeURIComponent(d.url)) });
  });
}

// Réponses par sendResponse + « return true » : compatible avec toutes les versions de Chrome et Firefox.
api.runtime.onMessage.addListener(function (m, sender, sendResponse) {
  var p = handleMessage(m, sender);
  if (!p) return false;
  p.then(sendResponse, function () { sendResponse(null); });
  return true;
});
function handleMessage(m, sender) {
  if (m && m.type === 'ms-update-rules') return updateRules().then(function () { return api.storage.local.get(['rules', 'rulesCheckedAt']); });
  if (m && m.type === 'ms-ai-status') return Promise.resolve({ enabled: !!AI_URL });
  if (m && m.type === 'ms-ai' && sender.tab && m.payload) return askAI(m.payload);
  if (m && m.type === 'ms-allow' && sender.tab) {
    // Seule la page d'alerte de l'extension peut autoriser un site, et seulement une adresse web.
    if (!sender.url || sender.url.indexOf(api.runtime.getURL('warning.html')) !== 0) return;
    if (!/^https?:\/\//i.test(String(m.url || ''))) return;
    var u = S._internals.parseUrl(m.url); if (!u) return;
    return getAllowed().then(function (list) {
      if (list.indexOf(u.host) === -1) list.push(u.host);
      return api.storage.session.set({ allowed: list });
    }).then(function () { return api.tabs.update(sender.tab.id, { url: m.url }); });
  }
}
