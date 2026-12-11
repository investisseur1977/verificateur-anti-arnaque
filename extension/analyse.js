'use strict';
/*
 * Analyse d'un mail affiché : combine le moteur mail historique (engine.js, v0.11)
 * et le moteur anti-arnaque (scam-checks.js). Tout est local.
 * Produit une note globale, trois sous-notes (expéditeur, liens, contenu),
 * un verdict par lien et les expressions à surligner dans le mail.
 */
(function (root) {
  var S = root.MSScam;

  // Expressions surlignées dans le texte du mail, avec l'explication montrée au survol.
  // Tolérantes aux accents (classes [eé], etc.).
  var PHRASES = [
    { re: /\b(?:urgent|imm[ée]diatement|sans d[ée]lai|dernier (?:rappel|avertissement|d[ée]lai)|sous (?:24|48) ?h(?:eures)?|dans les 24 ?h(?:eures)?|sous peine)\b/gi, level: 'prudence', why: 'Urgence : on veut vous faire agir sans réfléchir.' },
    { re: /\b(?:compte|carte|acc[eè]s) (?:suspendu|bloqu[ée]e?|restreint|d[ée]sactiv[ée])\b/gi, level: 'prudence', why: 'Menace de blocage : un classique pour faire peur.' },
    { re: /\b(?:mot de passe|identifiants?|code (?:secret|confidentiel|de (?:v[ée]rification|s[ée]curit[ée]|validation))|num[ée]ro de carte|cryptogramme|coordonn[ée]es bancaires)\b/gi, level: 'danger', why: 'Données sensibles : personne de légitime ne les demande par mail.' },
    { re: /\b(?:frais (?:de (?:livraison|port|dossier|douane|r[ée]exp[ée]dition))|r[ée]gle[rz] (?:la somme|le montant|vos frais)|paiement (?:en attente|requis|refus[ée]))\b/gi, level: 'prudence', why: 'Demande de paiement : vérifiez sur le site officiel, jamais par le lien du mail.' },
    { re: /\b(?:remboursement|trop[- ]per[çc]u|vous avez (?:gagn[ée]|[ée]t[ée] s[ée]lectionn[ée]e?)|f[ée]licitations)\b/gi, level: 'prudence', why: 'Argent ou cadeau promis : appât fréquent.' },
    { re: /\b(?:cliquez (?:ici|sur (?:le|ce) lien)|mettez [àa] jour vos informations|confirmez votre (?:identit[ée]|compte))\b/gi, level: 'prudence', why: 'Invitation à cliquer ou à se connecter : passez plutôt par l’adresse que vous connaissez.' }
  ];

  function hostOf(email) { var m = String(email || '').toLowerCase().match(/@([a-z0-9.-]+)$/); return m ? m[1] : ''; }

  // Expéditeur : nom affiché qui revendique un organisme, adresse qui ne lui appartient pas.
  function analyzeSender(name, email) {
    var signals = [], score = 0, critical = false;
    var dom = hostOf(email);
    if (!dom) return { score: 15, signals: [{ id: 'no-sender', points: 15, reason: 'Adresse de l’expéditeur introuvable.' }], critical: false };
    var u = S.analyzeUrl('https://' + dom);
    if (u.ok) u.signals.forEach(function (s) {
      if (s.id === 'no-https') return;
      signals.push({ id: 'sender-' + s.id, points: s.points, reason: 'Adresse de l’expéditeur (' + dom + ') : ' + s.reason });
      score += s.points; if (s.id === 'brand-imitation' && s.points >= 50) critical = true;
    });
    // Partie avant le @ faite de lettres au hasard (ex. « yjwkqdcgqpu@… »).
    var local = String(email || '').split('@')[0].toLowerCase();
    if (S._internals.looksRandom(local.replace(/[._-]/g, ''))) {
      signals.push({ id: 'sender-random-local', points: 15, reason: 'L’adresse de l’expéditeur commence par « ' + local + ' », des lettres qui semblent tirées au hasard.' });
      score += 15;
    }
    // Nom affiché + partie avant le @ (ex. « labanquepostale.securite@gmail.com »).
    var n = S._internals.norm(name) + ' ' + S._internals.norm(String(email || '').split('@')[0]).replace(/[._]/g, ' ');
    {
      var claimed = S._internals.BRANDS.filter(function (b) {
        if (u.ok && u.official === b.name) return false;
        return b.kw.some(function (k) {
          if (k.length >= 4) return new RegExp('(^|[^a-z])' + k.replace(/-/g, '[ -]?') + '($|[^a-z])').test(n);
          // Sigles courts (CAF, DHL, EDF…) : seulement s'ils sont écrits en majuscules, comme un mot isolé du nom affiché.
          return k.length === 3 && new RegExp('(^|[^A-Za-z])' + k.toUpperCase() + '($|[^A-Za-z])').test(String(name || ''));
        });
      })[0];
      if (claimed) {
        var free = /(?:^|\.)(?:gmail\.com|hotmail\.[a-z]+|outlook\.[a-z]+|yahoo\.[a-z]+|live\.[a-z]+|orange\.fr|free\.fr|laposte\.net|sfr\.fr|wanadoo\.fr|icloud\.com)$/.test(dom);
        var pts = claimed.generic ? 20 : (free ? 45 : 35); // « Orange », « Apple » : mots courants
        signals.push({ id: 'sender-name-mismatch', points: pts, reason: 'Le nom affiché dit « ' + claimed.name + ' » mais le mail vient de ' + dom + (free ? ', une messagerie personnelle' : '') + '. Le site officiel est ' + claimed.domains[0] + '.' });
        score += pts; critical = critical || (free && !claimed.generic);
      }
    }
    return { score: Math.min(100, score), signals: signals, critical: critical, domain: dom, official: u.ok ? u.official : null };
  }

  // Services d'envoi de lettres d'information et de suivi des clics (liste courte, à compléter).
  var TRACKING = /(^|\.)(list-manage\.com|mcusercontent\.com|sendgrid\.net|mailchi\.mp|hubspotlinks\.com|hs-sites\.com|mailjet\.com|sendinblue\.com|brevo\.com|r\.sib\.|substack\.com|beehiiv\.com|mandrillapp\.com|mcsv\.net|customeriomail\.com|klclick\.com|klaviyo\.com|convertkit-mail\d*\.com|ck\.page|mjt\.lu|sparkpostmail\.com|exacttarget\.com|rs6\.net|cmail\d*\.com|createsend\d*\.com|emltrk\.com|awstrack\.me|lnk\.|links?\.|click\.|clicks\.|track\.|trk\.|email\.|e\.|em\.|go\.|t\.)/i;

  // Outlook « liens fiables » (Safe Links) : l'adresse réelle est dans le paramètre url=.
  // Aussi les redirections de Google (google.com/url?q=) et de Facebook (l.facebook.com/l.php?u=), qui cachent la vraie destination.
  var REDIRECTORS = [
    /^https?:\/\/[a-z0-9.-]*safelinks\.protection\.outlook\.com\/[^?]*\?(?:.*&)?url=([^&#]+)/i,
    /^https?:\/\/(?:www\.)?google\.[a-z.]{2,6}\/url\?(?:.*&)?(?:q|url)=([^&#]+)/i,
    /^https?:\/\/(?:l|lm|m)\.facebook\.com\/l\.php\?(?:.*&)?u=([^&#]+)/i,
    /^https?:\/\/l\.instagram\.com\/\?(?:.*&)?u=([^&#]+)/i
  ];
  function unwrapSafeLink(href) {
    for (var depth = 0; depth < 3; depth++) {
      var m = null;
      REDIRECTORS.some(function (re) { m = re.exec(href); return !!m; });
      if (!m) return href;
      try { var next = decodeURIComponent(m[1]); } catch (e) { return href; }
      if (!/^https?:\/\//i.test(next)) return href;
      href = next;
    }
    return href;
  }
  function analyzeLinks(links, senderDomain) {
    var senderReg = senderDomain ? S._internals.registrable(senderDomain) : '';
    var verdicts = {}, signals = [], worst = 0, critical = false, cache = {};
    // Tous les liens sont examinés (un escroc peut cacher le vrai lien derrière des dizaines de liens de remplissage).
    (links || []).slice(0, 5000).forEach(function (l) {
      var key = String(l.href || ''), href = unwrapSafeLink(key);
      if (!/^https?:/i.test(href)) return;
      var r = cache[href] || (cache[href] = S.analyzeUrl(href));
      if (!r.ok) return;
      var reasons = r.signals.filter(function (s) { return s.id !== 'no-https'; }).map(function (s) { return s.reason; });
      var shown = String(l.text || '').trim();
      var shownHost = (shown.match(/^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[\/:?#]|$)/i) || [])[1];
      var level = r.level, pts = r.score;
      var reg = S._internals.registrable;
      if (shownHost) {
        var sh = shownHost.toLowerCase().replace(/^www\./, ''), shownReg = reg(sh), realReg = reg(r.host);
        if (shownReg !== realReg && realReg !== senderReg) {
          var shownOfficial = S.analyzeUrl('https://' + sh).official;
          if (shownOfficial || r.level === 'danger') {
            // Le texte montre le site d'un organisme connu, le lien part ailleurs : piège classique.
            reasons.unshift('Le texte affiche « ' + sh + ' » mais le lien mène en réalité à « ' + r.host + ' ».');
            level = 'danger'; pts = Math.max(pts, 60);
          } else if (TRACKING.test(r.host)) {
            // Lettres d'information : les liens passent par un service de suivi des clics.
            reasons.unshift('Lien de suivi publicitaire : il passe par « ' + r.host + ' » avant d\u2019arriver sur « ' + sh + ' ». Courant dans les lettres d\u2019information.');
          } else {
            reasons.unshift('Le texte affiche « ' + sh + ' » mais le lien mène à « ' + r.host + ' » : vérifiez avant de cliquer.');
            if (level === 'aucun') level = 'prudence'; pts = Math.max(pts, 30);
          }
        }
      }
      // Un lien qui porte un indice n'est jamais présenté comme « sans signal » dans la bulle (même si l'indice est faible).
      var WEAK = ['free-hosting', 'random-name', 'shortener', 'punycode'];
      if (level === 'aucun' && !r.official && r.signals.some(function (s) { return WEAK.indexOf(s.id) !== -1; })) { level = 'prudence'; pts = Math.max(pts, 25); }
      verdicts[key] = { level: level, host: r.host, official: r.official, imitates: r.imitates, reasons: reasons };
      if (level !== 'aucun' && !signals.some(function (s) { return s.host === r.host; })) {
        signals.push({ id: 'link-' + r.host, host: r.host, points: pts, reason: 'Lien vers ' + r.host + ' : ' + (reasons[0] || '') });
      }
      if (pts > worst) worst = pts;
      if (level === 'danger') critical = true;
    });
    // Nombre de liens anormal : au-delà du plafond, le reste n'est pas examiné. Un vrai mail n'en contient jamais autant.
    if ((links || []).length > 5000) {
      signals.push({ id: 'too-many-links', host: '', points: 30, reason: 'Ce mail contient plus de 5 000 liens : c’est anormal, souvent une ruse pour noyer un lien dangereux.' });
      worst = Math.max(worst, 30);
    }
    return { score: Math.min(100, worst), signals: signals, verdicts: verdicts, critical: critical };
  }

  function analyzeMail(mail) {
    mail = mail || {};
    var text = String(mail.text || '');
    var sender = analyzeSender(mail.fromName, mail.fromEmail);
    var links = analyzeLinks(mail.links, sender.domain);
    var msg = S.analyzeMessage((mail.subject || '') + '\n' + text);
    // Le moteur message analyse aussi les liens écrits en clair : on retire ce doublon.
    var contentSignals = msg.ok ? msg.signals.filter(function (s) { return s.id !== 'link' && s.id !== 'theme-plus-link'; }) : [];
    var contentScore = Math.min(100, contentSignals.reduce(function (a, s) { return a + s.points; }, 0));
    var contentCritical = contentSignals.some(function (s) { return s.id === 'code-request' || s.id === 'hi-mum'; });

    var legacy = null;
    if (typeof root.analyzeEmailV097 === 'function') {
      try {
        legacy = root.analyzeEmailV097({
          from: (mail.fromName || '') + ' <' + (mail.fromEmail || '') + '>', subject: mail.subject || '',
          body: text, html: mail.html || '', replyTo: mail.replyTo || ''
        }, { metadataComplete: false, labelIds: mail.spam ? ['SPAM'] : [] });
      } catch (e) { legacy = null; }
    }

    // L'ancien moteur (v0.11) ne fait pas passer un mail en orange à lui seul : ses indices sont trop larges (simple mention d'un sujet financier).
    var oursMax = Math.max(sender.score, links.score, contentScore);
    var legacyScore = legacy ? (oursMax >= 25 ? legacy.score : Math.min(legacy.score, 24)) : 0;
    var parts = [sender.score, links.score, contentScore, legacyScore];
    var score = Math.max.apply(null, parts);
    // Votre messagerie l'a déjà classé en spam : c'est un indice à part entière, qui s'ajoute aux autres.
    var spamSignal = mail.spam ? { id: 'spam-folder', points: 25, reason: (mail.client || 'Votre messagerie') + ' a classé ce mail dans les spams (courrier indésirable).' } : null;
    if (spamSignal) score += 25;
    var strong = [sender.score, links.score, contentScore].filter(function (x) { return x >= 25; }).length;
    if (strong >= 2) score += 10 * (strong - 1); // plusieurs familles d'indices se renforcent
    var themed = contentSignals.some(function (s) { return ['parcel', 'fine', 'health', 'tax', 'cpf', 'bank-alert', 'prize'].indexOf(s.id) !== -1; });
    if (themed && links.signals.length) score += 15;
    score = Math.min(100, Math.round(score));
    var critical = sender.critical || links.critical || contentCritical;
    var level = critical || score >= 55 ? 'danger' : score >= 25 ? 'prudence' : 'aucun';
    var label = level === 'danger' ? 'Danger' : level === 'prudence' ? 'Prudence' : 'Aucun signal détecté';

    var legacyReasons = legacy ? (legacy.reasons || []).filter(function (r) { return !/^\+\d/.test(r); }) : [];
    var all = sender.signals.concat(links.signals, contentSignals, spamSignal ? [spamSignal] : []);
    var actions = S.actionsFor({ ok: true, kind: 'message', level: level, signals: contentSignals.concat(sender.signals), links: Object.keys(links.verdicts).map(function (k) { return links.verdicts[k]; }) })
      .map(function (a) { return a.replace('Signalez le SMS en le transférant gratuitement au 33700, puis supprimez-le.', 'Signalez le mail sur signal-spam.fr ou avec le bouton « Signaler comme hameçonnage » de ' + (mail.client || 'Gmail') + ', puis supprimez-le.'); });

    // Étiquettes courtes pour le bandeau
    var CHIP = { parcel: 'Faux colis', 'small-fee': 'Petite somme à payer', fine: 'Fausse amende', health: 'Faux message santé', tax: 'Faux remboursement d\u2019impôts',
      cpf: 'Arnaque CPF', 'bank-alert': 'Fausse alerte bancaire', 'call-number': 'Numéro à rappeler', 'hi-mum': 'Faux proche', 'money-request': 'Demande d\u2019argent',
      urgency: 'Urgence', 'code-request': 'Demande de code', 'card-data': 'Demande de carte bancaire', investment: 'Faux placement', prize: 'Faux gain',
      job: 'Faux emploi', 'whatsapp-move': 'Autre messagerie', romance: 'Arnaque sentimentale', 'list-phrase': 'Formule d’arnaque signalée' };
    var chips = [];
    if (sender.signals.some(function (s) { return s.id === 'sender-name-mismatch' || s.id === 'sender-brand-imitation' || s.id === 'sender-fake-gouv'; })) chips.push('Faux expéditeur');
    else if (sender.score >= 25) chips.push('Expéditeur inhabituel');
    var lv = Object.keys(links.verdicts).map(function (k) { return links.verdicts[k]; });
    if (lv.some(function (v) { return v.reasons[0] && /mène en réalité/.test(v.reasons[0]); })) chips.push('Lien trompeur');
    else if (lv.some(function (v) { return v.level === 'danger'; })) chips.push('Lien dangereux');
    else if (lv.some(function (v) { return v.level === 'prudence'; })) chips.push('Lien à vérifier');
    contentSignals.forEach(function (s) { if (CHIP[s.id] && chips.indexOf(CHIP[s.id]) === -1) chips.push(CHIP[s.id]); });
    if (spamSignal) chips.push('Classé en spam');

    // Identifiants des pièges, pour les fiches pédagogiques
    var traps = [];
    if (chips.indexOf('Faux expéditeur') !== -1) traps.push('sender');
    else if (sender.score >= 25) traps.push('sender-odd');
    if (chips.indexOf('Lien trompeur') !== -1) traps.push('link-deceptive');
    else if (lv.some(function (v) { return v.level !== 'aucun'; })) traps.push('link-risky');
    contentSignals.forEach(function (s) { if (traps.indexOf(s.id) === -1) traps.push(s.id); });

    return {
      traps: traps,
      checked: { links: lv.length, linkHosts: lv.map(function (v) { return v.host; }).filter(function (h, i, a) { return a.indexOf(h) === i; }).slice(0, 5), officialLinks: lv.filter(function (v) { return v.official; }).length },
      chips: chips.slice(0, 5),
      senderReasons: sender.signals.map(function (s) { return s.reason; }),
      score: score, level: level, label: label, critical: critical,
      parts: { expediteur: sender.score, liens: links.score, contenu: Math.max(contentScore, legacyScore) },
      reasons: all.map(function (s) { return s.reason; }),
      legacyReasons: legacyReasons,
      linkVerdicts: links.verdicts,
      senderDomain: sender.domain || '', senderOfficial: sender.official || null,
      actions: actions, spam: !!mail.spam
    };
  }

  // Masque les données sensibles avant un envoi à l'IA (le serveur masque une seconde fois).
  function masquer(t) {
    return String(t || '')
      .replace(/\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g, '[IBAN masqué]')
      .replace(/\b(?:\d[ -]?){12,18}\d\b/g, '[numéro masqué]')
      .replace(/(?:\+|00)\d{2,3}[\s.-]?\d(?:[\s.-]?\d{2}){4}\b|\b0[1-9](?:[\s.-]?\d{2}){4}\b/g, '[téléphone masqué]')
      .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[adresse masquée]')
      .replace(/\b(code|mot de passe|password|pin)(\s*(?:secret|de s[ée]curit[ée]|de validation|de v[ée]rification|confidentiel)?\s*:?\s*)([A-Z0-9]{4,10})\b/gi, '$1$2[masqué]');
  }
  // Noms des sites liés (sans chemin ni paramètres), pour l'avis rapide.
  function linkHosts(links) {
    var out = [];
    (links || []).forEach(function (l) {
      var href = unwrapSafeLink(String(l.href || ''));
      if (!/^https?:\/\//i.test(href)) return;
      var u = S._internals.parseUrl(href);
      if (u && u.host && out.indexOf(u.host) === -1 && out.length < 30) out.push(u.host);
    });
    return out;
  }

  var api = { analyzeMail: analyzeMail, analyzeSender: analyzeSender, analyzeLinks: analyzeLinks, PHRASES: PHRASES, masquer: masquer, linkHosts: linkHosts, unwrapSafeLink: unwrapSafeLink };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MSAnalyse = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
