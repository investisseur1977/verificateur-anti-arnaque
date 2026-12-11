'use strict';
/*
 * Vérificateur anti-arnaque : moteur local (aucun envoi réseau, aucun stockage).
 * Trois analyses : un lien ou un site, un message (SMS, mail, WhatsApp), un appel reçu.
 * C'est un moteur à règles : il repère des indices connus, il ne prouve rien.
 * Il ne dit jamais « sûr » : au mieux « aucun signal détecté ».
 */
(function (root) {
  // ---------------------------------------------------------------------------
  // Domaines officiels connus (organismes et marques souvent imités en France).
  // Clé = mot recherché dans l'adresse ; valeur = domaines légitimes.
  // ---------------------------------------------------------------------------
  var BRANDS = [
    { name: 'Assurance Maladie (ameli)', kw: ['ameli', 'cpam', 'cartevitale', 'carte-vitale'], domains: ['ameli.fr'] },
    { name: 'Impôts', kw: ['impots', 'impot', 'dgfip'], domains: ['impots.gouv.fr', 'finances.gouv.fr'] },
    { name: 'ANTAI (amendes)', kw: ['antai', 'amende', 'amendes'], domains: ['antai.gouv.fr', 'amendes.gouv.fr'] },
    { name: 'ANTS (permis, carte grise)', kw: ['ants', 'cartegrise', 'carte-grise'], domains: ['ants.gouv.fr'] },
    { name: 'CAF', kw: ['caf'], domains: ['caf.fr'] },
    { name: 'France Travail', kw: ['francetravail', 'france-travail', 'poleemploi', 'pole-emploi'], domains: ['francetravail.fr', 'pole-emploi.fr'] },
    { name: 'Mon Compte Formation (CPF)', kw: ['moncompteformation', 'cpf'], domains: ['moncompteformation.gouv.fr'] },
    { name: 'Crit\'Air', kw: ['critair', 'crit-air', 'certificat-air'], domains: ['certificat-air.gouv.fr'] },
    { name: 'La Poste / Colissimo', kw: ['laposte', 'la-poste', 'colissimo'], domains: ['laposte.fr', 'colissimo.fr', 'laposte.net', 'labanquepostale.fr'] },
    { name: 'Chronopost', kw: ['chronopost'], domains: ['chronopost.fr'] },
    { name: 'DHL', kw: ['dhl'], domains: ['dhl.com', 'dhl.fr'] },
    { name: 'Mondial Relay', kw: ['mondialrelay', 'mondial-relay'], domains: ['mondialrelay.fr', 'mondialrelay.com'] },
    { name: 'Crédit Agricole', kw: ['creditagricole', 'credit-agricole'], domains: ['credit-agricole.fr', 'credit-agricole.com'] },
    { name: 'Société Générale', kw: ['societegenerale', 'societe-generale'], domains: ['societegenerale.fr', 'sg.fr'] },
    { name: 'La Banque Postale', kw: ['banquepostale', 'banque-postale'], domains: ['labanquepostale.fr'] },
    { name: 'BNP Paribas', kw: ['bnpparibas', 'bnp-paribas', 'bnp'], domains: ['mabanque.bnpparibas', 'bnpparibas.com', 'bnpparibas.net', 'bnpparibas.fr'] },
    { name: 'LCL', kw: ['lcl'], domains: ['lcl.fr'] },
    { name: 'Caisse d\'Epargne', kw: ['caisse-epargne', 'caisseepargne', 'caissedepargne'], domains: ['caisse-epargne.fr'] },
    { name: 'Banque Populaire', kw: ['banquepopulaire', 'banque-populaire'], domains: ['banquepopulaire.fr'] },
    { name: 'Crédit Mutuel / CIC', kw: ['creditmutuel', 'credit-mutuel', 'cic'], domains: ['creditmutuel.fr', 'cic.fr'] },
    { name: 'Boursorama', kw: ['boursorama', 'boursobank'], domains: ['boursorama.com', 'boursobank.com', 'boursorama-banque.com'] },
    { name: 'PayPal', kw: ['paypal'], domains: ['paypal.com', 'paypal.fr', 'paypal.me'] },
    { name: 'Amazon', kw: ['amazon'], domains: ['amazon.fr', 'amazon.com', 'amazon.de', 'amazon.co.uk'] },
    { name: 'Netflix', kw: ['netflix'], domains: ['netflix.com'] },
    { name: 'Vinted', kw: ['vinted'], domains: ['vinted.fr', 'vinted.com'] },
    { name: 'Leboncoin', kw: ['leboncoin', 'le-bon-coin'], domains: ['leboncoin.fr'] },
    { name: 'EDF', kw: ['edf'], domains: ['edf.fr'] },
    { name: 'Engie', kw: ['engie'], domains: ['engie.fr', 'engie.com'] },
    { name: 'Orange', generic: true, kw: ['orange'], domains: ['orange.fr', 'orange.com', 'sosh.fr'] },
    { name: 'SFR', kw: ['sfr'], domains: ['sfr.fr'] },
    { name: 'Free', kw: ['freemobile', 'free-mobile'], domains: ['free.fr'] },
    { name: 'Bouygues Telecom', kw: ['bouygues'], domains: ['bouyguestelecom.fr'] },
    { name: 'Microsoft', kw: ['microsoft', 'outlook', 'office365'], domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
    { name: 'Apple', generic: true, kw: ['apple', 'icloud'], domains: ['apple.com', 'icloud.com'] },
    { name: 'Google', kw: ['google', 'gmail'], domains: ['google.com', 'google.fr', 'gmail.com'] },
    { name: 'Doctolib', kw: ['doctolib'], domains: ['doctolib.fr', 'doctolib.com'] },
    { name: 'UPS', kw: ['ups'], domains: ['ups.com'] },
    { name: 'FedEx', kw: ['fedex'], domains: ['fedex.com'] },
    { name: 'GLS', kw: ['gls'], domains: ['gls-france.com', 'gls-group.com', 'gls-group.eu'] },
    { name: 'Colis Privé', kw: ['colisprive', 'colis-prive'], domains: ['colisprive.com', 'colisprive.fr'] },
    { name: 'Relais Colis', kw: ['relaiscolis', 'relais-colis'], domains: ['relaiscolis.com'] },
    { name: 'Carrefour', kw: ['carrefour'], domains: ['carrefour.fr', 'carrefour.com'] },
    { name: 'E.Leclerc', kw: ['leclerc', 'e-leclerc'], domains: ['e.leclerc', 'leclerc.com', 'e-leclerc.com'] },
    { name: 'Lidl', kw: ['lidl'], domains: ['lidl.fr', 'lidl.com'] },
    { name: 'Auchan', kw: ['auchan'], domains: ['auchan.fr', 'auchan.com'] },
    { name: 'Intermarché', kw: ['intermarche'], domains: ['intermarche.com'] },
    { name: 'Decathlon', kw: ['decathlon'], domains: ['decathlon.fr', 'decathlon.com'] },
    { name: 'Fnac / Darty', kw: ['fnac', 'darty'], domains: ['fnac.com', 'darty.com'] },
    { name: 'Cdiscount', kw: ['cdiscount'], domains: ['cdiscount.com'] },
    { name: 'TotalEnergies', kw: ['totalenergies'], domains: ['totalenergies.fr', 'totalenergies.com'] },
    { name: 'Canal+', kw: ['canalplus', 'canal-plus'], domains: ['canalplus.com', 'canalplus.fr'] },
    { name: 'Disney+', kw: ['disneyplus', 'disney-plus'], domains: ['disneyplus.com'] },
    { name: 'Spotify', kw: ['spotify'], domains: ['spotify.com'] },
    { name: 'SNCF', kw: ['sncf', 'ouigo'], domains: ['sncf.com', 'sncf-connect.com', 'ouigo.com', 'sncf.fr'] },
    { name: 'WhatsApp', kw: ['whatsapp'], domains: ['whatsapp.com', 'whatsapp.net'] },
    { name: 'Facebook / Instagram', kw: ['facebook', 'instagram', 'meta'], domains: ['facebook.com', 'facebookmail.com', 'instagram.com', 'meta.com'] }
  ];

  // Hébergements où n'importe qui peut déposer une page ou un fichier : souvent utilisés pour cacher une fausse page.
  var FREE_HOSTING = ['storage.googleapis.com', 'firebasestorage.googleapis.com', 'blob.core.windows.net', 'web.core.windows.net', 'r2.dev', 'pages.dev', 'workers.dev',
    'web.app', 'firebaseapp.com', 'netlify.app', 'vercel.app', 'glitch.me', 'ipfs.io', 'dweb.link', 'w3s.link', 'nftstorage.link', 's3.amazonaws.com', 'weebly.com', 'wixsite.com',
    '000webhostapp.com', 'square.site', 'webflow.io', 'framer.app', 'surge.sh', 'onrender.com', 'replit.app', 'repl.co', 'herokuapp.com', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com'];
  function onFreeHosting(host) {
    return FREE_HOSTING.some(function (d) { return isUnder(host, d); }) || /(^|\.)s3[.-][a-z0-9-]+\.amazonaws\.com$/.test(host);
  }
  // Nom fait de lettres tirées au hasard (ex. « uwpztysoh », « yjwkqdcgqpu ») : typique des envois en masse frauduleux.
  function looksRandom(word) {
    word = String(word || '').toLowerCase();
    if (!/^[a-z]{7,}$/.test(word)) return false;
    var vowels = (word.match(/[aeiou]/g) || []).length;
    var run = Math.max.apply(null, (word.match(/[^aeiou]+/g) || ['']).map(function (r) { return r.length; }));
    return run >= 6 || (word.length >= 8 && vowels / word.length < 0.2);
  }
  function randomLabels(host) {
    var labels = host.split('.'); labels.pop();
    return labels.filter(looksRandom);
  }

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'is.gd', 'rb.gy', 'ow.ly', 'shorturl.at', 'tiny.cc', 'urlz.fr', 'goo.gl', 't.ly', 's.id', 'qrco.de'];
  var RISKY_TLDS = ['top', 'xyz', 'click', 'icu', 'buzz', 'cfd', 'sbs', 'cyou', 'vip', 'live', 'online', 'site', 'shop', 'store', 'info', 'support', 'help', 'zip', 'mov', 'rest', 'lol', 'monster', 'bond', 'qpon'];
  // Suffixes à deux niveaux les plus courants (liste volontairement courte).
  var TWO_LEVEL = ['gouv.fr', 'co.uk', 'com.fr', 'asso.fr', 'com.au', 'co.jp', 'com.br'];
  var LURE_WORDS = ['secure', 'securite', 'verif', 'verification', 'update', 'maj', 'login', 'connexion', 'paiement', 'payment', 'remboursement', 'suivi', 'tracking', 'colis', 'livraison', 'reglement', 'majoration', 'dossier', 'espace-client', 'account', 'compte', 'validation', 'activation', 'renouvellement'];

  // Caractères invisibles qui servent à couper les mots pour tromper les filtres (trait d'union conditionnel, espaces de largeur nulle…).
  var INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]/g;
  // Lettres cyrilliques et grecques qui ressemblent à des lettres latines.
  var HOMOGLYPHS = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'ԛ': 'q', 'ԝ': 'w',
    'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p', 'С': 'c', 'Т': 't', 'Х': 'x', 'У': 'y',
    'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'Ο': 'o', 'Α': 'a', 'Ε': 'e', 'Ι': 'i', 'Κ': 'k', 'Ν': 'n', 'Ρ': 'p', 'Τ': 't', 'Χ': 'x', 'Β': 'b', 'Μ': 'm', 'Η': 'h' };
  var HOMO_RE = /[аеорсухіјѕԁһӏԛԝАВЕКМНОРСТХУοαεικνρτυχΟΑΕΙΚΝΡΤΧΒΜΗ]/g;
  function norm(s) {
    return String(s || '').normalize('NFKC').replace(INVISIBLE, '').replace(HOMO_RE, function (c) { return HOMOGLYPHS[c] || c; })
      .toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  }
  // Texte truqué : beaucoup de caractères invisibles, ou un mot qui mélange lettres latines et lettres « sosies ».
  function tamperedText(raw) {
    raw = String(raw || '');
    var invisible = (raw.match(INVISIBLE) || []).length;
    var mixed = (raw.match(/[A-Za-z\u00c0-\u024f]*[аеорсухіјѕԁһӏԛԝАВЕКМНОРСТХУοαεικνρτυχΟΑΕΙΚΝΡΤΧΒΜΗ][A-Za-z\u00c0-\u024f]*/g) || [])
      .filter(function (w) { return /[A-Za-z]/.test(w); }).length;
    return invisible > 3 || mixed > 0;
  }

  function registrable(host) {
    var parts = host.split('.');
    if (parts.length <= 2) return host;
    var last2 = parts.slice(-2).join('.');
    if (TWO_LEVEL.indexOf(last2) !== -1) return parts.slice(-3).join('.');
    return last2;
  }

  function isUnder(host, domain) {
    return host === domain || host.slice(-(domain.length + 1)) === '.' + domain;
  }

  // Le mot clé doit apparaître comme un « morceau » de l'adresse, pas au milieu d'un mot
  // (évite « cic » dans « bicicleta » ou « caf » dans « cafe-du-port »).
  function hasToken(host, kw) {
    if (kw.slice(-1) === '-') return host.indexOf(kw) === 0 || host.indexOf('.' + kw) !== -1;
    var re = new RegExp('(^|[.\\-0-9])' + kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[.\\-0-9])');
    return re.test(host);
  }

  function parseUrl(raw) {
    var s = String(raw || '').trim().replace(/[)\].,;:!?»"']+$/, '');
    if (!s) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'http://' + s;
    var m = s.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]+)([^?#]*)?(\?[^#]*)?/i);
    if (!m) return null;
    var authority = m[2];
    var host = authority.split('@').pop().replace(/:\d+$/, '').replace(/\.$/, '').toLowerCase();
    if (!/^[a-z0-9.-]+$/.test(host) || host.indexOf('.') === -1) return null;
    return {
      raw: raw, scheme: m[1].toLowerCase(), authority: authority, host: host,
      path: (m[3] || '') + (m[4] || ''), hasAt: authority.indexOf('@') !== -1,
      explicitScheme: /^[a-z][a-z0-9+.-]*:\/\//i.test(String(raw).trim())
    };
  }

  function verdictFor(score, critical) {
    if (critical || score >= 50) return { level: 'danger', label: 'Danger' };
    if (score >= 25) return { level: 'prudence', label: 'Prudence' };
    return { level: 'aucun', label: 'Aucun signal détecté' };
  }

  // ---------------------------------------------------------------------------
  // Listes téléchargées (mises à jour sans nouvelle version). Par sécurité, elles ne
  // peuvent qu'AJOUTER des alertes : jamais rendre « officiel » ni « sûr » un site.
  // ---------------------------------------------------------------------------
  var EXTRA = { blocked: {}, phrases: [], date: null, version: 0 };
  // Motifs affichés pour les formules signalées : textes fixes de l'extension, jamais du texte venu du réseau.
  var MOTIFS = {
    colis: 'Formule repérée dans de faux messages de livraison.', banque: 'Formule repérée dans de fausses alertes bancaires.',
    impots: 'Formule repérée dans de faux messages des impôts.', sante: 'Formule repérée dans de faux messages de santé (Carte Vitale, ameli).',
    amende: 'Formule repérée dans de fausses amendes.', gain: 'Formule repérée dans de faux gains ou cadeaux.', placement: 'Formule repérée dans de faux placements.',
    proche: 'Formule repérée dans des messages de faux proches.', test: 'Formule de test : sert seulement à vérifier que la mise à jour des listes fonctionne.'
  };
  var MOTIF_DEFAUT = 'Formule repérée dans des arnaques signalées.';
  // Domaines qu'une liste téléchargée ne peut jamais bloquer (en plus des sites officiels des marques).
  var NEVER_BLOCK = ['gouv.fr', 'europa.eu', 'service-public.fr', 'wikipedia.org', 'google.com', 'youtube.com', 'microsoft.com', 'apple.com', 'mozilla.org', 'github.com'];
  function applyRules(data) {
    var next = { blocked: {}, phrases: [], date: null, version: 0 };
    if (!data || typeof data !== 'object') { EXTRA = next; return 0; }
    (Array.isArray(data.blockedDomains) ? data.blockedDomains : []).slice(0, 50000).forEach(function (d) {
      d = String(d || '').trim().toLowerCase().replace(/^\*\./, '');
      if (!/^[a-z0-9.-]{3,253}$/.test(d) || d.indexOf('.') <= 0) return;
      if (NEVER_BLOCK.some(function (n) { return isUnder(d, n) || isUnder(n, d); })) return;
      if (BRANDS.some(function (b) { return b.domains.some(function (bd) { return isUnder(d, bd) || isUnder(bd, d); }); })) return;
      next.blocked[d] = 1;
    });
    (Array.isArray(data.phrases) ? data.phrases : []).slice(0, 1000).forEach(function (p) {
      if (!p || typeof p.text !== 'string') return;
      var t = norm(p.text).replace(/[’']/g, "'").trim();
      if (t.length >= 6 && t.length <= 120) next.phrases.push({ text: t, why: MOTIFS[p.motif] || MOTIF_DEFAUT });
    });
    next.date = typeof data.date === 'string' ? data.date.slice(0, 10) : null;
    next.version = +data.version || 0;
    EXTRA = next;
    return Object.keys(next.blocked).length + next.phrases.length;
  }
  function isBlocked(host) {
    var parts = host.split('.');
    for (var i = 0; i < parts.length - 1; i++) if (EXTRA.blocked[parts.slice(i).join('.')]) return true;
    return false;
  }

  // ---------------------------------------------------------------------------
  // 1. Lien ou site
  // ---------------------------------------------------------------------------
  function analyzeUrl(raw) {
    var u = parseUrl(raw);
    if (!u) return { ok: false, error: 'Adresse non reconnue. Copiez le lien complet, par exemple https://exemple.fr/page.' };
    var signals = [], score = 0, critical = false;
    function add(id, pts, why, crit) {
      if (signals.some(function (x) { return x.id === id; })) return;
      signals.push({ id: id, points: pts, reason: why }); score += pts; if (crit) critical = true;
    }
    var host = u.host, reg = registrable(host), labels = host.split('.'), tld = labels[labels.length - 1];
    var official = null, imitates = null;
    BRANDS.forEach(function (b) {
      if (b.domains.some(function (d) { return isUnder(host, d); })) official = b;
    });

    if (!official) {
      var imitated = BRANDS.filter(function (b) { return b.kw.some(function (k) { return hasToken(host, k); }); });
      if (imitated.length) {
        var b0 = imitated[0];
        // Mots courants (orange, apple) : indice fort seulement avec un autre indice d'appât.
        var lureNearby = LURE_WORDS.some(function (w) { return hasToken(norm(host), w); }) || RISKY_TLDS.indexOf(tld) !== -1;
        var strong = !b0.generic || lureNearby;
        imitates = { name: b0.name, domain: b0.domains[0] };
        add('brand-imitation', strong ? 55 : 20, 'L’adresse utilise le nom « ' + b0.name + ' » mais ce n’est pas son site officiel (' + b0.domains[0] + ').', strong);
      }
      if (/gouv/.test(host) && !isUnder(host, 'gouv.fr')) add('fake-gouv', 55, 'L’adresse contient « gouv » sans être un site en .gouv.fr : les sites de l’État finissent toujours par .gouv.fr.', true);
    }
    if (!official && isBlocked(host)) add('known-scam', 60, 'Ce site figure sur la liste des arnaques signalées' + (EXTRA.date ? ' (mise à jour du ' + EXTRA.date.split('-').reverse().join('/') + ')' : '') + '.', true);
    if (u.hasAt) add('at-sign', 35, 'L’adresse contient un « @ » qui peut cacher le vrai site visité.', true);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) add('ip-host', 50, 'Le lien mène à une adresse numérique au lieu d’un nom de site.');
    if (/(^|\.)xn--/.test(host)) add('punycode', 30, 'Le nom du site utilise des caractères spéciaux qui peuvent imiter un vrai nom.');
    if (SHORTENERS.indexOf(host) !== -1) add('shortener', 25, 'Lien raccourci : on ne voit pas le site de destination.');
    if (RISKY_TLDS.indexOf(tld) !== -1 && !official) add('risky-tld', 15, 'Extension « .' + tld + ' » très utilisée par les sites frauduleux (pas une preuve).');
    var lure = LURE_WORDS.filter(function (w) { return hasToken(norm(host), w); });
    if (lure.length && !official) add('lure-words', 12, 'Le nom du site contient des mots d’appât (« ' + lure.slice(0, 2).join(' », « ') + ' »).');
    var hy = (reg.split('.')[0].replace(/^xn--/, '').match(/-/g) || []).length;
    if (hy >= 2 && !official) add('many-hyphens', 10, 'Nom de site avec beaucoup de tirets, fréquent dans les imitations.');
    if (/\d{3,}/.test(reg) && !official) add('digits', 8, 'Nom de site avec une série de chiffres inhabituelle.');
    if (labels.length >= 5 && !official) add('deep-subdomains', 10, 'Adresse très longue, qui peut cacher le vrai site à la fin.');
    if (!official && onFreeHosting(host)) add('free-hosting', 20, 'Le lien mène vers un espace de stockage ou d’hébergement gratuit (' + host + ') où n’importe qui peut déposer une page : un organisme sérieux utilise son propre site.');
    var rnd = official ? [] : randomLabels(host);
    if (rnd.length) add('random-name', 20, 'Le nom « ' + rnd[0] + ' » ressemble à des lettres tirées au hasard : c’est typique des envois frauduleux en masse.');
    if (u.explicitScheme && u.scheme === 'http' && !official) add('no-https', 6, 'Connexion non chiffrée (http).');
    if (/\.(?:apk|exe|scr|msi|bat|js|vbs)(?:$|\?)/i.test(u.path)) add('download', 30, 'Le lien télécharge un programme : ne l’installez pas.', true);

    score = Math.min(100, score);
    var v = verdictFor(score, critical);
    return {
      ok: true, kind: 'url', host: host, domain: reg, official: official ? official.name : null, imitates: imitates,
      score: score, level: v.level, label: v.label, signals: signals,
      note: official
        ? 'C’est bien un domaine officiel de « ' + official.name + ' ». Restez prudent si le lien est arrivé par un message inattendu.'
        : (signals.length ? '' : 'Aucun indice connu. Cela ne prouve pas que le site est fiable : en cas de doute, passez par l’adresse que vous tapez vous-même.')
    };
  }

  // ---------------------------------------------------------------------------
  // 2. Message (SMS, mail, WhatsApp)
  // ---------------------------------------------------------------------------
  var URL_RE = /\b(?:https?:\/\/[^\s<>"']+|www\.[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:fr|com|net|org|info|top|xyz|click|icu|buzz|cfd|sbs|cyou|vip|live|online|site|shop|store|support|help|ly|gl|co|io|me|cc|at|de|eu|be|ch|us|biz|rest|lol|bond)(?:\/[^\s<>"']*)?)/gi;

  var MESSAGE_RULES = [
    { id: 'parcel', pts: 22, re: /(colis|livraison|parcel|reexpedi|redistribu|point relais|avis de passage)/, why: 'Thème du colis en attente, très utilisé dans les SMS frauduleux.' },
    { id: 'small-fee', pts: 18, re: /(frais (de (port|livraison|reexpedition|douane|dossier))|\b[0-9]{1,2}[,.][0-9]{2} ?(€|eur)|\b[0-9]{1,2} ?(€|eur)\b.*(regler|payer|paiement))/, why: 'Petite somme à payer : sert surtout à récupérer votre numéro de carte.' },
    { id: 'fine', pts: 22, re: /(amende|contravention|antai|majoration|avis de paiement|stationnement impaye|peage impaye|telepeage)/, why: 'Amende ou péage impayé : l’État n’envoie pas de lien de paiement par SMS.' },
    { id: 'health', pts: 22, re: /(carte vitale|ameli|assurance maladie|cpam|mutuelle).*(expir|renouvel|mettre a jour|mise a jour|bloque|rembours)|(expir|renouvel|mise a jour).*(carte vitale|ameli)/, why: 'Carte Vitale ou remboursement santé : l’Assurance Maladie ne demande jamais vos coordonnées bancaires par message.' },
    { id: 'tax', pts: 22, re: /(impots|dgfip|tresor public).*(rembours|trop[- ]percu|regulari)|(rembours|trop[- ]percu).*(impot)/, why: 'Remboursement d’impôts : ce type de message ne vient pas des impôts.' },
    { id: 'cpf', pts: 22, re: /(cpf|compte formation|droits? (a la )?formation).*(expir|perdre|perte|utiliser avant)/, why: 'Droits à la formation qui expirent : arnaque connue au CPF.' },
    { id: 'bank-alert', pts: 22, re: /(operation|paiement|virement|connexion|prelevement) (suspect|inhabituel|non autorise|frauduleu)|compte (bloque|suspendu|restreint)|carte (bloquee|suspendue)/, why: 'Alerte bancaire alarmante : les escrocs s’en servent pour vous faire appeler un faux conseiller.' },
    { id: 'call-number', pts: 15, re: /(appele[rz]|contacte[rz]|rappele[rz]).{0,40}(0[1-9]([ .-]?[0-9]{2}){4}|\+33)/, why: 'Le message vous demande d’appeler un numéro qu’il fournit.' },
    { id: 'hi-mum', pts: 40, crit: true, re: /(maman|papa|mamie|papy|mamy).{0,80}(nouveau numero|telephone (est )?(casse|perdu|tombe)|change de numero)|(nouveau numero|telephone (casse|perdu)).{0,80}(maman|papa|mamie|papy)/, why: 'Un « enfant » qui écrit depuis un nouveau numéro : arnaque très fréquente. Appelez-le sur son ancien numéro.' },
    { id: 'money-request', pts: 20, re: /(virement|envoie[rz]?|preter|avance[rz]?|paye[rz]? pour moi).{0,60}(urgent|vite|aujourd|tout de suite|rapidement)|(urgent|vite).{0,60}(virement|envoyer de l.argent)/, why: 'Demande d’argent pressante.' },
    { id: 'urgency', pts: 12, re: /(sous 24 ?h|sous 48 ?h|dans les 24|aujourd.hui (dernier|derniere)|dernier (rappel|avertissement|delai)|immediatement|sans delai|sous peine|avant (sa |la )?(suppression|suspension|majoration)|expire (aujourd|ce soir|demain))/, why: 'Urgence ou menace : on veut vous faire agir sans réfléchir.' },
    { id: 'code-request', pts: 35, crit: true, re: /(communique[rz]|donne[rz]|transmet(tez|tre)|indique[rz]|renvoye[rz]).{0,40}(code|mot de passe|identifiant)|(code|mot de passe).{0,40}(au conseiller|par telephone|en reponse)/, why: 'On vous demande un code ou un mot de passe : personne de légitime ne le demande.' },
    { id: 'card-data', pts: 25, re: /cryptogramme|(votre|vos|ton|tes|saisi|renseign|confirm|communiqu|indiqu|transmet|fourni|envoy|mettre a jour|mise a jour|verifi|rentre[rz]|entre[rz]).{0,40}(numero de (votre |ta )?carte|date d.expiration|coordonnees bancaires|\brib\b|\biban\b)/, why: 'Demande de données bancaires.' },
    { id: 'investment', pts: 25, re: /((rendement|gains?|profits?|revenus?|interets?) (garanti|assure|exceptionnel|eleve|mensuel de)|doubler (votre|ton|son) (argent|capital|investissement)|revenu passif|sans (aucun )?risque|[0-9]{1,3} ?% (par|\/) ?(mois|semaine|jour)|(placement|investi|crypto|bitcoin|trading).{0,80}(garanti|sans risque|immanquable|opportunite unique|places limitees))/, why: 'Promesse de placement ou de gain : les faux placements ont explosé en 2025.' },
    { id: 'prize', pts: 18, re: /(felicitations|vous avez (gagne|ete selectionne)|gagnant|cadeau|carte cadeau|tirage au sort|lot a recuperer)/, why: 'Gain ou cadeau inattendu.' },
    { id: 'job', pts: 18, re: /(travail|job|emploi|mission).{0,40}(a domicile|depuis chez vous|par jour|par heure).{0,40}(€|eur|euros)|(gagne[rz]?).{0,20}[0-9]{2,4} ?(€|euros) par (jour|heure)/, why: 'Offre d’emploi trop facile : souvent une arnaque aux « tâches » payées.' },
    { id: 'whatsapp-move', pts: 10, re: /(ajoute[rz]?[- ]moi|ecrive[zs]?[- ]moi|contacte[rz]?[- ]moi).{0,30}(whatsapp|telegram|signal)/, why: 'On vous pousse vers une autre messagerie, plus difficile à contrôler.' },
    { id: 'romance', pts: 12, re: /(mon amour|ma cherie|mon cheri).{0,120}(argent|virement|frais|billet|douane)/, why: 'Relation affective et demande d’argent : schéma de l’arnaque sentimentale.' }
  ];

  function analyzeMessage(text) {
    var raw = String(text || '');
    if (!raw.trim()) return { ok: false, error: 'Collez d’abord le message reçu.' };
    var t = norm(raw).replace(/[’']/g, "'");
    var signals = [], score = 0, critical = false;
    function add(id, pts, why, crit) {
      if (signals.some(function (x) { return x.id === id; })) return;
      signals.push({ id: id, points: pts, reason: why }); score += pts; if (crit) critical = true;
    }
    // Message de code légitime : « Votre code est 123456. Ne le communiquez à personne. »
    var otpNotice = /(ne (le |la )?(communiquez|partagez|donnez)|ne communiquez jamais|personne ne (vous )?le demandera)/.test(t);
    MESSAGE_RULES.forEach(function (r) {
      if (r.id === 'code-request' && otpNotice) return;
      if (r.re.test(t)) add(r.id, r.pts, r.why, r.crit);
    });
    EXTRA.phrases.some(function (p) { if (t.indexOf(p.text) !== -1) { add('list-phrase', 25, p.why); return true; } });
    if (tamperedText(raw)) add('tampered', 30, 'Le texte contient des caractères invisibles ou des lettres « sosies » (cyrilliques, grecques) : une ruse pour tromper les filtres anti-arnaque.');

    var links = [];
    var found = raw.match(URL_RE) || [];
    found.slice(0, 20).forEach(function (u) {
      if (/@/.test(u.split('/')[0]) && !/^https?:/i.test(u)) return; // adresse mail
      var res = analyzeUrl(u);
      if (res.ok && links.every(function (l) { return l.host !== res.host; })) links.push(res);
    });
    var worst = links.slice().sort(function (a, b) { return b.score - a.score; })[0];
    if (worst && worst.score > 0) {
      add('link', worst.score, 'Lien vers « ' + worst.host + ' » : ' + worst.signals.map(function (s) { return s.reason; }).join(' '), worst.level === 'danger');
    }
    // Un thème d'arnaque + un lien non officiel : combinaison typique du SMS frauduleux.
    var themed = signals.some(function (s) { return ['parcel', 'fine', 'health', 'tax', 'cpf', 'bank-alert', 'prize'].indexOf(s.id) !== -1; });
    var unofficialLink = links.some(function (l) { return !l.official; });
    if (themed && unofficialLink) add('theme-plus-link', 20, 'Le message combine un thème d’arnaque connu et un lien vers un site non officiel.');
    if (otpNotice && !signals.length) {
      return finish(0, false, 'Cela ressemble à un message de code normal. Si quelqu’un vous demande ce code au téléphone, c’est une arnaque : raccrochez.');
    }
    return finish(score, critical, '');

    function finish(sc, crit, note) {
      sc = Math.min(100, sc);
      var v = verdictFor(sc, crit);
      return {
        ok: true, kind: 'message', score: sc, level: v.level, label: v.label, signals: signals, links: links,
        note: note || (v.level === 'aucun' ? 'Aucun indice connu. Si le message vous demande de payer, de cliquer ou de rappeler, vérifiez quand même auprès de l’organisme par un moyen que vous connaissez.' : '')
      };
    }
  }

  // ---------------------------------------------------------------------------
  // 3. Appel reçu (questionnaire : on n'écoute jamais l'appel)
  // ---------------------------------------------------------------------------
  var CALL_QUESTIONS = [
    { id: 'validate', crit: true, q: 'On vous demande de valider, confirmer ou « annuler » une opération dans votre application bancaire ?', why: 'Valider une opération à la demande d’un appelant, c’est autoriser un paiement à l’escroc. Votre banque ne le demande jamais.' },
    { id: 'code', crit: true, q: 'On vous demande un code reçu par SMS, un mot de passe ou vos identifiants ?', why: 'Aucun conseiller, policier ou technicien ne demande vos codes.' },
    { id: 'move', crit: true, q: 'On vous demande de déplacer votre argent vers un « compte sécurisé » ou un nouveau RIB ?', why: 'Le « compte sécurisé » appartient à l’escroc.' },
    { id: 'remote', crit: true, q: 'On vous demande d’installer une application ou de laisser quelqu’un prendre la main sur votre téléphone ou ordinateur ?', why: 'Une prise en main à distance donne accès à tous vos comptes.' },
    { id: 'courier', crit: true, q: 'On propose d’envoyer quelqu’un chez vous chercher votre carte, vos chèques ou des bijoux ?', why: 'Aucune banque ni police n’envoie de coursier récupérer une carte.' },
    { id: 'pressure', pts: 25, q: 'On vous presse : « ne raccrochez pas », « c’est urgent », « n’en parlez à personne » ?', why: 'La pression et le secret empêchent de vérifier : c’est la marque des escrocs.' },
    { id: 'authority', pts: 25, q: 'La personne se présente comme police, gendarmerie, Banque de France, impôts ou service de fraude ?', why: 'Les escrocs se font passer pour des autorités pour imposer leur discours.' },
    { id: 'relative', pts: 30, q: 'Un proche (ou quelqu’un qui parle en son nom) a un problème et a besoin d’argent tout de suite ?', why: 'Une détresse soudaine avec demande d’argent est un scénario d’arnaque classique, parfois avec une voix imitée.' },
    { id: 'invest', pts: 30, q: 'On vous propose un placement, des cryptomonnaies ou un rendement « garanti » ?', why: 'Un rendement élevé et garanti n’existe pas.' },
    { id: 'tech', pts: 30, q: 'On vous annonce un virus, un piratage ou un problème d’ordinateur (Microsoft, Apple, votre opérateur) ?', why: 'Ces entreprises n’appellent pas pour signaler un virus.' },
    { id: 'payment', pts: 20, q: 'On vous demande de payer par carte cadeau, coupon (PCS, Transcash) ou cryptomonnaie ?', why: 'Ces moyens de paiement sont intraçables et prisés des escrocs.' }
  ];
  var CALL_CONTEXT = [
    { id: 'shownNumber', q: 'Le numéro affiché est celui de votre banque ou d’un organisme connu ?', note: 'Ce n’est pas une garantie : un numéro affiché peut être falsifié. Les demandes d’aide pour usurpation de numéro ont fortement augmenté en 2025.' },
    { id: 'knowsInfo', q: 'La personne connaît votre nom, votre adresse ou vos derniers achats ?', note: 'Ce n’est pas une garantie : ces informations circulent après les fuites de données.' }
  ];

  function analyzeCall(answers) {
    answers = answers || {};
    var signals = [], score = 0, critical = false, notes = [];
    CALL_QUESTIONS.forEach(function (q) {
      if (answers[q.id]) {
        signals.push({ id: q.id, points: q.crit ? 60 : q.pts, reason: q.why });
        score += q.crit ? 60 : q.pts;
        if (q.crit) critical = true;
      }
    });
    CALL_CONTEXT.forEach(function (c) { if (answers[c.id]) notes.push(c.note); });
    score = Math.min(100, score);
    var v = verdictFor(score, critical);
    var answered = CALL_QUESTIONS.some(function (q) { return answers[q.id] !== undefined; });
    return {
      ok: true, kind: 'call', score: score, level: v.level, label: v.label, signals: signals,
      note: notes.join(' ') || (v.level === 'aucun' && answered ? 'Aucun signal parmi les questions. Si l’appel vous a mis mal à l’aise, raccrochez et rappelez l’organisme au numéro que vous connaissez.' : '')
    };
  }

  // ---------------------------------------------------------------------------
  // Que faire maintenant (adapté au verdict et au type d'analyse)
  // ---------------------------------------------------------------------------
  // Conseil précis selon l'arnaque reconnue (demandé au premier test : « manque de consistance »).
  var SPECIFIC = {
    parcel: 'Ne payez pas de frais de livraison depuis un lien reçu par SMS. Si vous attendez un colis, suivez-le avec son numéro de suivi en tapant vous-même l’adresse du site du vendeur ou du transporteur.',
    fine: 'Une vraie amende arrive avec un avis comportant un numéro de télépaiement. Vérifiez-la en tapant vous-même antai.gouv.fr, jamais par le lien reçu.',
    health: 'Vérifiez dans votre compte ameli en tapant vous-même ameli.fr. L’Assurance Maladie ne demande jamais vos coordonnées bancaires par message.',
    tax: 'Vérifiez dans votre espace particulier en tapant vous-même impots.gouv.fr. Les impôts n’annoncent pas de remboursement par SMS avec un lien.',
    cpf: 'Vos droits à la formation se consultent uniquement sur moncompteformation.gouv.fr, avec FranceConnect. Personne ne vous appelle pour les « sauver ».',
    'bank-alert': 'Ne rappelez pas le numéro du message. Ouvrez l’application de votre banque ou appelez le numéro au dos de votre carte.',
    'call-number': 'Ne rappelez pas le numéro indiqué : il mène aux escrocs. Utilisez le numéro que vous connaissez déjà.',
    'hi-mum': 'Appelez votre proche sur son numéro habituel, ou posez-lui une question que seul lui connaît. Aucun virement avant de l’avoir eu de vive voix.',
    'code-request': 'Ne donnez ce code à personne, même à quelqu’un qui dit être votre banque. Si c’est déjà fait, appelez votre banque immédiatement.',
    investment: 'Avant tout placement, vérifiez si la société figure sur les listes noires de l’AMF (amf-france.org). Un rendement garanti élevé n’existe pas.',
    prize: 'Ne donnez aucune information ni aucun paiement pour « récupérer » un gain : un vrai gain ne coûte rien.',
    job: 'Ne payez jamais pour obtenir un emploi, et n’acceptez jamais de recevoir de l’argent pour le renvoyer à quelqu’un.',
    romance: 'N’envoyez jamais d’argent à une personne rencontrée en ligne que vous n’avez jamais vue en vrai, quelle que soit l’histoire.',
    // Appels
    validate: 'Ne validez rien dans votre application à la demande d’un appelant : valider, c’est payer.',
    move: 'Ne déplacez pas votre argent : il n’existe pas de « compte sécurisé ».',
    remote: 'N’installez aucune application à la demande d’un appelant.',
    courier: 'Ne remettez jamais votre carte, vos chèques ou vos bijoux à un coursier, même « envoyé par la banque » ou la police.',
    authority: 'La police, la gendarmerie et la Banque de France ne vous demandent jamais de déplacer de l’argent ni de donner vos codes.',
    relative: 'Raccrochez et rappelez votre proche sur son numéro habituel avant d’envoyer quoi que ce soit.',
    tech: 'Microsoft, Apple et les opérateurs n’appellent pas pour un virus. Si un message bloque votre écran, éteignez l’ordinateur.',
    payment: 'Ne payez jamais par carte cadeau, coupon ou cryptomonnaie à la demande de quelqu’un : c’est intraçable et non remboursable.',
    invest: 'Avant tout placement, vérifiez si la société figure sur les listes noires de l’AMF (amf-france.org).'
  };

  function actionsFor(result) {
    var a = [];
    if (!result || !result.ok || result.level === 'aucun') return a;
    var ids = (result.signals || []).map(function (s) { return s.id; });
    function has(list) { return list.some(function (x) { return ids.indexOf(x) !== -1; }); }
    function push(t) { if (t && a.indexOf(t) === -1) a.push(t); }

    // 1. Le geste immédiat
    if (result.kind === 'call') push('Raccrochez. Ce n’est pas impoli : c’est la bonne réaction.');
    else push('Ne cliquez pas sur le lien, ne répondez pas et ne payez rien.');

    // 2. Le conseil propre à cette arnaque
    ids.forEach(function (id) { push(SPECIFIC[id]); });
    var links = result.kind === 'url' ? [result] : (result.links || []);
    links.forEach(function (l) { if (l.imitates) push('Le site officiel de « ' + l.imitates.name + ' » est ' + l.imitates.domain + ' : tapez cette adresse vous-même.'); });
    if (result.kind === 'call') push('Pour vérifier, attendez quelques minutes puis rappelez l’organisme au numéro que vous connaissez (dos de la carte, courrier, application). Jamais celui donné par l’appelant.');
    else if (!has(['parcel', 'fine', 'health', 'tax', 'cpf', 'bank-alert']) && !links.some(function (l) { return l.imitates; }))
      push('Pour vérifier, passez par le site ou l’application de l’organisme en tapant vous-même son adresse.');

    // 3. Si c'est déjà trop tard
    if (result.kind === 'call') {
      if (has(['code', 'validate', 'move', 'courier', 'payment']))
        push('Si vous avez déjà donné un code, validé une opération, payé ou remis votre carte : faites opposition tout de suite auprès de votre banque, puis portez plainte.');
      if (has(['remote'])) push('Si une application a été installée : désinstallez-la, éteignez l’appareil et changez vos mots de passe depuis un autre appareil.');
    } else {
      push('Si vous avez déjà cliqué et saisi votre carte bancaire : faites opposition tout de suite auprès de votre banque. Si vous avez saisi un mot de passe : changez-le.');
      if (result.kind === 'message') push('Signalez le SMS en le transférant gratuitement au 33700, puis supprimez-le.');
    }

    // 4. Se faire aider
    push('Besoin d’aide ou victime ? 17Cyber (17cyber.gouv.fr) vous oriente gratuitement.');
    return a;
  }

  // ---------- Signature des listes téléchargées ----------
  // Les listes publiées sont signées (ECDSA P-256, SHA-256) avec une clé privée gardée sur l'ordinateur de l'auteur.
  // Seule la clé PUBLIQUE est écrite ici. Sans clé, aucune liste téléchargée n'est acceptée.
  var RULES_PUBLIC_KEY = { kty: "EC", crv: "P-256", x: "8xX31pBiNyhhg22iO89R-cGKVqValmu1OD_WhcllRDc", y: "SGRCBtAx2r5HZxhedL3tJ57t8H5938BD7kpoRu6PPHM" }; // { kty: 'EC', crv: 'P-256', x: '…', y: '…' } : à coller après « node outils/signer-regles.js cle »
  // Forme canonique : JSON sans le champ « signature », clés triées à tous les niveaux.
  function canonicalRules(v) {
    if (Array.isArray(v)) return '[' + v.map(canonicalRules).join(',') + ']';
    if (v && typeof v === 'object') {
      return '{' + Object.keys(v).filter(function (k) { return k !== 'signature'; }).sort().map(function (k) { return JSON.stringify(k) + ':' + canonicalRules(v[k]); }).join(',') + '}';
    }
    return JSON.stringify(v === undefined ? null : v);
  }
  function b64ToBytes(b) {
    var bin = typeof atob === 'function' ? atob(b) : Buffer.from(b, 'base64').toString('binary');
    var out = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out;
  }
  // Promesse de true seulement si la liste est au bon format, signée par la bonne clé et plus récente que minVersion.
  function verifyRules(data, minVersion, keyJwk) {
    var key = keyJwk || RULES_PUBLIC_KEY, subtle = root.crypto && root.crypto.subtle;
    try {
      if (!key || !subtle || !data || typeof data !== 'object' || data.format !== 'mailshield-regles-1') return Promise.resolve(false);
      if (!(Number.isInteger(data.version) && data.version > (+minVersion || 0))) return Promise.resolve(false);
      if (typeof data.signature !== 'string' || !/^[A-Za-z0-9+/]{80,100}={0,2}$/.test(data.signature)) return Promise.resolve(false);
      var sig = b64ToBytes(data.signature); if (sig.length !== 64) return Promise.resolve(false);
      var bytes = new TextEncoder().encode(canonicalRules(data));
      return subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: key.x, y: key.y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
        .then(function (k) { return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, sig, bytes); })
        .then(function (ok) { return ok === true; }, function () { return false; });
    } catch (e) { return Promise.resolve(false); }
  }

  var api = {
    applyRules: applyRules, verifyRules: verifyRules, canonicalRules: canonicalRules, rulesInfo: function () { return { date: EXTRA.date, version: EXTRA.version, count: Object.keys(EXTRA.blocked).length + EXTRA.phrases.length }; },
    analyzeUrl: analyzeUrl, analyzeMessage: analyzeMessage, analyzeCall: analyzeCall, actionsFor: actionsFor,
    CALL_QUESTIONS: CALL_QUESTIONS.map(function (q) { return { id: q.id, q: q.q, critical: !!q.crit }; }),
    CALL_CONTEXT: CALL_CONTEXT.map(function (c) { return { id: c.id, q: c.q }; }),
    _internals: { registrable: registrable, parseUrl: parseUrl, BRANDS: BRANDS, norm: norm, looksRandom: looksRandom, RULES_PUBLIC_KEY: RULES_PUBLIC_KEY, onFreeHosting: onFreeHosting, tamperedText: tamperedText }
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MSScam = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
