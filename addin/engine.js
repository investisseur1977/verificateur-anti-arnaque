'use strict';
/* Moteur de score extrait sans modification des fonctions v0.9.8.1.
 * Fonctionnement local seulement, aucun service GmailApp ou Apps Script.
 * Indice heuristique, pas probabilite de fraude. */
function analyzeEmailBase_(mail) {
  var from = String(mail.from || '');
  var subject = String(mail.subject || '');
  var body = String(mail.body || '').slice(0, 100000);
  var text = (subject + '\n' + body).toLowerCase();
  var reasons = [], score = 0;
  function flag(weight, why) { score += weight; if (reasons.indexOf(why) < 0) reasons.push(why); }
  var match = from.match(/<([^<>\s]+@[^<>\s]+)>/) || from.match(/([^\s<>]+@[^\s<>]+)/);
  var email = match ? match[1].toLowerCase() : '';
  var senderDomain = (email.split('@')[1] || '').toLowerCase();
  var display = from.replace(/<[^<>]+>/g, '').trim().toLowerCase();
  var replyEmail = String(mail.replyTo||'').match(/([\w.+%-]+@[\w.-]+)/);
  var replyDomain = replyEmail ? replyEmail[1].split('@')[1].toLowerCase() : '';
  if (replyDomain && senderDomain && replyDomain !== senderDomain) flag(12, 'Domaine Reply-To différent de l’expéditeur (à vérifier)');
  // Ces résultats proviennent des en-têtes du message; ne constituent pas une validation DNS autonome.
  var auth = String(mail.auth || '').toLowerCase();
  var spf = String(mail.spf || '').toLowerCase();
  var authResult = {};
  ['spf','dkim','dmarc'].forEach(function(k) {
    var m = auth.match(new RegExp('(?:^|[;\\s])' + k + '\\s*=\\s*(pass|fail|softfail|temperror|permerror|neutral|none)', 'i'));
    authResult[k] = m ? m[1] : 'inconnu';
  });
  if (authResult.spf === 'inconnu' && /(?:^|\s)fail\s*\(/i.test(spf)) authResult.spf = 'fail';
  if (authResult.dmarc === 'fail') flag(27, 'DMARC en échec (résultat déclaré par Gmail)');
  if (authResult.dkim === 'fail') flag(12, 'DKIM en échec (résultat déclaré par Gmail)');
  if (authResult.spf === 'fail' || authResult.spf === 'softfail') flag(12, 'SPF en échec ou softfail (résultat déclaré par Gmail)');
  if (!email) flag(15, 'Adresse expéditeur absente ou non reconnue');
  if (/(?:gmail|outlook|hotmail|yahoo|protonmail)\.(?:com|fr|net)$/i.test(senderDomain) &&
      /(?:banque|imp[oô]ts?|ameli|assurance maladie|colis|livraison|administration)/i.test(display + '\n' + subject))
    flag(20, 'Organisme revendiqué avec adresse de messagerie grand public');
  if (/(?:urgent|imm[eé]diatement|sous 24 heures|dernier avertissement|compte suspendu|action requise)/i.test(text))
    flag(14, 'Urgence ou menace dans le message');
  var sensitiveMention = /(?:mot de passe|password|code (?:sms|de v[eé]rification)|identifiants|num[eé]ro de carte|coordonn[eé]es bancaires)/i.test(text);
  var educationalWarning = /(?:ne (?:communiquez|renseignez|partagez) (?:jamais |pas )?(?:votre |vos )?(?:mot de passe|identifiants)|ne partagez pas vos identifiants)/i.test(text);
  if (sensitiveMention && !educationalWarning) flag(23, 'Données personnelles ou codes sensibles mentionnés');
  if (/(?:payer|paiement|r[eé]gler|frais de livraison|virement|carte bancaire|remboursement)/i.test(text))
    flag(11, 'Sujet financier ou demande de paiement');
  if (/(?:lotterie|h[eé]ritage|gagnant|cadeau surprise|rendement garanti)/i.test(text))
    flag(12, 'Promesse de gain ou avantage inhabituel');
  var urls = (body.match(/https?:\/\/[^\s<>"']+/gi) || []).slice(0, 60);
  var html = String(mail.html||'').slice(0, 120000);
  // Texte et destination des ancres HTML: n'ouvre aucun lien.
  var anchorRe = /<a\b[^>]*?href\s*=\s*(["'])(https?:\/\/[^"']+)\1[^>]*>([\s\S]*?)<\/a>/gi, anchor;
  while ((anchor = anchorRe.exec(html)) !== null) {
    var displayed = anchor[3].replace(/<[^>]*>/g,'').trim().replace(/&amp;/g,'&');
    var shownUrl = displayed.match(/^https?:\/\/([^\s/]+)/i);
    var targetHost = (anchor[2].match(/^https?:\/\/([^/?#]+)/i)||[])[1] || '';
    if (shownUrl && shownUrl[1].toLowerCase() !== targetHost.toLowerCase())
      flag(36, 'Lien HTML trompeur : adresse affichée différente de la destination');
    urls.push(anchor[2]);
    if (urls.length >= 100) break;
  }
  if (urls.length >= 5) flag(8, 'Nombreux liens');
  var shorteners = /^(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|is\.gd|rb\.gy|ow\.ly)$/i;
  var hosts = {};
  urls.forEach(function(url) {
    var hostMatch = url.match(/^https?:\/\/([^/?#]+)/i);
    if (!hostMatch) return;
    var authority = hostMatch[1].toLowerCase();
    var host = authority.split('@').pop().replace(/:\d+$/, '').replace(/\.$/, '');
    hosts[host] = true;
    if (authority.indexOf('@') !== -1) flag(22, 'URL contenant un @ pouvant masquer l’hôte réel');
    if (shorteners.test(host)) flag(18, 'Lien raccourci, destination non visible');
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) flag(20, 'Lien pointant vers une adresse IP');
    if (/xn--/.test(host)) flag(14, 'Nom de domaine internationalisé à vérifier');
    if (/\.(?:zip|mov|top|click|work)$/i.test(host)) flag(14, 'Extension de domaine souvent détournée, vérification conseillée');
    if (/(?:paypal|microsoft|google|ameli|impots|amazon)[-_]/i.test(host)) flag(14, 'Domaine évoquant une marque avec un suffixe à vérifier');
    if (host.indexOf('..') !== -1) flag(12, 'Nom de domaine inhabituel');
  });
  if (Object.keys(hosts).length >= 5) flag(8, 'Nombreux domaines de destination distincts');
  score = Math.min(100, score);
  return {
    score: score,
    level: score >= 60 ? 'RISQUE ÉLEVÉ' : score >= 30 ? 'À VÉRIFIER' : 'PEU DE SIGNAUX DÉTECTÉS',
    reasons: reasons, linkCount: urls.length,
    senderDomain: senderDomain || 'Inconnu', authentication: authResult
  };
}


function analyzeEmail(mail) {
  var base = analyzeEmailBase_(mail);
  var add = [], flags = [], extra = 0;
  function hit(id, points, explanation, critical) {
    if (flags.indexOf(id) !== -1) return;
    flags.push(id); add.push({id:id,points:points,reason:explanation}); extra += points;
    if (critical) base.critical = true;
  }
  var from = String(mail.from||'');
  var who = from.match(/<([^<>\s]+@[^<>\s]+)>/) || from.match(/([^\s<>]+@[^\s<>]+)/);
  var domain = who ? who[1].split('@').pop().toLowerCase() : '';
  var display = from.replace(/<[^<>]*>/g,'').toLowerCase();
  var subject = String(mail.subject||'');
  var body = String(mail.body||'').slice(0,100000);
  var text = (subject+'\n'+body).toLowerCase();
  var html = String(mail.html||'').slice(0,120000);
  var claims = [
    {brand:'PayPal', host:'paypal.com', pattern:/paypal/i},
    {brand:'Microsoft', host:'microsoft.com', pattern:/microsoft|office 365/i},
    {brand:'Google', host:'google.com', pattern:/google|gmail/i},
    {brand:'Amazon', host:'amazon.fr', pattern:/amazon/i}
  ];
  var uris = (body.match(/https?:\/\/[^\s<>'"]+/gi)||[]).slice(0,80);
  var linkRe = /<a\b[^>]*?href\s*=\s*(["'])(https?:\/\/[^"']+)\1[^>]*>([\s\S]*?)<\/a>/gi, m;
  while((m=linkRe.exec(html))!==null && uris.length<120) uris.push(m[2].replace(/&amp;/gi,'&'));
  var hosts = [], suspicious = [];
  uris.forEach(function(raw){
    // Parseur statique d'URL compatible Apps Script V8 (sans constructeur URL).
    // Aucun accès réseau, aucune redirection suivie.
    var match = String(raw).match(/^https?:\/\/([^\/?#]+)([^#]*)/i);
    if (!match) return;
    var authority = match[1].toLowerCase();
    var hostPort = authority.split('@').pop();
    var host = hostPort.replace(/:\d+$/, '').replace(/\.$/, '');
    var rest = match[2] || '';
    if (!host || /[^a-z0-9.\-\[\]:]/i.test(host)) return;
    hosts.push(host);
    if (/xn--/.test(host)) hit('punycode',15,'Domaine internationalisé : vérifier les caractères visuellement similaires');
    if (authority.indexOf('@') !== -1) hit('userinfo',20,'URL contenant des identifiants avant le véritable domaine');
    if (/^http:\/\//i.test(raw)) hit('http',5,'Lien HTTP non chiffré (indice faible)');
    var query = rest.indexOf('?') >= 0 ? rest.slice(rest.indexOf('?')+1) : '';
    if (/(?:^|&)(?:url|redirect|target)=/i.test(query))
      hit('redirect-param',7,'Paramètre de redirection dans un lien : destination finale non vérifiée');
    claims.forEach(function(c){
      if (host!==c.host && !host.endsWith('.'+c.host) &&
        (host.startsWith(c.brand.toLowerCase()+'-') || host.indexOf(c.brand.toLowerCase()+'.')===0 ||
         host.indexOf('-'+c.brand.toLowerCase())>=0)) suspicious.push(c.brand);
    });
  });
  if (suspicious.length) hit('brand-domain',28,'Domaine de lien évoquant une marque sans appartenir à son domaine officiel');
  // Nom affiché d'une marque != domaine : pas de verdict automatique basé sur ce seul indice.
  claims.forEach(function(c){
    if(c.pattern.test(display) && domain && domain !== c.host && !domain.endsWith('.'+c.host) &&
      !/(?:gmail|outlook|hotmail|yahoo)\./i.test(domain)) {
      hit('display-brand-'+c.brand,11,'Nom d’expéditeur évoquant '+c.brand+' avec un autre domaine (peut être légitime)');
    }
  });
  var financial = /(?:virement|rib|iban|coordonn[eé]es bancaires|facture|paiement)/i.test(text);
  var authority = /(?:direction g[eé]n[eé]rale|pr[eé]sident|pdg|directeur financier|ceo|cfo)/i.test(text);
  var secrecy = /(?:confidentiel|discr[eé]tion|ne (?:pr[eé]venez|contactez) personne|urgent|imm[eé]diatement)/i.test(text);
  if(financial && authority && secrecy) hit('executive-fraud',35,'Schéma possible de fraude au dirigeant : autorité, paiement et confidentialité');
  if(/(?:nouvel iban|changement de rib|nouvelles coordonn[eé]es bancaires)/i.test(text))
    hit('bank-switch',25,'Annonce d’un changement de coordonnées bancaires à vérifier par un canal indépendant');
  var misleading = base.reasons.some(function(x){return /Lien HTML trompeur/.test(x);});
  if(misleading && (financial || /(?:compte|identit[eé]|connexion|authentification)/i.test(text))) {
    base.critical = true;
    hit('critical-link',14,'Lien trompeur associé à une demande sensible');
  }
  // v0.9.3 : signaux contextuels, sans consultation réseau et sans verdict automatique.
  // Une URL IP ou IDN n'est pas frauduleuse en soi : croisement avec une action sensible.
  var loginRequest = /(?:connectez[- ]vous|se connecter|connexion|authentifi(?:cation|er)|acc[eè]s au compte|v[eé]rifiez votre compte)/i.test(text);
  var credentialRequest = /(?:saisiss?ez|renseignez|confirmez|transmettez|communiquez|entrez|v[eé]rifiez)[^.!?\n]{0,90}(?:mot de passe|password|identifiants|codes? (?:sms|de v[eé]rification)|identit[eé])/i.test(text);
  var hasIpUrl = hosts.some(function(h){ return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h); });
  var hasIdnUrl = hosts.some(function(h){ return /(?:^|\.)xn--/.test(h); });
  var senderRoot = domain.replace(/\.$/,'');
  var externalHosts = hosts.filter(function(h){return senderRoot && h!==senderRoot && !h.endsWith('.'+senderRoot);});
  if(hasIpUrl && loginRequest && !/(?:exemple p[eé]dagogique|compte factice)/i.test(text)) hit('ip-login-context',14,'Adresse IP utilisée pour une action de connexion ou de vérification de compte');
  if(hasIdnUrl && loginRequest) hit('idn-login-context',14,'Domaine internationalisé associé à une demande de connexion : vérifier le site manuellement');
  // Attention : une entreprise peut héberger ses documents sur un domaine externe légitime.
  // Signal de vigilance uniquement en présence d'une demande explicite d'accès.
  var documentLure = /(?:document interne|document confidentiel|politique interne|nouvelle politique|document partag[eé])/i.test(text);
  var actionToLogin = /(?:connectez[- ]vous|connexion requise|se connecter)/i.test(text);
  if(documentLure && actionToLogin && externalHosts.some(function(h){return /(?:update|verification|securite|secure|signin|auth)/i.test(h);}))
    hit('document-login-external',32,'Document ou politique interne demandant une connexion sur un domaine distinct de l’expéditeur (à vérifier)');
  if(credentialRequest && hosts.length && externalHosts.length && !/(?:ne renseignez jamais|ne communiquez jamais)/i.test(text))
    hit('credential-external-link',18,'Demande explicite d’informations sensibles avec lien vers un domaine distinct');
  // Score et classification explicables : pas une probabilité et pas de blocage automatique.
  base.score = Math.min(100, base.score + extra);
  if(base.critical) base.score = Math.max(base.score,60);
  base.level = base.score>=60?'RISQUE ÉLEVÉ':base.score>=30?'À VÉRIFIER':'PEU DE SIGNAUX DÉTECTÉS';
  add.forEach(function(x){base.reasons.push('+'+x.points+' : '+x.reason);});
  base.advancedSignals = add;
  base.coreScore = Math.max(0,base.score-extra);
  base.limitations = 'Liens non visités ; redirections finales et réputation non vérifiées.';
  return base;
}



function analyzeEmailV094(mail) {
  var result = analyzeEmail(mail); // Moteur v0.9.3 inchangé
  var text = (String(mail.subject || '') + '\n' + String(mail.body || '')).toLowerCase();
  var sender = String(mail.from || '');
  var reply = String(mail.replyTo || '');
  var adjustment = 0;
  var added = [];
  var limitations = [];
  function add(id, value, reason) {
    if (added.some(function(x){ return x.id === id; })) return;
    adjustment += value;
    added.push({id:id, points:value, reason:reason});
  }
  var instructional = /(?:guide|proc[eé]dure|formation|sensibilisation|exemple|document(?:ation)?|rappel des consignes)/i.test(text);
  var directBankChange = /(?:utilisez|envoyez|effectuez|modifiez|remplacez|prenez en compte|r[eé]glez|versez)[^.!?\n]{0,100}(?:nouvel iban|rib|coordonn[eé]es bancaires|virement)/i.test(text);
  var educationalBank = instructional && /(?:doit [eê]tre confirm[eé]|confirmer par t[eé]l[eé]phone|v[eé]rifier par t[eé]l[eé]phone)/i.test(text) && !directBankChange;
  if (educationalBank) {
    // Enlève uniquement le supplément "bank-switch" et le risque financier de base
    // quand les deux sont précisément observés et que le mail parle de prévention.
    var bankSignal = (result.advancedSignals || []).some(function(s){return s.id==='bank-switch';});
    if (bankSignal) {
      adjustment -= 25;
      result.reasons = result.reasons.filter(function(s){return !/changement de coordonn[eé]es bancaires/.test(s);});
      result.advancedSignals = result.advancedSignals.filter(function(s){return s.id!=='bank-switch';});
    }
    if ((result.reasons || []).some(function(s){return /Sujet financier ou demande de paiement/.test(s);})) {
      adjustment -= 11;
      result.reasons = result.reasons.filter(function(s){return !/Sujet financier ou demande de paiement/.test(s);});
    }
  }
  var senderEmail = (sender.match(/([^\s<>]+@[^\s<>]+)/)||[])[1] || '';
  var replyEmail = (reply.match(/([^\s<>]+@[^\s<>]+)/)||[])[1] || '';
  var senderDomain = senderEmail.split('@')[1] || '';
  var replyDomain = replyEmail.split('@')[1] || '';
  var replyMismatch = !!(senderDomain && replyDomain && senderDomain.toLowerCase() !== replyDomain.toLowerCase());
  if (replyMismatch && /(?:confidentiel|ne (?:contactez|pr[eé]venez) personne|uniquement [aà] cette adresse|op[eé]ration confidentielle)/i.test(text)
      && /(?:envoyez|r[eé]pondez|transmettez|adresse|r[eé]ponse)/i.test(text)) {
    add('reply-confidential-request', 21, 'Réponse demandée vers un autre domaine dans un contexte confidentiel');
  }
  if (!/(?:n[’' ]?accordez jamais|n[’' ]?autorisez jamais|ne (?:pas|jamais) (?:autoriser|accepter|approuver)|sensibilisation|vigilance oauth)/i.test(text)
    && (/(?:approuvez|acceptez|autorisez|accordez)[^.!?\n]{0,130}(?:application tierce|autorisation|acc[eè]s)[^.!?\n]{0,100}(?:messagerie|bo[iî]te mail|courriels?|contacts)/i.test(text)
    || (/(?:application tierce|oauth)/i.test(text) && /(?:acc[eè]s [aà] (?:votre|la) messagerie|permissions? de messagerie)/i.test(text)))) {
    add('oauth-permission-request', 34, 'Demande d’autorisation d’une application tierce pour accéder à la messagerie : vérifier dans le service officiel');
  }
  var credentialCodeRequest = /(?:renseignez|renseigner|saisissez|saisir|transmettez|communiquez|entrez|confirmez)[^.!?\n]{0,85}(?:code (?:de )?v[eé]rification|code sms|code de connexion)/i.test(text);
  var activeInstruction = !/(?:ne (?:renseignez|saisissez|transmettez|communiquez|partagez) jamais|exemple p[eé]dagogique|compte factice|ce guide explique|support p[eé]dagogique)/i.test(text);
  var hasExternalLink = /https?:\/\//i.test(text + ' ' + String(mail.html||''));
  if (credentialCodeRequest && activeInstruction && hasExternalLink) {
    add('verification-code-link', 17, 'Demande de code de vérification associée à un lien : ne transmettez pas ce code');
  }
  // Indices de méthode : NE prétendent PAS lire les contenus cachés.
  if (/\bqr[ -]?code\b/i.test(text) && /(?:scannez|flashez)/i.test(text)) {
    limitations.push('QR code évoqué : destination non analysée (image non décodée).');
    if (/(?:document de paie|fiche de paie|compte|connexion|identit[eé])/i.test(text)) {
      add('qr-sensitive-action', 16, 'QR code demandé pour une action sensible : destination non vérifiée');
    }
  }
  if (/(?:pi[eè]ce jointe|document joint|fichier joint|image jointe)/i.test(text) || /<img\b/i.test(String(mail.html||''))) {
    limitations.push('Contenu des images et pièces jointes non analysé.');
  }
  if (/(?:invitation|calendrier|visioconf[eé]rence)/i.test(text)) {
    limitations.push('Liens internes des invitations calendrier non inspectés.');
  }
  if (!hasExternalLink && limitations.length) {
    result.coverage = 'PARTIELLE';
  }
  result.score = Math.max(0,Math.min(100, Number(result.score||0) + adjustment));
  result.level = result.score>=60?'RISQUE ÉLEVÉ':result.score>=30?'À VÉRIFIER':'PEU DE SIGNAUX DÉTECTÉS';
  added.forEach(function(s){result.reasons.push('+'+s.points+' : '+s.reason);});
  result.advancedSignals = (result.advancedSignals||[]).concat(added);
  result.coverage = result.coverage || (limitations.length?'PARTIELLE':'TEXTE ET LIENS UNIQUEMENT');
  result.coverageWarnings = limitations;
  result.limitations = 'Aucun lien ouvert. Aucune image, QR code ou pièce jointe décodée. Réputation et redirections non vérifiées.';
  result.engineVersion = '0.9.4-test';
  return result;
}


// === MODULE INTEGRE : CouvertureV095.gs ===
/** MailShield IA — Audit de couverture (métadonnées FICTIVES, sans lecture de fichiers).
 * Contrôle indépendant du score. N'ouvre ni pièce jointe, ni lien et ne modifie rien.
 */

function auditCouvertureV095_(mail, evidence) {
  evidence = evidence || {};
  var body = String(mail.body || '') + ' ' + String(mail.subject || '');
  var html = String(mail.html || '');
  var reasons=[];
  var attachments = evidence.attachments || [];
  var calendar = evidence.calendar || [];
  if (attachments.some(function(x) {return x.decoded !== true;})) reasons.push('CONTENU_PIECE_JOINTE_NON_LU');
  if (attachments.some(function(x) {return /image\//.test(String(x.mime||''));})) reasons.push('IMAGE_NON_ANALYSEE');
  if (/(?:\bqr[ -]?code\b)/i.test(body) || attachments.some(function(x){return /qr/i.test(String(x.name||''));})) reasons.push('DESTINATION_QR_NON_VERIFIEE');
  if (calendar.some(function(x) {return x.urlExtracted !== true;})) reasons.push('INVITATION_CALENDRIER_NON_INSPECTEE');
  if (/<img\b/i.test(html)) reasons.push('IMAGE_HTML_NON_ANALYSEE');
  if (/\b(?:pi[eè]ce jointe|document joint|fichier joint|image jointe)\b/i.test(body) && !attachments.length) reasons.push('PIECE_JOINTE_EVOQUEE_SANS_METADONNEES');
  return {status: reasons.length?'COUVERTURE_PARTIELLE':'AUCUN_CONTENU_HORS_TEXTE_SIGNALE',reasons:reasons,
    note:'Ce statut ne certifie pas que le message est sain. Les liens, images, QR, ICS et fichiers ne sont pas ouverts.'};
}


// === MODULE INTEGRE : DetectionV095.gs ===
/** MailShield IA v0.9.5 — EXPERIMENTAL TEST ONLY.
 * No network access, no file/QR decoding, no Gmail mutation.
 * Score is a heuristic vigilance index, not probability of fraud.
 */

function analyzeEmailV095(mail, evidence) {
  mail = mail || {};
  var result = analyzeEmailV094(mail);
  var text = (String(mail.subject || '') + '\n' + String(mail.body || '')).slice(0, 100000);
  var html = String(mail.html || '').slice(0,120000);
  var lower = text.toLowerCase();
  var signals = (result.advancedSignals || []).slice();
  var adjustments = 0;
  var newReasons=[];
  function flag(id, points, why) {
    if(signals.some(function(s){return s.id===id;})) return;
    adjustments += points;
    signals.push({id:id,points:points,reason:why});
    newReasons.push('+'+points+' : '+why);
  }
  // Text that quotes fraud prevention guidance must not be treated as a direct request.
  var training = /(?:exercice fictif|exemple p[eé]dagogique|sensibilisation|simulation de phishing|ne (?:communiquez|partagez|transmettez|saisissez|renseignez) (?:jamais|pas))/i.test(text);
  var explicitSecretRequest = /(?:envoyez|transmettez|communiquez|r[eé]pondez avec|partagez|renseignez|saisissez|entrez|donnez)[^.!?\n]{0,95}(?:mot de passe|identifiants|code (?:sms|de v[eé]rification)|num[eé]ro de carte)/i.test(text);
  var realAction = !training && explicitSecretRequest;
  var urls=[];
  var re=/<a\b([^>]*?)>([\s\S]*?)<\/a\s*>/gi, anchor;
  while((anchor=re.exec(html))!==null && urls.length<120) {
    var attrs=anchor[1];
    var m=attrs.match(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    if(!m) continue;
    var url=String(m[1]||m[2]||m[3]||'').replace(/&amp;/gi,'&');
    if(!/^https?:\/\//i.test(url)) continue;
    var visible=anchor[2].replace(/<[^>]*>/g,' ').replace(/&amp;/gi,'&').trim();
    urls.push(url);
    var vis=visible.match(/^https?:\/\/([^\/?#\s]+)/i);
    var dest=url.match(/^https?:\/\/([^\/?#\s]+)/i);
    if(vis && dest && vis[1].toLowerCase()!==dest[1].toLowerCase() &&
       !(result.reasons||[]).some(function(r){return /Lien HTML trompeur/.test(r);})) {
       flag('html-visible-destination-mismatch',36,'Lien affiché différent de sa destination réelle (texte HTML)');
    }
  }
  var bodyUrls=(text.match(/https?:\/\/[^\s<>"']+/gi)||[]);
  urls=urls.concat(bodyUrls).slice(0,120);
  var shortened=false, external=false;
  var sender=String(mail.from||'').match(/@([a-z0-9.-]+)/i);
  var senderHost=sender?sender[1].toLowerCase():'';
  urls.forEach(function(url){
    var authority=(url.match(/^https?:\/\/([^/?#\s]+)/i)||[])[1]||'';
    var host=authority.toLowerCase().split('@').pop().replace(/:\d+$/,'');
    if(/^(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|is\.gd|rb\.gy|ow\.ly)$/i.test(host)) shortened=true;
    if(senderHost && host && host!==senderHost && !host.endsWith('.'+senderHost)) external=true;
  });
  var requestLogin=/(?:connectez[- ]vous|connecter|connexion|identifiants|mot de passe|code sms|authentification|v[eé]rifiez votre compte)/i.test(text);
  if(shortened && requestLogin && !training && !(result.reasons||[]).some(function(r){return /Lien raccourci/.test(r);}))
    flag('shortener-sensitive',18,'Lien raccourci associé à une demande de connexion : destination non vérifiée');
  if(realAction && external && !(signals.some(function(s){return s.id==='credential-external-link';})))
    flag('explicit-secret-external',21,'Demande explicite de secret avec un lien vers un domaine externe');
  if(realAction && !urls.length && Number(result.score)<30)
    flag('direct-secret-request',Math.max(0,30-Number(result.score)),'Demande directe de données d’authentification sans lien');
  // Contextual combinations: no URL is visited or decoded.
  if(shortened && requestLogin && !training)
    flag('shortener-login-context',14,'Lien raccourci accompagnant une demande de connexion (destination finale inconnue)');
  var idnUrl=urls.some(function(u){return /https?:\/\/(?:[^\s/?#]*\.)?xn--/i.test(u);});
  if(idnUrl && /(?:session|compte)[^.!?\n]{0,75}(?:r[eé]activ[eé]e?|activer|r[eé]initialis[eé]e?)/i.test(text) && !training)
    flag('idn-reactivation-context',12,'Domaine internationalisé associé à la réactivation d’un compte');
  if(!training && urls.length && /(?:r[eé]glez|payez|payer)[^.!?\n]{0,75}(?:frais de livraison|frais de colis|frais de transport)/i.test(text))
    flag('shipping-fee-link-context',21,'Lien de paiement pour des frais de livraison : vérifier via le transporteur officiel');
  if(realAction && !urls.length && Number(result.score)+adjustments<30)
    flag('secret-without-link-context',30-(Number(result.score)+adjustments),'Demande de secret sans lien : vérifier indépendamment');
  // Un fichier potentiellement actif est un INDICE DE COUVERTURE, pas une preuve de fraude.
  var coverage=auditCouvertureV095_(mail,evidence||{});
  var riskyFiles=(evidence && evidence.attachments || []).filter(function(a){
    return /\.(?:docm|xlsm|pptm|js|vbs|hta|exe|scr|lnk|iso)$/i.test(String(a.name||''));
  }).map(function(a){return String(a.name||'').split('.').pop().toLowerCase();});
  if(riskyFiles.length && coverage.reasons.indexOf('FICHIER_POTENTIELLEMENT_ACTIF_NON_INSPECTE')<0){
    coverage.reasons.push('FICHIER_POTENTIELLEMENT_ACTIF_NON_INSPECTE');
    coverage.status='COUVERTURE_PARTIELLE';
  }
  result.score=Math.min(100,Math.max(0,Number(result.score||0)+adjustments));
  result.level=result.score>=60?'RISQUE ÉLEVÉ':result.score>=30?'À VÉRIFIER':'PEU DE SIGNAUX DÉTECTÉS';
  result.reasons=(result.reasons||[]).concat(newReasons);
  result.advancedSignals=signals;
  result.coverageDetails=coverage;
  result.coverage=coverage.status==='COUVERTURE_PARTIELLE'?'PARTIELLE':'TEXTE ET LIENS UNIQUEMENT';
  result.engineVersion='0.9.5-test';
  return result;
}


// === MODULE INTEGRE : DetectionV096.gs ===
/** MailShield IA v0.9.6 -- EXPERIMENTAL, FOR THE TEST PROJECT ONLY.
 * No network request, Gmail mutation, attachment opening, OCR or QR decoding.
 * Returns separate phishing score and coverage evidence. Not a malware scanner.
 * Prerequisites: Code.gs, DetectionV094.gs, CouvertureV095.gs, DetectionV095.gs.
 */

function analyzeEmailV096(mail, evidence) {
  mail = mail || {};
  evidence = evidence || {};
  var result = analyzeEmailV095(mail, evidence);
  var html = String(mail.html || '').slice(0, 150000);
  var subject = String(mail.subject || '');
  var body = String(mail.body || '');
  var text = subject + '\n' + body;
  var teaching = /(?:exercice fictif|exemple p[eé]dagogique|sensibilisation|simulation de phishing|ne (?:communiquez|partagez|transmettez|saisissez|renseignez) (?:jamais|pas))/i.test(text);
  var signals = (result.advancedSignals || []).slice();
  var reasons = (result.reasons || []).slice();
  var delta = 0;
  function signal(id, weight, reason) {
    if (signals.some(function (s) { return s.id === id; })) return;
    delta += weight;
    signals.push({id: id, points: weight, reason: reason});
    reasons.push('+' + weight + ' : ' + reason);
  }
  // Only decode HTML character entities relevant to link destinations. No HTML execution.
  function decodeEntities(s) {
    return String(s || '').replace(/&amp;/gi,'&').replace(/&quot;/gi,'"').replace(/&#39;|&apos;/gi,"'")
      .replace(/&#(x[0-9a-f]+|\d+);/gi,function(_,n) {
        var v=n.charAt(0).toLowerCase()==='x'?parseInt(n.slice(1),16):parseInt(n,10);
        return v>=32 && v<=0x10ffff ? String.fromCodePoint(v) : '';
      });
  }
  function getAttr(attrs, key) {
    var safe=key.replace(/[-/\\^$*+?.()|[\]{}]/g,'\\$&');
    var m=String(attrs).match(new RegExp('(?:^|\\s)'+safe+'\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s>]+))','i'));
    return m?decodeEntities(m[1]||m[2]||m[3]||''):'';
  }
  function urlInfo(raw) {
    raw = String(raw || '').trim();
    // Only recognize unambiguous absolute HTTP(S) URLs. Never fetch them.
    if (!/^https?:\/\//i.test(raw)) return null;
    var m=raw.match(/^https?:\/\/([^\/?#\s]+)/i);
    if (!m) return null;
    var authority=m[1].split('@').pop().replace(/:\d+$/,'').toLowerCase().replace(/\.$/,'');
    if (!authority || /[^a-z0-9.\-:\[\]]/.test(authority)) return null;
    return {url:raw,host:authority};
  }
  var senderDomain=((String(mail.from||'').match(/@([a-z0-9.-]+)/i)||[])[1]||'').toLowerCase();
  function sameDomain(host) { return !!senderDomain && (host===senderDomain || host.endsWith('.'+senderDomain)); }
  var anchors=[];
  var anchorRe=/<a\b([^>]*?)>([\s\S]*?)<\/a\s*>/gi;
  var match;
  while ((match=anchorRe.exec(html))!==null && anchors.length<150) {
    var href=getAttr(match[1],'href');
    var target=urlInfo(href);
    var label=decodeEntities(match[2].replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim());
    anchors.push({target:target,label:label});
  }
  var htmlLinks=anchors.filter(function(a){return !!a.target;});
  var external=htmlLinks.filter(function(a){return !!senderDomain && !sameDomain(a.target.host);});
  var htmlSuspiciousCalls=0;
  // A link labeled as an authentication entry point on a different sender domain.
  htmlLinks.forEach(function(a) {
    if (!teaching && senderDomain && !sameDomain(a.target.host) &&
      /^(?:se connecter|connexion|ouvrir (?:mon|votre) compte|acc[eé]der au compte|confirmer mon compte|valider mon compte)$/i.test(a.label)) {
      htmlSuspiciousCalls++;
    }
  });
  if (htmlSuspiciousCalls && !(signals.some(function(s){return s.id==='html-cta-external-login';})))
    signal('html-cta-external-login', 30, 'Bouton de connexion HTML menant vers un domaine différent de celui de l’expéditeur');
  // Detect the label of a real URL that points to a different URL host.
  var mismatch=htmlLinks.some(function(a){
    var display=urlInfo(a.label);
    return display && display.host !== a.target.host;
  });
  if (mismatch && !signals.some(function(s){return s.id==='html-visible-destination-mismatch';}) && !reasons.some(function(r){return /Lien HTML trompeur/i.test(r);}) && !teaching)
    signal('html-visible-host-mismatch', 30, 'Adresse affichée et destination du lien HTML différentes');
  // Metadata-only HTML forms: form action is never posted.
  var formRe=/<form\b([^>]*)>/gi;
  var externalForms=0;
  while((match=formRe.exec(html))!==null && externalForms<15){
    var action=urlInfo(getAttr(match[1],'action'));
    if(action && senderDomain && !sameDomain(action.host)) externalForms++;
  }
  if (externalForms && !teaching && /(?:mot de passe|identifiant|connexion|code|authentification)/i.test(html+' '+text))
    signal('html-external-form', 30, 'Formulaire HTML pointant vers un domaine différent de celui de l’expéditeur');
  // Query parameters can expose a *declared* redirect; do not follow or resolve URLs.
  var redirectCandidates=[];
  htmlLinks.forEach(function(a) {
    var link=a.target.url;
    var param=(link.match(/[?&](?:redirect_uri|redirect|url|target|next|continue)=([^&#]{1,1500})/i)||[])[1];
    if (!param) return;
    try {
      var decoded=decodeURIComponent(param.replace(/\+/g,'%20'));
      var dest=urlInfo(decoded);
      if(dest && dest.host!==a.target.host) redirectCandidates.push(dest.host);
    } catch(e) { /* malformed encoding is not evidence of risk */ }
  });
  if (redirectCandidates.length && !teaching && /(?:connexion|connectez|mot de passe|authentification|v[eé]rification|confirmer)/i.test(text))
    signal('html-declared-redirect', 12, 'Lien avec redirection déclarée vers un autre domaine (redirection réelle non vérifiée)');

  var attachments=Array.isArray(evidence.attachments)?evidence.attachments:[];
  var events=Array.isArray(evidence.calendar)?evidence.calendar:[];
  var coverageWarnings=[];
  var detailCodes=[];
  function limit(code, message) {if(detailCodes.indexOf(code)<0){detailCodes.push(code);coverageWarnings.push(message);}}
  if(attachments.some(function(a){return a.decoded!==true;})) limit('ATTACHMENT_UNINSPECTED','Au moins une pièce jointe n’a pas été inspectée.');
  if(attachments.some(function(a){return /^image\//i.test(String(a.mime||''));})) limit('IMAGE_UNINSPECTED','Le contenu des images jointes n’a pas été analysé.');
  if(attachments.some(function(a){return /\.(?:docm|xlsm|pptm|js|vbs|hta|exe|scr|lnk|iso)$/i.test(String(a.name||''));})) limit('ACTIVE_FILE_METADATA','Extension de fichier potentiellement active ; contenu non inspecté.');
  if(/<img\b/i.test(html)) limit('HTML_IMAGE_UNINSPECTED','Les images intégrées au HTML ne sont pas inspectées.');
  if(/\bqr[ -]?code\b/i.test(text) || attachments.some(function(a){return /qr/i.test(String(a.name||''));})) limit('QR_NOT_DECODED','Le QR code éventuellement présent n’est pas décodé.');
  if(events.some(function(e){return e.urlExtracted!==true;})) limit('CALENDAR_NOT_INSPECTED','Une invitation calendrier peut contenir des liens non inspectés.');
  if(/\b(?:pi[eè]ce jointe|document joint|fichier joint)\b/i.test(text) && !attachments.length)
    limit('ATTACHMENT_METADATA_MISSING','Une pièce jointe est mentionnée mais aucune métadonnée n’a été fournie.');
  // An empty evidence object does NOT prove there are no attachments.
  var metadataComplete=evidence.metadataComplete===true;
  if(!metadataComplete) limit('METADATA_NOT_VERIFIED','Les métadonnées des pièces jointes et invitations ne sont pas garanties complètes.');
  if(html && /<a\b/i.test(html) && !htmlLinks.length)
    limit('LINKS_NOT_PARSED','Certains liens HTML n’ont pas été reconnus par le parseur limité.');
  if(htmlLinks.length>=150) limit('LINK_COUNT_LIMIT','Le nombre de liens dépasse la limite d’analyse.');
  if(html.length>=150000) limit('HTML_TRUNCATED','Le HTML dépasse la limite de taille et a été tronqué.');

  result.score=Math.max(0,Math.min(100,Number(result.score||0)+delta));
  result.level=result.score>=60?'RISQUE ÉLEVÉ':result.score>=30?'À VÉRIFIER':'PEU DE SIGNAUX DÉTECTÉS';
  result.advancedSignals=signals;
  result.reasons=reasons;
  result.coverageDetails={
    status:coverageWarnings.length?'PARTIELLE':'LIMITEE_AU_PERIMETRE',
    warnings:coverageWarnings, codes:detailCodes,
    examined:['Objet et texte fourni', 'Liens HTML absolus accessibles (sans navigation)', 'Métadonnées déclarées'],
    notExamined:['Destination finale des redirections','Réputation et comportement des sites','Contenu des QR codes','Images et pièces jointes','Scripts et macros'],
    htmlLinksExtracted:htmlLinks.length,
    externalHtmlLinks:external.length,
    note:'Statut de périmètre, pas une certification de sécurité. Aucun lien visité, aucun fichier ouvert.'
  };
  result.coverage=result.coverageDetails.status==='PARTIELLE'?'PARTIELLE':'TEXTE ET LIENS UNIQUEMENT';
  result.engineVersion='0.9.6-test';
  return result;
}


// === MODULE INTEGRE : DetectionV097.gs ===
/** MailShield IA v0.9.7 — TEST UNIQUEMENT.
 * Corrige un faux positif issu d'une citation préventive ; couverture séparée.
 * Aucun accès Gmail, aucun lien ouvert, aucune pièce jointe inspectée.
 * Prérequis : Code.gs, DetectionV094.gs, CouvertureV095.gs,
 * DetectionV095.gs, DetectionV096.gs.
 */

function analyzeEmailV097Original(mail, evidence) {
  mail = mail || {};
  var base = analyzeEmailV096(mail, evidence || {});
  var subject = String(mail.subject || '');
  var body = String(mail.body || '');
  var text = subject + '\n' + body;
  // Une formation identifiée ET une interdiction explicite ne constituent
  // pas une demande de transmission de données sensibles.
  var instructionalContext = /(?:sensibilisation|formation|atelier|simulation de phishing|exercice fictif)/i.test(subject) &&
    /(?:exemple p[eé]dagogique|simulation|exercice fictif|exemple de fraude)/i.test(body) &&
    /\bne\s+(?:transmettez|communiquez|partagez|saisissez|renseignez|donnez)\s+(?:jamais|pas)\b/i.test(body);
  // Une demande active annule impérativement l'exemption pédagogique.
  var activeRequest = /(?:^|[.!?\n]\s*)(?:veuillez\s+|merci de\s+|vous devez\s+)?(?:envoyez|transmettez|communiquez|partagez|saisissez|renseignez|donnez)\b[^.!?\n]{0,100}(?:mot de passe|identifiant|code\s+(?:sms|de v[eé]rification)|num[eé]ro de carte)/im.test(body);
  var negatedCredentialSignal = instructionalContext && !activeRequest;
  if (negatedCredentialSignal) {
    var signals = (base.advancedSignals || []).slice();
    var suppressed = signals.filter(function(x) {return x.id === 'credential-external-link';});
    if (suppressed.length) {
      var total = suppressed.reduce(function(sum,x){return sum + Number(x.points||0);},0);
      base.score = Math.max(0, Number(base.score||0) - total);
      base.advancedSignals = signals.filter(function(x){return x.id !== 'credential-external-link';});
      base.reasons = (base.reasons || []).filter(function(x){return !/Demande explicite d’informations sensibles avec lien vers un domaine distinct/i.test(String(x));});
      base.reasons.push('Contexte pédagogique avec interdiction explicite de transmettre des identifiants : signal de demande active écarté.');
      base.level = base.score >= 60 ? 'RISQUE ÉLEVÉ' : base.score >= 30 ? 'À VÉRIFIER' : 'PEU DE SIGNAUX DÉTECTÉS';
    }
  }
  // Un indicateur de couverture n'est jamais une preuve de sûreté.
  base.coverageDetails = base.coverageDetails || {status:'PARTIELLE',warnings:['Couverture non établie.']};
  base.coverageDetails.note = 'Analyse du périmètre fourni uniquement : images, QR codes, pièces jointes et destinations finales non inspectés.';
  base.engineVersion = '0.9.7-test';
  return base;
}




// === Correctif cible MailShield IA : demandes de compte + intermediaires de lien ===
// Analyse locale uniquement; aucun lien suivi ni reputations web devinees.
const mailShieldOriginalV097 = analyzeEmailV097Original;
function analyzeEmailV097(mail, evidence) {
  var result = mailShieldOriginalV097(mail, evidence);
  var subject = String(mail && mail.subject || '').slice(0,3000);
  var body = String(mail && mail.body || '').slice(0,100000);
  var html = String(mail && mail.html || '').slice(0,120000);
  var text = subject + '\n' + body + '\n' + html.replace(/<[^>]*>/g,' ');
  // Emails de sensibilisation/citation non assimilables a une demande active.
  var educational = /(?:exercice fictif|simulation de phishing|formation (?:sur|a la) (?:cybersecurite|phishing)|exemple pedagogique|ne cliquez pas|do not click|never click|ignore suspicious links)/i.test(text);
  var updateRequest = /(?:important\s+(?:account\s+)?update\s+request|important\s+verification\s+request|action\s+required|mise\s+[aà]\s+jour\s+importante|demande\s+de\s+mise\s+[aà]\s+jour)/i.test(text);
  var accountCheck = /(?:v[eé]rif(?:iez|ication)\s+(?:(?:de|du|votre)\s+)?(?:compte|account)|(?:verify|verification|confirm|validate)\s+(?:your\s+)?(?:account|login|identity)|account\s+verification|v[eé]rification\s+de\s+votre\s+compte)/i.test(text);
  // MIME text/plain may contain visible URLs; href extraction supports HTML-only emails.
  var urls = (body.match(/https?:\/\/[^\s<>"']+/gi) || []).slice(0,80);
  var linkRe=/<a\b[^>]*?\bhref\s*=\s*(?:"([^"<>]+)"|'([^'<>]+)'|([^\s>]+))/gi,match;
  while((match=linkRe.exec(html))!==null && urls.length<120)urls.push(String(match[1]||match[2]||match[3]||'').replace(/&amp;/gi,'&'));
  var hostNames = [];
  var intermediary = false;
  urls.forEach(function(raw){
    try {
      var url = new URL(String(raw).replace(/[\s.,;)>]+$/g,''));
      if(url.protocol!=='https:' && url.protocol!=='http:') return;
      var host=url.hostname.toLowerCase();
      hostNames.push(host);
      // /share.google is a redirection-like route; its final destination is NOT inspected.
      if((host==='www.google.com'||host==='google.com') && /^\/share\.google(?:\/|$)/i.test(url.pathname))intermediary=true;
    } catch (_) {}
  });
  // Require a suspicious COMBINATION: no stand-alone penalty for AppSheet or Google links.
  var signals=(result.advancedSignals||[]).slice();
  var reasons=(result.reasons||[]).slice();
  var increment=0;
  function add(id,points,reason){
    if(signals.some(function(s){return s.id===id;}))return;
    signals.push({id:id,points:points,reason:reason});
    reasons.push('+'+points+' : '+reason);
    increment+=points;
  }
  if(!educational && accountCheck && urls.length && updateRequest)
    add('account-update-verification-link',32,'Demande importante de verification/mise a jour de compte associee a un lien : verifier independamment');
  if(!educational && accountCheck && urls.length && !updateRequest)
    add('account-verification-link',16,'Demande de verification de compte accompagnee d un lien : prudence');
  if(!educational && intermediary && accountCheck)
    add('account-google-intermediate-link',16,'Lien intermediaire Google dans une demande de verification : destination finale non inspectee');
  result.score=Math.min(100,Math.max(0,Number(result.score||0)+increment));
  result.level=result.score>=60?'RISQUE ÉLEVÉ':result.score>=30?'À VÉRIFIER':'PEU DE SIGNAUX DÉTECTÉS';
  result.advancedSignals=signals;
  result.reasons=reasons;
  result.engineVersion='0.9.7-contextual-fix-1';
  return result;
}


// === Correctif unifie : fraude au cadeau + usurpation contextuelle + spam distinct ===
// Le score est un indice heuristique de phishing/escroquerie, jamais un verdict.
const mailShieldContextualV097 = analyzeEmailV097;
function analyzeEmailV097Unified(mail, evidence) {
  var result=mailShieldContextualV097(mail,evidence);
  mail=mail||{};evidence=evidence||{};
  var subject=String(mail.subject||'').slice(0,3000);
  var body=String(mail.body||'').slice(0,100000);
  var html=String(mail.html||'').slice(0,120000);
  // Retirer le balisage et les zones non textuelles, sans evaluation HTML ni acces reseau.
  var htmlText=html.replace(/<!--[\s\S]*?-->/g,' ')
    .replace(/<(?:script|style|svg|iframe|object)\b[^>]*>[\s\S]*?<\/\s*(?:script|style|svg|iframe|object)\s*>/gi,' ')
    .replace(/<[^>]*>/g,' ').replace(/&(?:nbsp|amp|lt|gt|quot|#39);/gi,' ');
  var combined=(subject+'\n'+body+'\n'+htmlText).toLowerCase();
  var from=String(mail.from||'');
  var sender=((from.match(/([\w.+%-]+@[\w.-]+)/)||[])[1]||'').toLowerCase();
  var domain=sender.split('@').pop()||'';
  var display=from.replace(/<[^<>]*>/g,'').replace(/[\w.+%-]+@[\w.-]+/g,'').trim().toLowerCase();
  var labels=Array.isArray(evidence.labelIds)?evidence.labelIds:[];
  result.gmailSpam=labels.some(function(l){return String(l).toUpperCase()==='SPAM';});
  var signals=(result.advancedSignals||[]).slice();var reasons=(result.reasons||[]).slice();var extra=0;
  function add(id,points,reason){
    if(signals.some(function(s){return s.id===id;}))return;
    signals.push({id:id,points:points,reason:reason});reasons.push('+'+points+' : '+reason);extra+=points;
  }
  var education=/(?:simulation de phishing|exercice fictif|formation de sensibilisation|exemple pedagogique|phishing simulation|security awareness training)/i.test(subject+' '+body);
  // Le nom de la marque seul ne suffit jamais. Il faut un domaine divergent ET une sollicitation concrete.
  var brands=[
    {name:'VINCI',rx:/\bvinci\b/i,domains:['vinci.com','vinci-autoroutes.com']},
    {name:'La Poste',rx:/\bla poste\b|\bcolissimo\b/i,domains:['laposte.fr','colissimo.fr']},
    {name:'Amazon',rx:/\bamazon\b/i,domains:['amazon.com','amazon.fr']},
    {name:'PayPal',rx:/\bpaypal\b/i,domains:['paypal.com']},
    {name:'Carrefour',rx:/\bcarrefour\b/i,domains:['carrefour.fr','carrefour.com']}
  ];
  var gift=/(?:f[eé]licitations|congratulations|vous avez (?:gagn[eé]|remport[eé])|you(?:'|’)ve won|gagnant|winner|r[eé]cup[eé]re[rz]?|r[eé]clame[rz]?|claim|demandez votre cadeau|free gift|cadeau gratuit)/i.test(combined);
  var item=/(?:cadeau|glaci[eè]re|gift|prize|lot|r[eé]compense|reward|bon d'achat|carte cadeau)/i.test(combined);
  var invite=/(?:cliquez|click|demandez|r[eé]clamez|r[eé]cup[eé]rez|claim|obtenir|receive|acceptez)/i.test(combined);
  var linkEvidence=/(?:https?:\/\/|<a\b|\bwww\.)/i.test(body+' '+html) || Number(result.linkCount||0)>0;
  var claimsBrand=brands.filter(function(b){return b.rx.test(display+' '+subject);});
  var mismatch=claimsBrand.some(function(b){return domain && !b.domains.some(function(s){return domain===s||domain.endsWith('.'+s);});});
  if(!education && mismatch && (gift||invite) && item && linkEvidence)
    add('brand-gift-domain-conflict',34,'Cadeau ou recompense revendique par une marque avec domaine expéditeur non concordant (verification necessaire)');
  if(!education && gift && item && invite && linkEvidence && !mismatch)
    add('gift-action-link',13,'Promesse de cadeau associee a une action et a un lien : verifier la campagne independamment');
  // Domaine repete : signal faible UNIQUEMENT couple a un autre indice; ne pas penaliser seul.
  var segments=domain.split('.');var repeated=segments.length>=4 && segments[0].length>=5 && segments[0]===segments[1];
  if(!education && repeated && (mismatch||gift) && linkEvidence)
    add('repeated-domain-context',11,'Sous-domaines repetitifs dans une sollicitation : verification conseillée');
  // Sollicitation de rencontre explicite + liens : indice d'indesirable, pas preuve de phishing.
  var adultLure=/(?:\bmilfs?\b|\bbig boobs\b|rencontres? (?:chaudes?|secr[eè]tes?)|adult dating|singles? near you|vous attendent)/i.test(combined+' '+display);
  if(!education && adultLure && linkEvidence && (result.gmailSpam || /(?:rencontre|dating|milf|boobs)/i.test(display)))
    add('adult-solicitation-link',24,'Sollicitation de rencontre non sollicitee avec liens : prudence, destinations non verifiees');
  result.score=Math.min(100,Math.max(0,Number(result.score||0)+extra));
  result.level=result.score>=60?'RISQUE ÉLEVÉ':result.score>=30?'À VÉRIFIER':'PEU DE SIGNAUX DÉTECTÉS';
  result.reasons=reasons;result.advancedSignals=signals;result.engineVersion='0.9.7-unified-fix';
  return result;
}
analyzeEmailV097 = analyzeEmailV097Unified;
