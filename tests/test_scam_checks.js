'use strict';
// Tests du vérificateur. ATTENTION : exemples écrits à la main d'après des modes opératoires connus,
// ce ne sont PAS de vrais messages. Ils prouvent que les règles font ce qu'on attend,
// pas le taux réel de fausses alertes.
const assert = require('assert');
const S = require('../scam-checks.js');
let pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); pass++; } catch (e) { fail++; console.log('ÉCHEC', name, '→', e.message); }
}
const lvl = (r) => r.level;

// ---------- Liens ----------
const badUrls = [
  'https://ameli-renouvellement.info/fr',
  'http://antai-gouv-paiement.com',
  'https://impots-gouv.remboursement-dossier.top/login',
  'colissimo-suivi-colis.com/track',
  'https://www.paypal.com@evil.example/login',
  'http://192.168.10.4/banque',
  'https://secure-credit-agricole.fr-connexion.site/',
  'https://mabanque-bnpparibas-securite.com',
  'https://suivi-chronopost-livraison.xyz',
  'https://gouv-fr-amendes.org/payer',
  'https://example.org/MaJ.apk'
];
badUrls.forEach(u => check('lien dangereux ' + u, () => assert.strictEqual(lvl(S.analyzeUrl(u)), 'danger', JSON.stringify(S.analyzeUrl(u).signals))));

const prudentUrls = ['https://bit.ly/3xYzAb', 'https://xn--pypal-4ve.com'];
prudentUrls.forEach(u => check('lien prudence ' + u, () => assert.strictEqual(lvl(S.analyzeUrl(u)), 'prudence')));

const goodUrls = [
  'https://www.ameli.fr/assure/remboursements',
  'https://www.impots.gouv.fr/accueil',
  'https://www.antai.gouv.fr',
  'https://www.laposte.fr/outils/suivre-vos-envois',
  'https://mabanque.bnpparibas/fr/connexion',
  'https://www.credit-agricole.fr',
  'https://www.leboncoin.fr/annonce/123',
  'https://fr.wikipedia.org/wiki/Hame%C3%A7onnage',
  'https://www.cafe-du-port.fr',
  'https://www.orange-mecanique-garage.fr',
  'https://www.restaurants-lyon.fr',
  'https://boutique.apple.com/fr'
];
goodUrls.forEach(u => check('lien sans alerte ' + u, () => assert.notStrictEqual(lvl(S.analyzeUrl(u)), 'danger', JSON.stringify(S.analyzeUrl(u).signals))));
check('domaine officiel reconnu', () => assert.ok(S.analyzeUrl('https://www.ameli.fr').official));
check('adresse invalide', () => assert.strictEqual(S.analyzeUrl('bonjour').ok, false));

// ---------- Messages ----------
const badMsgs = [
  'Ameli: votre carte vitale expire. Mettez a jour vos informations: https://ameli-renouvellement.info/fr',
  'Colis en attente: frais de livraison de 1,99 EUR a regler sous 24h https://bit.ly/3xYz',
  "Bonjour maman, j'ai cassé mon téléphone, c'est mon nouveau numéro. Tu peux m'envoyer un virement urgent ?",
  'ANTAI: avis de contravention impayé, réglez 35€ avant majoration sur antai-gouv-paiement.com',
  'Votre CPF : vos droits à la formation expirent ce soir, utilisez-les sur cpf-droits.fr',
  'Opération suspecte de 980€ sur votre compte. Si vous n\'êtes pas à l\'origine, appelez le 01 23 45 67 89',
  'Bonjour, votre conseiller va vous appeler, merci de lui communiquer le code reçu par SMS.',
  'Impots.gouv : vous avez droit à un remboursement de 312€. Complétez le formulaire : impots-remboursement.fr'
];
badMsgs.forEach(m => check('message suspect: ' + m.slice(0, 40), () => assert.notStrictEqual(lvl(S.analyzeMessage(m)), 'aucun', JSON.stringify(S.analyzeMessage(m)))));
['Bonjour maman, j\'ai cassé mon téléphone, c\'est mon nouveau numéro. Tu peux m\'envoyer un virement urgent ?',
 'Bonjour, votre conseiller va vous appeler, merci de lui communiquer le code reçu par SMS.',
 'ANTAI: avis de contravention impayé, réglez 35€ avant majoration sur antai-gouv-paiement.com']
  .forEach(m => check('message danger: ' + m.slice(0, 40), () => assert.strictEqual(lvl(S.analyzeMessage(m)), 'danger')));

const goodMsgs = [
  'Salut, on se voit demain à 18h ? Bises',
  'Votre code de connexion est 482913. Ne le communiquez à personne.',
  'Votre colis La Poste sera livré demain. Suivi : https://www.laposte.fr/outils/suivre-vos-envois?code=6A123',
  'Rappel : rendez-vous chez le Dr Martin mardi 10h. Pour annuler, appelez le cabinet.',
  'Maman, je rentre tard ce soir, garde-moi une assiette !',
  'Votre facture Orange de novembre est disponible dans votre espace client sur orange.fr',
  'Votre remboursement Ameli de 25,00 € a été effectué. Consultez le détail sur ameli.fr'
];
goodMsgs.forEach(m => check('message sans alerte: ' + m.slice(0, 40), () => assert.notStrictEqual(lvl(S.analyzeMessage(m)), 'danger', JSON.stringify(S.analyzeMessage(m)))));
check('message vide', () => assert.strictEqual(S.analyzeMessage('  ').ok, false));

// ---------- Appels ----------
check('appel : valider une opération = danger', () => assert.strictEqual(lvl(S.analyzeCall({ validate: true })), 'danger'));
check('appel : coursier = danger', () => assert.strictEqual(lvl(S.analyzeCall({ courier: true })), 'danger'));
check('appel : pression seule = prudence', () => assert.strictEqual(lvl(S.analyzeCall({ pressure: true })), 'prudence'));
check('appel : pression + autorité = danger', () => assert.strictEqual(lvl(S.analyzeCall({ pressure: true, authority: true })), 'danger'));
check('appel : numéro affiché ne rassure pas', () => assert.ok(/falsifi/.test(S.analyzeCall({ shownNumber: true }).note)));
check('appel : rien coché', () => assert.strictEqual(lvl(S.analyzeCall({})), 'aucun'));

// ---------- Actions ----------
check('actions appel danger : raccrocher', () => assert.ok(S.actionsFor(S.analyzeCall({ code: true }))[0].startsWith('Raccrochez')));
check('actions SMS : 33700', () => assert.ok(S.actionsFor(S.analyzeMessage(badMsgs[1])).some(a => /33700/.test(a))));
check('pas d\'action alarmante si aucun signal', () => assert.strictEqual(S.actionsFor(S.analyzeMessage(goodMsgs[0])).length, 0));
check('jamais le mot « sûr » dans un verdict', () => {
  [...goodMsgs.map(S.analyzeMessage), ...goodUrls.map(S.analyzeUrl)].forEach(r => assert.ok(!/\bs[uû]r\b/i.test(r.label)));
});


// ---------- Conseils précis (retour du test du 2 décembre) ----------
check('conseil colis précis', () => assert.ok(S.actionsFor(S.analyzeMessage(badMsgs[1])).some(a => /numéro de suivi/.test(a))));
check('conseil amende : antai.gouv.fr', () => assert.ok(S.actionsFor(S.analyzeMessage(badMsgs[3])).some(a => /antai\.gouv\.fr/.test(a))));
check('conseil lien imité : site officiel', () => assert.ok(S.actionsFor(S.analyzeUrl('https://ameli-renouvellement.info')).some(a => /ameli\.fr/.test(a))));
check('conseil appel autorité', () => assert.ok(S.actionsFor(S.analyzeCall({ authority: true, pressure: true })).some(a => /Banque de France/.test(a))));
check('pas de doublons dans les conseils', () => { const x = S.actionsFor(S.analyzeCall({ invest: true, payment: true, code: true })); assert.strictEqual(new Set(x).size, x.length); });

check('placement : promesse = suspect', () => assert.notStrictEqual(S.analyzeMessage('Placement crypto garanti : 8 % par mois, places limitées, contactez-moi sur WhatsApp').level, 'aucun'));
check('placement : simple sujet = pas danger', () => assert.notStrictEqual(S.analyzeMessage('Le marché des ETF passe sur la blockchain : notre analyse du trading et de la crypto cette semaine.').level, 'danger'));

// ---------- Listes mises à jour ----------
check('liste : site signalé = danger', () => { S.applyRules({ blockedDomains: ['arnaque-signalee.example'], date: '2026-12-04' }); const r = S.analyzeUrl('https://www.arnaque-signalee.example/x'); assert.strictEqual(r.level, 'danger'); assert.ok(r.signals.some(s => s.id === 'known-scam')); });
check('liste : ne peut pas bloquer un site officiel', () => { S.applyRules({ blockedDomains: ['ameli.fr'] }); assert.strictEqual(S.analyzeUrl('https://www.ameli.fr').level, 'aucun'); });
check('liste : formule signalée', () => { S.applyRules({ phrases: [{ text: 'Votre dossier N°A12 est en attente', why: 'x' }] }); assert.ok(S.analyzeMessage('Bonjour, votre dossier n°a12 est en attente.').signals.some(s => s.id === 'list-phrase')); });
check('liste : données invalides ignorées', () => { assert.strictEqual(S.applyRules({ blockedDomains: ['', 'a', '<script>', 12], phrases: [{ text: 'abc' }, 5] }), 0); });
check('liste : vide = comportement normal', () => { S.applyRules(null); assert.strictEqual(S.analyzeUrl('https://www.arnaque-signalee.example').level, 'aucun'); });
check('liste publiée : format valide', () => { const d = require('../regles.json'); assert.strictEqual(d.format, 'mailshield-regles-1'); assert.ok(S.applyRules(d) >= 1); S.applyRules(null); });
// ---------- Faux négatif réel du 11/12 (mail « Doctolib® » dans le Spam) ----------
check('nom au hasard repéré', () => ['yjwkqdcgqpu', 'uwpztysoh', 'xkqzrtwp'].forEach(w => assert.ok(S._internals.looksRandom(w), w)));
check('noms normaux pas pris pour du hasard', () => ['jeanschmidt', 'schmidt', 'netflix', 'nepasrepondre', 'msonlineservicesteam', 'labanquepostale', 'notifications', 'mondialrelay', 'showroomprive'].forEach(w => assert.ok(!S._internals.looksRandom(w), w)));
check('domaine au hasard : indice, pas danger à lui seul', () => { const r = S.analyzeUrl('https://uwpztysoh.nedomzep.baidetsrseta.me/'); assert.ok(r.signals.some(s => s.id === 'random-name')); assert.notStrictEqual(r.level, 'danger'); });
check('stockage en ligne gratuit signalé', () => { const r = S.analyzeUrl('https://storage.googleapis.com/xbq1/index.html'); assert.ok(r.signals.some(s => s.id === 'free-hosting')); });
check('vrai site Google pas pris pour un stockage', () => assert.ok(!S.analyzeUrl('https://www.google.com/').signals.some(s => s.id === 'free-hosting')));
check('Doctolib : imitation repérée, site officiel reconnu', () => { assert.ok(S.analyzeUrl('https://doctolib-rdv.top/').signals.some(s => s.id === 'brand-imitation')); assert.strictEqual(S.analyzeUrl('https://www.doctolib.fr/').level, 'aucun'); });
// ---------- Export Spam de l'utilisateur (11/12) ----------
check('données bancaires : simple mention d’un IBAN = pas une demande', () => assert.ok(!S.analyzeMessage('Ouvrez un compte avec IBAN français et carte bancaire gratuite.').signals.some(s => s.id === 'card-data')));
check('données bancaires : demande repérée', () => ['Merci de confirmer votre numéro de carte et le cryptogramme.', 'Envoyez-nous votre RIB pour le remboursement.', 'Mettez à jour vos coordonnées bancaires ici.', 'Indiquez votre IBAN.'].forEach(t => assert.ok(S.analyzeMessage(t).signals.some(s => s.id === 'card-data'), t)));
// ---------- Contournements (audit sécurité 11/12) ----------
check('traits d’union invisibles : formule toujours reconnue + texte truqué', () => { const r = S.analyzeMessage('Votre co­lis est en att­e­nte, ré­glez les frais de livraison de 1,99 € sous 24h'); assert.ok(r.signals.some(s => s.id === 'parcel')); assert.ok(r.signals.some(s => s.id === 'tampered')); assert.strictEqual(r.level, 'danger'); });
check('espaces de largeur nulle', () => assert.ok(S.analyzeMessage('Votre c​o‌l​i‌s est bloqué, payez les frais de livraison').signals.some(s => s.id === 'parcel')));
check('lettres cyrilliques sosies', () => { const r = S.analyzeMessage('Votre соlis est bloqué, payez les frais de livraison'); assert.ok(r.signals.some(s => s.id === 'parcel')); assert.ok(r.signals.some(s => s.id === 'tampered')); });
check('lettres pleine chasse', () => assert.ok(S.analyzeMessage('Votre ｃｏｌｉｓ est en attente').signals.some(s => s.id === 'parcel')));
check('texte normal pas « truqué »', () => assert.ok(!S.analyzeMessage('Bonjour, voici le compte rendu de la réunion d’hier.').signals.some(s => s.id === 'tampered')));
check('liste : un site officiel ou de l’État ne peut pas être bloqué', () => { S.applyRules({ blockedDomains: ['impots.gouv.fr', 'service-public.fr', 'paypal.com', 'gouv.fr', 'vrai-faux.example'] }); assert.strictEqual(S.rulesInfo().count, 1); assert.strictEqual(S.analyzeUrl('https://www.service-public.fr').level, 'aucun'); S.applyRules(null); });
check('liste : texte libre venu du réseau jamais affiché', () => { S.applyRules({ phrases: [{ text: 'formule de test liste', why: 'Appelez le support au 09 00 00 00 00' }] }); const r = S.analyzeMessage('voici la formule de test liste'); assert.ok(!/09 00/.test(JSON.stringify(r))); S.applyRules(null); });
// ---------- Signature des listes (clé jetable créée en mémoire pour le test, jamais écrite) ----------
const fs = require('fs'), path = require('path');
check('aucune clé privée dans le dépôt', () => {
  const racine = path.resolve(__dirname, '..'), trouves = [];
  (function walk(d) {
    for (const n of fs.readdirSync(d, { withFileTypes: true })) {
      if (n.name === '.git' || n.name === 'node_modules') continue;
      const f = path.join(d, n.name);
      if (n.isDirectory()) { walk(f); continue; }
      if (/\.(jwk|pem|key)$/i.test(n.name)) { trouves.push(f); continue; }
      if (fs.statSync(f).size > 2e6) continue;
      const t = fs.readFileSync(f, 'utf8');
      if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(t) || /"d"\s*:\s*"[A-Za-z0-9_-]{40,}"/.test(t)) trouves.push(f);
    }
  })(racine);
  assert.deepStrictEqual(trouves, []);
});
async function signatureTests() {
  const { subtle } = require('crypto').webcrypto;
  const paire = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pub = await subtle.exportKey('jwk', paire.publicKey);
  const autre = await subtle.exportKey('jwk', (await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])).publicKey);
  const signe = async (d) => { const c = Object.assign({}, d); delete c.signature; const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, paire.privateKey, new TextEncoder().encode(S.canonicalRules(c))); c.signature = Buffer.from(sig).toString('base64'); return c; };
  const base = { format: 'mailshield-regles-1', version: 5, date: '2026-12-11', blockedDomains: ['arnaque-test.example'], phrases: [{ text: 'ms test formule', motif: 'test' }] };
  const ok = await signe(base);
  const res = {
    'liste bien signée acceptée': await S.verifyRules(ok, 4, pub) === true,
    'liste non signée refusée': await S.verifyRules(base, 4, pub) === false,
    'liste modifiée après signature refusée': await S.verifyRules(Object.assign({}, ok, { blockedDomains: ['impots.gouv.fr.example'] }), 4, pub) === false,
    'liste signée par une autre clé refusée': await S.verifyRules(ok, 4, autre) === false,
    'version égale ou plus ancienne refusée': await S.verifyRules(ok, 5, pub) === false,
    'ordre des clés sans effet': await S.verifyRules(JSON.parse(JSON.stringify({ phrases: ok.phrases, signature: ok.signature, blockedDomains: ok.blockedDomains, date: ok.date, version: 5, format: ok.format })), 4, pub) === true,
    'sans clé publique configurée : liste refusée': await S.verifyRules(ok, 4) === false,
    'signature illisible refusée': await S.verifyRules(Object.assign({}, ok, { signature: 'abc' }), 4, pub) === false
  };
  for (const [n, v] of Object.entries(res)) check(n, () => assert.ok(v));
}
check('clé publique de signature : point valide, sans partie privée', () => { const k = S._internals.RULES_PUBLIC_KEY; assert.ok(k && k.kty === 'EC' && k.crv === 'P-256' && !k.d); });
async function cleValide() { const { subtle } = require('crypto').webcrypto; const k = S._internals.RULES_PUBLIC_KEY; await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: k.x, y: k.y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']); }
cleValide().catch(e => check('clé publique importable', () => { throw e; })).then(() => signatureTests()).catch(e => check('tests de signature', () => { throw e; })).then(() => {
  console.log(`${pass} réussis, ${fail} échoués`);
  process.exit(fail ? 1 : 0);
});
