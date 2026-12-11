'use strict';
// Tests de l'analyse d'un mail (exemples écrits à la main, pas de vrais mails).
const fs = require('fs'), vm = require('vm'), assert = require('assert'), path = require('path');
const ctx = vm.createContext({ URL, console });
for (const f of ['engine.js', 'scam-checks.js', 'analyse.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), ctx);
const A = ctx.MSAnalyse;
let pass = 0, fail = 0;
const check = (n, fn) => { try { fn(); pass++; } catch (e) { fail++; console.log('ÉCHEC', n, '→', e.message); } };

const fake = A.analyzeMail({ fromName: 'Assurance Maladie', fromEmail: 'service@ameli-rembours.com', subject: 'Remboursement en attente',
  text: 'Vous avez droit à un remboursement de 312,40 €. Mettez à jour vos informations sous 48h. Munissez-vous de votre numéro de carte.',
  html: '<a href="https://ameli-secure-info.top/r">https://www.ameli.fr/remboursement</a>',
  links: [{ href: 'https://ameli-secure-info.top/r', text: 'https://www.ameli.fr/remboursement' }] });
check('faux ameli = danger', () => assert.strictEqual(fake.level, 'danger'));
check('faux ameli : trois familles touchées', () => assert.ok(fake.parts.expediteur >= 25 && fake.parts.liens >= 50 && fake.parts.contenu >= 25, JSON.stringify(fake.parts)));
check('lien trompeur expliqué', () => assert.ok(fake.linkVerdicts['https://ameli-secure-info.top/r'].reasons[0].includes('ameli-secure-info.top')));
check('conseils mail (pas 33700)', () => assert.ok(fake.actions.some(a => /signal-spam/.test(a)) && !fake.actions.some(a => /33700/.test(a))));

const gmailPerso = A.analyzeMail({ fromName: 'La Banque Postale', fromEmail: 'labanquepostale.securite@gmail.com', subject: 'Alerte', text: 'Votre compte est bloqué, contactez-nous.' , links: [] });
check('banque depuis gmail = danger', () => assert.strictEqual(gmailPerso.level, 'danger'));

const legit = [
  { fromName: 'Assurance Maladie', fromEmail: 'ne-pas-repondre@ameli.fr', subject: 'Nouveau message', text: 'Un nouveau document est disponible dans votre compte ameli.', links: [{ href: 'https://assure.ameli.fr/', text: 'Se connecter' }] },
  { fromName: 'Alice Martin', fromEmail: 'alice.martin@gmail.com', subject: 'Photos du week-end', text: 'Coucou, voici les photos ! Bises', links: [{ href: 'https://photos.google.com/share/abc', text: 'Voir l\'album' }] },
  { fromName: 'Leboncoin', fromEmail: 'noreply@leboncoin.fr', subject: 'Votre annonce est en ligne', text: 'Votre annonce a été publiée.', links: [{ href: 'https://www.leboncoin.fr/mes-annonces', text: 'Voir mes annonces' }] },
  { fromName: 'Café du Port', fromEmail: 'contact@cafe-du-port.fr', subject: 'Menu de la semaine', text: 'Découvrez notre menu.', links: [{ href: 'https://www.cafe-du-port.fr/menu', text: 'Menu' }] },
  { fromName: 'Orange', fromEmail: 'facture@orange.fr', subject: 'Votre facture est disponible', text: 'Votre facture de novembre est disponible dans votre espace client.', links: [{ href: 'https://espace-client.orange.fr/facture', text: 'Voir ma facture' }] },
];
legit.forEach((m, i) => { const r = A.analyzeMail(m); check('légitime ' + i + ' pas danger', () => assert.notStrictEqual(r.level, 'danger', JSON.stringify(r.reasons))); });
check('légitime : aucun lien signalé', () => { const r = A.analyzeMail(legit[0]); assert.strictEqual(r.linkVerdicts['https://assure.ameli.fr/'].level, 'aucun'); });
check('phrases : numéro de carte surlignable', () => assert.ok(A.PHRASES.some(p => { p.re.lastIndex = 0; return p.re.test('votre numéro de carte'); })));
check('mot courant dans le nom : pas danger', () => assert.notStrictEqual(A.analyzeMail({ fromName: 'Garage Orange Mécanique', fromEmail: 'garage.orange@gmail.com', subject: 'Devis', text: 'Voici le devis demandé.', links: [] }).level, 'danger'));
const news = A.analyzeMail({ fromName: 'Lettre Crypto Exemple', fromEmail: 'bonjour@lettre.crypto-exemple.com', subject: 'The $23.7T ETF market is moving onchain, starting with funds tracking the S&P 500 and Nasdaq-100',
  text: 'December 03, 2026 | Read online. The ETF market is moving onchain. Crypto, trading and investing analysis. crypto-exemple.com', spam: true,
  links: [{ href: 'https://lettrecrypto.substack.com/p/etf', text: 'Read online' }, { href: 'https://click.convertkit-mail2.com/abc/crypto-exemple.com', text: 'crypto-exemple.com' }, { href: 'https://crypto-exemple.com/explorer', text: 'Explorer' }] });
check('newsletter crypto (newsletter crypto fictive) : pas danger', () => assert.notStrictEqual(news.level, 'danger', JSON.stringify(news.reasons)));
check('lien de suivi expliqué', () => assert.ok(/suivi/.test(news.linkVerdicts['https://click.convertkit-mail2.com/abc/crypto-exemple.com'].reasons[0])));

// Outlook : liens « Safe Links » déballés avant analyse, verdict rangé sous l'adresse d'origine.
const sl = 'https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fameli-secure-info.top%2Flogin&data=05';
const ol = A.analyzeMail({ client: 'Outlook', fromName: 'EDF', fromEmail: 'info@edf.fr', subject: 'Facture', text: 'Votre facture', links: [{ href: sl, text: 'Voir' }] });
check('Outlook Safe Links : vraie destination analysée', () => assert.strictEqual(ol.linkVerdicts[sl].host, 'ameli-secure-info.top'));
const ol2 = A.analyzeMail({ client: 'Outlook', fromName: 'EDF', fromEmail: 'info@edf.fr', subject: 'Facture', text: 'Votre facture', links: [{ href: 'https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.edf.fr%2Fclient&data=1', text: 'https://www.edf.fr/client' }] });
check('Outlook Safe Links vers le vrai site : pas d’alerte', () => assert.strictEqual(ol2.level, 'aucun', JSON.stringify(ol2.reasons)));

// Cas reconstruit (11/12) : nom « Doctolib® », adresse au hasard, liens vers un stockage Google, dans le Spam.
const doc = { client: 'Gmail', fromName: 'Doctolib®', fromEmail: 'yjwkqdcgqpu@uwpztysoh.nedomzep.baidetsrseta.me', subject: 'Le Medicare Kit vous attend - Ouvrez maintenant !',
  text: 'Félicitations\nRéclamez votre CADEAU GRATUIT', links: [1, 2, 3].map(i => ({ href: 'https://storage.googleapis.com/xbq' + i + '/index.html', text: 'Ouvrir' })) };
check('mail Doctolib® du Spam = danger', () => { const r = A.analyzeMail(Object.assign({ spam: true }, doc)); assert.strictEqual(r.level, 'danger', JSON.stringify(r.reasons)); assert.ok(r.chips.includes('Faux expéditeur')); assert.ok(r.chips.includes('Classé en spam')); });
check('mail Doctolib® hors Spam = danger aussi', () => assert.strictEqual(A.analyzeMail(doc).level, 'danger'));
check('lien vers stockage gratuit expliqué', () => assert.ok(/stockage/.test(A.analyzeMail(doc).linkVerdicts['https://storage.googleapis.com/xbq1/index.html'].reasons.join(' '))));
check('classé en spam sans autre indice = prudence', () => { const r = A.analyzeMail({ client: 'Gmail', spam: true, fromName: 'Boutique', fromEmail: 'promo@boutique-exemple.fr', subject: 'Soldes', text: 'Nos soldes commencent.', links: [] }); assert.strictEqual(r.level, 'prudence'); });
check('mails Microsoft et Google typiques (fictifs) : verts', () => [
  { fromName: 'Microsoft', fromEmail: 'microsoft-noreply@microsoft.com', subject: 'Vérifiez votre adresse e-mail', text: 'Votre code de vérification : 00000000. Si vous n’avez pas demandé ce code, ignorez cet e-mail.', links: [{ href: 'https://go.microsoft.com/fwlink/?LinkId=521839', text: 'Déclaration de confidentialité' }] },
  { fromName: '', fromEmail: 'msonlineservicesteam@microsoftonline.com', subject: 'Code de vérification', text: 'Votre code est : 000000', links: [{ href: 'https://privacy.microsoft.com/fr-FR/privacystatement', text: 'Confidentialité' }] },
  { fromName: 'Microsoft Teams', fromEmail: 'Teams@notifications.microsoft.com', subject: 'Bienvenue dans Microsoft Teams Essentials', text: 'Ouvrir Teams', links: [{ href: 'https://t.notifications.microsoft.com/r/?id=exemple123', text: 'Ouvrir Teams' }] },
  { fromName: 'Google', fromEmail: 'no-reply@accounts.google.com', subject: 'Alerte de sécurité', text: 'Prenez quelques instants pour vérifier l’activité de votre compte.', links: [{ href: 'https://myaccount.google.com/notifications', text: 'https://myaccount.google.com/notifications' }] }
].forEach(m => { const r = A.analyzeMail(m); assert.strictEqual(r.level, 'aucun', m.subject + ' ' + JSON.stringify(r.reasons)); }));
check('bulle : lien vers stockage gratuit jamais « sans signal »', () => { const r = A.analyzeMail(doc); Object.keys(r.linkVerdicts).forEach(k => assert.strictEqual(r.linkVerdicts[k].level, 'prudence', k)); });
check('bulle : lien officiel reste sans signal', () => assert.strictEqual(A.analyzeMail(legit[0]).linkVerdicts['https://assure.ameli.fr/'].level, 'aucun'));

// ---------- Contournements de l'audit sécurité du 11/12 ----------
const bait = { fromName: 'Service Colis', fromEmail: 'info@livraison-exemple.net', subject: 'Votre colis', text: 'Votre colis est en attente.' };
const filler = Array.from({ length: 120 }, (_, i) => ({ href: 'https://www.exemple-boutique.fr/p' + i, text: 'produit ' + i }));
check('80+ liens de remplissage : le faux lien reste vu', () => { const r = A.analyzeMail(Object.assign({}, bait, { links: filler.concat([{ href: 'https://ameli-remboursement.top/login', text: 'https://www.ameli.fr' }]) })); assert.strictEqual(r.level, 'danger', JSON.stringify(r.reasons)); });
check('lien google.com/url déballé', () => { const h = 'https://www.google.com/url?q=https%3A%2F%2Fameli-remboursement.top%2Flogin&sa=D'; const r = A.analyzeMail(Object.assign({}, bait, { links: [{ href: h, text: 'Ouvrir' }] })); assert.strictEqual(r.linkVerdicts[h].host, 'ameli-remboursement.top'); assert.notStrictEqual(r.linkVerdicts[h].level, 'aucun'); });
check('lien facebook l.php déballé', () => { const h = 'https://l.facebook.com/l.php?u=https%3A%2F%2Fstorage.googleapis.com%2Fx%2Fa.html&h=AT0'; assert.strictEqual(A.analyzeMail(Object.assign({}, bait, { links: [{ href: h, text: 'x' }] })).linkVerdicts[h].host, 'storage.googleapis.com'); });
check('lien vers stockage gratuit : barre Liens cohérente (≥ 25)', () => assert.ok(A.analyzeMail(doc).parts.liens >= 25));
check('sigle CAF en majuscules dans le nom affiché', () => { const r = A.analyzeMail({ fromName: 'CAF', fromEmail: 'info@allocation-aide.net', subject: 'Dossier', text: 'Votre dossier sera suspendu sous 24h sous peine de suspension.', links: [] }); assert.notStrictEqual(r.level, 'aucun'); assert.ok(r.chips.includes('Faux expéditeur')); });
check('sigle en minuscules dans un mot : pas d’alerte (« Café »)', () => assert.ok(!A.analyzeMail({ fromName: 'Le café des amis', fromEmail: 'contact@cafe-amis.fr', subject: 'Menu', text: 'Menu', links: [] }).chips.includes('Faux expéditeur')));
check('vrai mail DGFiP (finances.gouv.fr) : pas danger', () => assert.notStrictEqual(A.analyzeMail({ fromName: 'DGFiP', fromEmail: 'ne-pas-repondre@dgfip.finances.gouv.fr', subject: 'Votre avis d’impôt est disponible', text: 'Votre avis est disponible dans votre espace particulier sur impots.gouv.fr.', links: [{ href: 'https://www.impots.gouv.fr/accueil', text: 'impots.gouv.fr' }] }).level, 'danger'));
check('plus de 5000 liens : au moins prudence', () => { const many = Array.from({ length: 6000 }, (_, i) => ({ href: 'https://www.exemple-boutique.fr/p' + i, text: 'p' })); const r = A.analyzeMail(Object.assign({}, bait, { links: many.concat([{ href: 'https://ameli-remboursement.top/login', text: 'Ouvrir' }]) })); assert.notStrictEqual(r.level, 'aucun'); });
console.log(`${pass} réussis, ${fail} échoués`); process.exit(fail ? 1 : 0);
