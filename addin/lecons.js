'use strict';
/*
 * Volet pédagogique : fiches « Comment le repérer seul », textes de la visite guidée,
 * mini-lexique. Vouvoiement, mots simples. {dom}, {official}, {host} sont remplacés à l'affichage.
 */
(function (root) {
  var LESSONS = {
    sender: { title: 'Le faux expéditeur', steps: ['Regardez l’adresse après le @, pas le nom affiché : le nom, n’importe qui peut l’écrire.', 'Comparez avec le vrai site de l’organisme. Un mot ajouté ou une autre fin d’adresse, c’est un autre site.'] },
    'sender-odd': { title: 'L’expéditeur inhabituel', steps: ['Regardez l’adresse après le @ : correspond-elle à l’organisme qui vous écrit ?', 'Dans le doute, ne répondez pas : contactez l’organisme par un moyen que vous connaissez déjà.'] },
    'link-deceptive': { title: 'Le lien déguisé', steps: ['Posez la souris sur le lien sans cliquer.', 'Lisez l’adresse qui s’affiche en bas à gauche de l’écran : c’est elle qui compte, pas le texte bleu.'] },
    'link-risky': { title: 'Le lien vers un site douteux', steps: ['Ne cliquez pas pour « voir » : certains sites piègent dès l’ouverture.', 'Allez plutôt sur le site de l’organisme en tapant vous-même son adresse.'] },
    'card-data': { title: 'La demande de carte bancaire', steps: ['Aucun organisme ne demande votre numéro de carte ou votre code par mail.', 'Si on vous le demande, c’est une arnaque, même si le mail a l’air officiel.'] },
    'code-request': { title: 'La demande de code', steps: ['Un code reçu par SMS sert à valider une opération : le donner, c’est autoriser un paiement.', 'Personne, ni votre banque ni la police, ne vous le demandera.'] },
    urgency: { title: 'L’urgence', steps: ['« Sous 24 h », « dernier rappel », « compte bloqué » : la pression sert à vous empêcher de réfléchir.', 'Un vrai organisme vous laisse le temps. Prenez-le, et parlez-en à un proche.'] },
    parcel: { title: 'Le faux colis', steps: ['Demandez-vous : est-ce que j’attends vraiment un colis de ce transporteur ?', 'Suivez un colis uniquement avec son numéro de suivi, sur le site du vendeur.'] },
    'small-fee': { title: 'La petite somme à payer', steps: ['1,99 € ou 2,50 € : la somme est petite pour que vous ne vous méfiiez pas.', 'Le vrai but est de récupérer votre numéro de carte.'] },
    fine: { title: 'La fausse amende', steps: ['Une vraie amende arrive avec un avis et un numéro de télépaiement.', 'Vérifiez-la sur antai.gouv.fr en tapant l’adresse vous-même.'] },
    health: { title: 'Le faux message santé', steps: ['L’Assurance Maladie ne demande jamais vos coordonnées bancaires par mail ou SMS.', 'Vérifiez dans votre compte en tapant ameli.fr vous-même.'] },
    tax: { title: 'Le faux remboursement d’impôts', steps: ['Les impôts n’annoncent pas de remboursement avec un lien à cliquer.', 'Vérifiez dans votre espace sur impots.gouv.fr, en tapant l’adresse vous-même.'] },
    cpf: { title: 'L’arnaque au CPF', steps: ['Vos droits à la formation ne « disparaissent » pas du jour au lendemain.', 'Ils se consultent seulement sur moncompteformation.gouv.fr.'] },
    'bank-alert': { title: 'La fausse alerte bancaire', steps: ['Le message veut vous faire appeler un faux conseiller ou cliquer vite.', 'Ouvrez l’application de votre banque ou appelez le numéro au dos de votre carte.'] },
    'call-number': { title: 'Le numéro à rappeler', steps: ['Le numéro donné dans le message mène aux escrocs.', 'Appelez uniquement un numéro que vous connaissez déjà (carte, courrier, application).'] },
    investment: { title: 'Le faux placement', steps: ['Un rendement élevé et garanti n’existe pas.', 'Vérifiez la société sur les listes noires de l’AMF (amf-france.org).'] },
    prize: { title: 'Le faux gain', steps: ['Vous n’avez pas joué ? Vous n’avez pas gagné.', 'Un vrai gain ne demande jamais de payer des frais.'] },
    'hi-mum': { title: 'Le faux proche', steps: ['« Maman, j’ai changé de numéro » : appelez votre proche sur son ancien numéro.', 'Aucun virement avant de l’avoir eu de vive voix.'] },
    'money-request': { title: 'La demande d’argent pressante', steps: ['Une demande d’argent urgente par message doit toujours être vérifiée de vive voix.', 'Rappelez la personne sur un numéro que vous connaissez.'] },
    job: { title: 'Le faux emploi', steps: ['Un vrai employeur ne vous fait jamais payer pour travailler.', 'Méfiez-vous des « missions » payées pour liker, noter ou transférer de l’argent.'] },
    romance: { title: 'L’arnaque sentimentale', steps: ['Une personne jamais rencontrée qui finit par demander de l’argent : c’est le schéma classique.', 'Parlez-en à un proche avant tout envoi.'] },
    'list-phrase': { title: 'La formule déjà signalée', steps: ['Cette phrase apparaît dans des arnaques déjà signalées par d’autres personnes.', 'Ne répondez pas et vérifiez auprès de l’organisme par un moyen que vous connaissez.'] },
    'whatsapp-move': { title: 'Le changement de messagerie', steps: ['On vous pousse vers WhatsApp ou Telegram pour échapper aux filtres.', 'Restez sur le canal d’origine et vérifiez l’interlocuteur.'] }
  };

  // Textes de la visite guidée, selon la zone montrée.
  var TOUR = {
    sender: { title: 'Regardez d’abord qui écrit', text: 'Le nom affiché est « {name} », mais l’adresse se termine par {dom}. {officialSentence}C’est le réflexe n°1.' },
    senderOk: { title: 'Regardez d’abord qui écrit', text: 'L’adresse se termine par {dom}. {officialSentence}C’est le premier réflexe à avoir sur chaque mail.' },
    link: { title: 'Le lien, sans cliquer', text: 'Le texte bleu peut dire n’importe quoi. Ce lien mène en réalité à {host}. {why}' },
    linkOk: { title: 'Où mènent les liens ?', text: 'En posant la souris sur un lien sans cliquer, on voit où il mène vraiment : ici {host}. {why}' },
    phrase: { title: 'Ce que le mail vous demande', text: '{why}' },
    end: { title: 'Vous savez maintenant quoi regarder', text: 'Expéditeur, liens, demande : ces trois réflexes suffisent à déjouer la plupart des arnaques.' }
  };

  var GLOSSARY = [
    { term: 'hameçonnage', def: 'Faux message qui imite un organisme pour vous voler des informations ou de l’argent (en anglais : phishing).' },
    { term: 'nom de domaine', def: 'La fin d’une adresse web ou mail, après le @ ou après « www. » : c’est elle qui dit à qui appartient le site.' },
    { term: 'lien de suivi', def: 'Lien qui passe par un service de statistiques avant d’arriver sur le vrai site. Courant dans les lettres d’information.' },
    { term: 'lien raccourci', def: 'Adresse courte (bit.ly…) qui cache la vraie destination.' },
    { term: 'extension', def: 'La fin d’un nom de site : .fr, .com, .top… Certaines sont très prisées des fraudeurs.' },
    { term: 'adresse IP', def: 'Adresse en chiffres d’un ordinateur. Un vrai organisme utilise un nom de site, pas une suite de chiffres.' },
    { term: 'usurpation', def: 'Le fait de se faire passer pour quelqu’un d’autre (un organisme, un numéro de téléphone…).' },
    { term: 'expéditeur', def: 'La personne ou l’organisme qui envoie le mail. Seule l’adresse après le @ permet de le vérifier.' }
  ];

  function fill(t, v) { return String(t).replace(/\{(\w+)\}/g, function (_, k) { return v[k] != null ? v[k] : ''; }); }

  // Construit un fragment de texte où les mots du lexique sont soulignés, avec leur définition au survol.
  function withGlossary(doc, text) {
    var frag = doc.createDocumentFragment(), s = String(text), re = new RegExp('(' + GLOSSARY.map(function (g) { return g.term; }).join('|') + ')', 'i'), m;
    while ((m = re.exec(s))) {
      frag.appendChild(doc.createTextNode(s.slice(0, m.index)));
      var g = GLOSSARY.filter(function (x) { return x.term.toLowerCase() === m[1].toLowerCase(); })[0];
      var sp = doc.createElement('span'); sp.className = 'gl'; sp.title = g.def; sp.textContent = m[1];
      frag.appendChild(sp); s = s.slice(m.index + m[1].length);
    }
    frag.appendChild(doc.createTextNode(s));
    return frag;
  }

  var api = { LESSONS: LESSONS, TOUR: TOUR, GLOSSARY: GLOSSARY, fill: fill, withGlossary: withGlossary };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.MSLecons = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
