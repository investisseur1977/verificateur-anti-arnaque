'use strict';
/*
 * Banc d'essai de cohérence (agent qualité) : mails FABRIQUÉS, aucune donnée réelle.
 * Pour chaque mail, on recalcule ce que l'interface affiche (webmail.js 0.17.6 :
 * bandeau, graphique Expéditeur/Liens/Contenu, bulle de chaque lien, « Ce que nous
 * avons vérifié », étiquettes, surlignages) et on vérifie que tout se contredit pas.
 *   node tests/banc_coherence.js          → résumé
 *   node tests/banc_coherence.js -v       → détail de chaque mail
 * Sortie non nulle s'il reste une incohérence ou un verdict attendu non tenu.
 */
const fs = require('fs'), vm = require('vm'), path = require('path');
const ctx = vm.createContext({ URL, console });
for (const f of ['engine.js', 'scam-checks.js', 'analyse.js']) vm.runInContext(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), ctx);
const A = ctx.MSAnalyse;
const VERBOSE = process.argv.includes('-v');
const ORDER = { aucun: 0, prudence: 1, danger: 2 };

// ---------- Ce que l'interface affiche (copie fidèle des règles de webmail.js) ----------
// webmail.js 0.17.6, l. 493
const phraseCumul = r => r.critical ? 'Un indice grave suffit' : r.chips.indexOf('Classé en spam') !== -1 && r.score - 25 < (r.level === 'danger' ? 55 : 25) ? 'Classé en spam par votre messagerie' : 'Plusieurs indices se cumulent';
const barLabel = v => v >= 55 ? 'risque élevé' : v >= 25 ? 'à vérifier' : 'rien de suspect';
const bubbleTitle = v => v.level === 'danger' ? 'Lien dangereux' : v.level === 'prudence' ? 'Lien à vérifier' : (v.reasons.length ? 'Petit indice sur ce lien' : 'Aucun signal sur ce lien');
function phraseHits(text) {
  const out = [];
  A.PHRASES.forEach(p => { p.re.lastIndex = 0; let m; while ((m = p.re.exec(text))) out.push({ mot: m[0], level: p.level, why: p.why }); });
  return out;
}

// ---------- Contrôles de cohérence ----------
function controles(mail, r) {
  const pb = [];
  const P = r.parts, bars = [P.expediteur, P.liens, P.contenu], maxBar = Math.max(...bars);
  const lv = Object.entries(r.linkVerdicts);
  const worstLink = lv.reduce((w, [, v]) => Math.max(w, ORDER[v.level]), 0);
  // C1 graphique ↔ verdict
  // C1 (couvert depuis 0.17.6 par la phrase sous les barres, contrôlée en C2).
  // C2 (0.17.6) : verdict plus fort que chaque barre → une phrase dit d'où il vient ; elle doit être vraie.
  if ((r.level === 'danger' && maxBar < 55) || (r.level === 'prudence' && maxBar < 25)) {
    const why = phraseCumul(r);
    const fortes = bars.filter(x => x >= 25).length;
    if (why === 'Classé en spam par votre messagerie' && !mail.spam) pb.push(['C2', `Phrase « ${why} » alors que le mail n'est pas dans les spams`]);
    if (why === 'Plusieurs indices se cumulent' && fortes < 2 && !mail.spam) pb.push(['C2', `Phrase « ${why} » mais une seule famille d'indices ≥ 25 (${bars.join('/')})`]);
    if (why === 'Un indice grave suffit' && !r.chips.some(c => /Faux|Lien (trompeur|dangereux)|Demande de code|Faux proche/.test(c))) pb.push(['C2', `Phrase « ${why} » mais aucune étiquette ne montre cet indice grave (${r.chips.join(', ')})`]);
    if (VERBOSE) console.log(`  (phrase sous les barres : ${why})`);
  }
  // C3 bulles ↔ verdict global
  if (ORDER[r.level] < worstLink) pb.push(['C3', `Une bulle de lien dit « ${worstLink === 2 ? 'Lien dangereux' : 'Lien à vérifier'} » alors que le bandeau dit « ${r.label} »`]);
  // C4 bulles ↔ barre Liens
  if (worstLink === 2 && P.liens < 55) pb.push(['C4', `Bulle « Lien dangereux » mais barre Liens « ${barLabel(P.liens)} » (${P.liens})`]);
  if (worstLink === 1 && P.liens < 25) pb.push(['C4', `Bulle « Lien à vérifier » mais barre Liens « rien de suspect » (${P.liens})`]);
  if (P.liens >= 25 && worstLink === 0) pb.push(['C5', `Barre Liens « ${barLabel(P.liens)} » mais toutes les bulles disent « Aucun signal »`]);
  // C6 (retiré en 0.17.4) : une bulle sans niveau mais avec raisons s'intitule « Petit indice sur ce lien ».
  // C7 « Ce que nous avons vérifié » (affiché seulement si aucun signal) : chaque phrase doit être vraie
  if (r.level === 'aucun') {
    // (0.17.4) la ligne expéditeur dit « Petit indice… » quand senderReasons n'est pas vide.
    if (lv.some(([, v]) => v.reasons.some(x => /Le texte affiche/.test(x)))) pb.push(['C7', '« Aucun lien déguisé » alors qu’un lien affiche un site et mène à un autre']);
    // C8 (retiré en 0.17.6) : « Détails techniques » n'est plus affiché sur un mail vert.
  }
  // C9 étiquettes ↔ barres
  if (r.level !== 'aucun' && r.chips.includes('Faux expéditeur') && P.expediteur < 25) pb.push(['C9', `Étiquette « Faux expéditeur » mais barre Expéditeur « rien de suspect » (${P.expediteur})`]);
  // C10 barre Contenu nourrie par l'ancien moteur seul : rien d'expliqué en mode simple
  const contentChips = r.chips.filter(c => !['Faux expéditeur', 'Expéditeur inhabituel', 'Lien trompeur', 'Lien dangereux', 'Lien à vérifier', 'Classé en spam'].includes(c));
  if (P.contenu >= 25 && !contentChips.length && r.level !== 'aucun') pb.push(['C10', `Barre Contenu « ${barLabel(P.contenu)} » (${P.contenu}) sans aucune étiquette de contenu ; raisons de l’ancien moteur : ${r.legacyReasons.join(' | ') || '(aucune)'}`]);
  // C11 surlignages (si orange/rouge) qui contredisent le diagnostic
  if (r.level !== 'aucun') {
    phraseHits(mail.text || '').forEach(h => {
      if (h.level === 'danger' && !r.traps.some(t => ['code-request', 'card-data'].includes(t))) pb.push(['C11', `« ${h.mot} » surligné en rouge (« ${h.why} ») alors que le mail ne demande rien de tel`]);
    });
  }
  // C12 codes techniques bruts dans « Détails techniques »
  r.legacyReasons.forEach(x => { if (/^[A-Z_]{8,}$/.test(x)) pb.push(['C12', `Code brut affiché dans les détails : ${x}`]); });
  return pb;
}

// ---------- Corpus fabriqué ----------
const CORPUS = require('./corpus_coherence.js');

let incoh = 0, ratés = 0, total = 0; const parCode = {};
CORPUS.forEach(m => {
  total++;
  const r = A.analyzeMail(m.mail);
  const pb = controles(m.mail, r);
  const attendu = m.attendu; // 'danger' | 'au-moins-prudence' | 'pas-danger' | 'vert'
  let ok = attendu === 'danger' ? r.level === 'danger' : attendu === 'au-moins-prudence' ? r.level !== 'aucun' : attendu === 'pas-danger' ? r.level !== 'danger' : r.level === 'aucun';
  if (!ok) ratés++;
  pb.forEach(p => { parCode[p[0]] = (parCode[p[0]] || 0) + 1; });
  incoh += pb.length;
  if (VERBOSE || pb.length || !ok) {
    console.log(`\n[${m.id}] ${m.titre}\n  verdict ${r.label} (${r.score}) · barres E${r.parts.expediteur}/L${r.parts.liens}/C${r.parts.contenu} · attendu ${attendu} ${ok ? '✓' : '✗ RATÉ'}`);
    if (r.chips.length) console.log('  étiquettes : ' + r.chips.join(', '));
    Object.values(r.linkVerdicts).forEach(v => console.log(`  bulle ${v.host} → ${bubbleTitle(v)}${v.reasons[0] ? ' : ' + v.reasons[0].slice(0, 110) : ''}`));
    pb.forEach(p => console.log(`  ⚠ ${p[0]} ${p[1]}`));
  }
});
console.log(`\n${total} mails · ${ratés} verdicts inattendus · ${incoh} incohérences ${JSON.stringify(parCode)}`);
process.exit(ratés || incoh ? 1 : 0);
