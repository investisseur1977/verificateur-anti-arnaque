'use strict';
// Complément Outlook bureau : les copies du moteur doivent rester identiques à celles de l'extension,
// et le manifeste doit pointer vers les bons fichiers.
const assert = require('assert'), fs = require('fs'), path = require('path');
const R = path.resolve(__dirname, '..');
let pass = 0, fail = 0;
function check(n, f) { try { f(); pass++; } catch (e) { fail++; console.log('ÉCHEC', n, '→', e.message); } }
const read = (p) => fs.readFileSync(path.join(R, p), 'utf8');
check('scam-checks.js du complément = celui du site', () => assert.strictEqual(read('addin/scam-checks.js'), read('scam-checks.js')));
for (const f of ['analyse.js', 'lecons.js', 'engine.js']) check(f + ' du complément = celui de l’extension', () => assert.strictEqual(read('addin/' + f), read('extension/' + f)));
const m = read('addin/manifest.xml');
check('manifeste : fichiers référencés présents', () => {
  const urls = [...m.matchAll(/DefaultValue="https:\/\/investisseur1977\.github\.io\/verificateur-anti-arnaque\/addin\/([^"]+)"/g)].map(x => x[1]);
  assert.ok(urls.length >= 6);
  urls.forEach(u => assert.ok(fs.existsSync(path.join(R, 'addin', u)), u));
});
check('manifeste : identifiant unique et lecture seule du mail', () => { assert.ok(/<Id>[0-9a-f-]{36}<\/Id>/.test(m)); assert.ok(/<Permissions>ReadItem<\/Permissions>/.test(m)); assert.ok(!/ReadWrite|WriteItem/.test(m)); });
check('manifeste : volet épinglable', () => assert.ok(/<SupportsPinning>true<\/SupportsPinning>/.test(m)));
check('volet : aucun envoi réseau du contenu du mail', () => { const t = read('addin/taskpane.js'); assert.ok(!/XMLHttpRequest|sendBeacon|WebSocket/.test(t)); const f = t.match(/fetch\(/g) || []; assert.strictEqual(f.length, 1); assert.ok(/fetch\('\.\.\/regles\.json'/.test(t)); });
console.log(`${pass} réussis, ${fail} échoués`); process.exit(fail ? 1 : 0);
