#!/usr/bin/env node
'use strict';
// Signe regles.json avec la clé privée MailShield. Node 18 ou plus, aucune dépendance.
//
//   node outils/signer-regles.js cle <dossier hors du dépôt>
//       Crée la paire de clés UNE SEULE FOIS. La clé privée est écrite dans ce dossier,
//       la clé publique est affichée : à coller dans scam-checks.js (RULES_PUBLIC_KEY).
//   node outils/signer-regles.js signer <fichier de clé privée> [regles.json]
//       Augmente la version de 1, met la date du jour et ajoute la signature.
const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const subtle = webcrypto.subtle;
const S = require('../scam-checks.js');

const DEPOT = path.resolve(__dirname, '..');
const NOM_CLE = 'mailshield-regles-cle-privee.jwk';
function dansLeDepot(p) { const r = path.relative(DEPOT, path.resolve(p)); return !r.startsWith('..') && !path.isAbsolute(r); }
function stop(msg) { console.error('Erreur : ' + msg); process.exit(1); }

async function creerCle(dossier) {
  if (!dossier) stop('indiquez le dossier où ranger la clé privée (hors du dépôt).');
  if (dansLeDepot(dossier)) stop('ce dossier est dans le dépôt public. Choisissez un dossier ailleurs, par exemple le dossier MAILSHIELD.');
  const fichier = path.join(path.resolve(dossier), NOM_CLE);
  if (fs.existsSync(fichier)) stop('une clé existe déjà : ' + fichier + '. Elle n’est pas remplacée.');
  const paire = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const privee = await subtle.exportKey('jwk', paire.privateKey);
  const publique = await subtle.exportKey('jwk', paire.publicKey);
  fs.writeFileSync(fichier, JSON.stringify(privee), { mode: 0o600, flag: 'wx' });
  console.log('Clé privée écrite dans : ' + fichier);
  console.log('Rangez une copie dans votre gestionnaire de mots de passe. Ne la mettez jamais dans le dépôt ni dans un message.');
  console.log('\nClé publique à coller dans scam-checks.js (RULES_PUBLIC_KEY) :');
  console.log(JSON.stringify({ kty: 'EC', crv: 'P-256', x: publique.x, y: publique.y }));
}

async function signer(fichierCle, fichierRegles) {
  if (!fichierCle) stop('indiquez le fichier de clé privée.');
  if (dansLeDepot(fichierCle)) stop('la clé privée ne doit pas être dans le dépôt. Déplacez-la ailleurs.');
  fichierRegles = fichierRegles || path.join(DEPOT, 'regles.json');
  const jwk = JSON.parse(fs.readFileSync(fichierCle, 'utf8'));
  if (!jwk.d) stop('ce fichier ne contient pas de clé privée.');
  const data = JSON.parse(fs.readFileSync(fichierRegles, 'utf8'));
  if (data.format !== 'mailshield-regles-1') stop('format de liste inconnu.');
  const avant = Number.isInteger(data.version) ? data.version : 0;
  data.version = avant + 1;
  data.date = new Date().toISOString().slice(0, 10);
  delete data.signature;
  const cle = await subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, cle, new TextEncoder().encode(S.canonicalRules(data)));
  data.signature = Buffer.from(sig).toString('base64');
  const publique = { x: jwk.x, y: jwk.y };
  if (!(await S.verifyRules(data, avant, publique))) stop('la vérification de la signature a échoué, rien n’est écrit.');
  fs.writeFileSync(fichierRegles, JSON.stringify(data, null, 2) + '\n');
  console.log('Liste signée : version ' + data.version + ' du ' + data.date + ' (' + fichierRegles + ').');
}

const [cmd, a, b] = process.argv.slice(2);
(cmd === 'cle' ? creerCle(a) : cmd === 'signer' ? signer(a, b) : Promise.resolve(console.log('Usage : node outils/signer-regles.js cle <dossier> | signer <clé privée> [regles.json]')))
  .catch(e => stop(e.message));
