# Extension Pas Dupe : l’anti-arnaque de vos mails et messages

Ce qu'elle fait, sans connexion Google et sans rien envoyer :

- **Dans Gmail** : à l'ouverture d'un mail, un bandeau affiche le verdict au-dessus du message (Danger, Prudence ou « aucun signal détecté »). « Voir pourquoi » ouvre un panneau avec l'indice sur 100, un graphique Expéditeur / Liens / Contenu, les raisons et quoi faire.
- **Zones à risque** (si Danger ou Prudence) : adresse de l'expéditeur et liens piégés encadrés, phrases pièges surlignées. Une bulle explique chaque zone au passage de la souris.
- **Chaque lien** : au survol, une bulle indique où il mène vraiment.
- **Faux sites** : une page rouge s'affiche avant d'entrer sur un site qui imite un organisme (désactivable dans le menu de l'extension).
- **Clic droit** sur un lien ou un texte : « Vérifier avec Pas Dupe ».

## Installer sur Chrome (ou Edge, Brave)

1. Décompressez le dossier `extension`.
2. Ouvrez `chrome://extensions` (Edge : `edge://extensions`).
3. Activez le **Mode développeur** (en haut à droite).
4. Cliquez sur **Charger l'extension non empaquetée** et choisissez le dossier `extension`.
5. Ouvrez Gmail et un mail : le bandeau apparaît au-dessus du message.

Firefox (121 ou plus) : `about:debugging#/runtime/this-firefox`, « Charger un module complémentaire temporaire », choisir `manifest.json`. Non testé à ce jour.

## Limites connues

- Gmail change régulièrement sa page : si le bandeau n'apparaît plus, c'est probablement cela.
- Testé dans Chromium sur une **maquette** de Gmail, pas encore sur le vrai Gmail.
- Règles écrites à la main : des fausses alertes sont possibles. Envoyez-nous les mails mal classés (sans noms ni numéros).

## Tests

```
node tests/test_analyse.js
```
