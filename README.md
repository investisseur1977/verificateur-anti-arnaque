# Pas Dupe : l’anti-arnaque de vos mails et messages (vérificateur web, prototype du 1er décembre 2026)

Page web qui vérifie, sur l'appareil et sans rien envoyer :

- **un message** (SMS, mail, WhatsApp) : thèmes d'arnaque connus en France (colis, amende ANTAI, Carte Vitale, CPF, remboursement d'impôts, faux conseiller, « maman j'ai changé de numéro », placements) et liens contenus ;
- **un lien** : imitation d'organismes et de marques (35 organismes français et marques suivis), faux « gouv », @ caché, adresse IP, raccourcisseurs, caractères spéciaux, extensions à risque ;
- **un appel** : questionnaire de 11 questions sur ce qui s'est passé (valider une opération, donner un code, « compte sécurisé », prise en main à distance, coursier...). L'appel n'est jamais écouté.

Chaque verdict (« Danger », « Prudence », « Aucun signal détecté » ; jamais « sûr ») donne la raison en une phrase et quoi faire : raccrocher, rappeler sa banque au numéro de sa carte, opposition, 33700, 17Cyber. Un bouton permet de demander l'avis d'un proche (partage déclenché par la personne seulement).

## Utiliser sans copier-coller

- **Bouton « Coller et vérifier »** : copiez le message ou le lien, puis un seul appui suffit.
- **Android, bouton « Partager »** : installez l'outil (menu du navigateur Chrome, « Installer » ou « Ajouter à l'écran d'accueil »). Ensuite, depuis un SMS, un mail ou un lien, appuyez sur « Partager » et choisissez « Anti-arnaque » : le verdict s'affiche directement. Le texte partagé reste sur le téléphone (intercepté par le service worker, jamais envoyé).
- **iPhone** : Safari ne permet pas encore à une page installée de recevoir un « Partager » ; il faut passer par « Coller et vérifier ».

## Essayer

Double-cliquez sur `index.html`. Pour l'installer sur un téléphone et l'utiliser hors ligne, il faut l'héberger en https (GitHub Pages par exemple).

## Tests

```
node tests/test_scam_checks.js
```

56 vérifications passent. **Attention** : les exemples sont écrits à la main d'après des arnaques connues. Ils prouvent que les règles font ce qu'on attend, pas le taux réel de fausses alertes. Il faut maintenant tester avec de vrais messages reçus par des volontaires.

## Fichiers

- `scam-checks.js` : moteur (règles), sans dépendance, utilisable aussi dans l'extension.
- `index.html` : interface (gros caractères, mode sombre, mobile).
- `manifest.webmanifest`, `sw.js` : installation sur téléphone et fonctionnement hors ligne.
- `tests/test_scam_checks.js` : tests Node.

## Limites connues

- La liste des domaines officiels est courte et doit être relue (une banque régionale légitime absente peut être signalée à tort si son adresse contient un nom de marque suivi).
- Pas encore de liste de blocage de sites connus : à ajouter (voir la feuille de route).
- Les numéros de téléphone ne sont pas vérifiés.
