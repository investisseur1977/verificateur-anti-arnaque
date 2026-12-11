# Pas Dupe pour Outlook (version bureau)

Complément Outlook : un volet « Pas Dupe » à droite du mail (verdict, pièges, que faire) et une barre d'information au-dessus du mail.
L'analyse se fait sur votre ordinateur. Le contenu du mail n'est envoyé nulle part. Seul le fichier public `regles.json` est téléchargé.

**Limites à connaître**
- La barre au-dessus du mail n'apparaît que si le volet est ouvert. Épinglez-le (icône punaise du volet) pour qu'il reste ouvert d'un mail à l'autre. Volet fermé = pas de protection.
- Pas de surlignage dans le texte du mail ni de bulle au survol des liens : Outlook ne le permet pas.
- Non testé dans un vrai Outlook à ce jour (testé avec un Outlook simulé seulement).

**Installation d'essai (par la personne elle-même)**
1. Dans Outlook : « Obtenir des compléments » (ou « Compléments »), puis « Mes compléments », puis « Ajouter un complément personnalisé ».
2. Choisir « Ajouter à partir d'une URL » ou « à partir d'un fichier » avec `manifest.xml` (même dossier que ce fichier).
3. Ouvrir un mail, cliquer sur le bouton « Pas Dupe » du ruban, puis épingler le volet.

Les noms exacts des menus changent selon la version d'Outlook.
Les fichiers `scam-checks.js`, `analyse.js`, `lecons.js`, `engine.js` sont des copies de ceux de l'extension : `node tests/test_addin.js` vérifie qu'elles sont identiques.
