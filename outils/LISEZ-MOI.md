# Signer et publier la liste d'arnaques (regles.json)

1. Une seule fois, sur votre PC : `node outils/signer-regles.js cle C:\Users\…\MAILSHIELD`. Rangez le fichier `mailshield-regles-cle-privee.jwk` dans votre gestionnaire de mots de passe, et collez la clé publique affichée dans `scam-checks.js` (`RULES_PUBLIC_KEY`, aux deux copies : racine et `extension/`).
2. Modifiez `regles.json` (ajoutez des domaines ou des phrases).
3. Signez : `node outils/signer-regles.js signer C:\Users\…\MAILSHIELD\mailshield-regles-cle-privee.jwk`. La version augmente de 1 et la date se met à jour.
4. Vérifiez : `node tests/test_scam_checks.js`, puis publiez (commit et push sur `main`). L'extension et la page web ignorent toute liste non signée, mal signée ou plus ancienne.
5. Ne mettez jamais la clé privée dans le dépôt, dans un mail ou dans une conversation. En cas de perte ou de fuite : créez une nouvelle paire et publiez une nouvelle version de l'extension avec la nouvelle clé publique.
