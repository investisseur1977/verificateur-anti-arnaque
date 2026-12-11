# MailShield : serveur « avis de l'IA »

Petite fonction en ligne qui reçoit, **après accord de la personne**, l'en-tête d'un mail orange (niveau 1) ou l'en-tête plus le texte masqué (niveau 2), demande un avis à Claude Haiku 5.5 et renvoie un verdict court. Elle n'enregistre ni le mail, ni les liens, ni l'adresse IP.

## Ce que vous avez à faire (une seule fois)

Les noms des menus Scaleway ci-dessous sont donnés de mémoire : ils peuvent différer légèrement.

1. **Console Claude** (platform.claude.com) : créez un compte d'organisation, ajoutez un moyen de paiement, puis **fixez un plafond de dépense mensuel** (par exemple 10 €). Créez une clé d'accès. Ne la collez jamais dans une discussion.
2. **Scaleway** (console.scaleway.com) : créez un compte, puis *Serverless > Functions > Créer un espace de noms*, région **Paris**.
3. Dans cet espace, *Créer une fonction* :
   - environnement d'exécution : **Node 22** ;
   - code : envoyez le fichier `serveur-ia-0.1.0.zip` ;
   - gestionnaire (handler) : `handler.handle` ;
   - **variable secrète** `ANTHROPIC_API_KEY` = votre clé (saisie dans Scaleway uniquement) ;
   - mémoire 256 Mo, **nombre maximal d'instances : 1** (pour que les plafonds par installation soient fiables) ;
   - accès public (l'extension doit pouvoir l'appeler).
4. Copiez l'adresse de la fonction (du type `https://….functions.fnc.fr-par.scw.cloud`) et donnez-la à Claude : ce n'est pas un secret. Elle sera mise dans l'extension (`AI_URL` dans `background.js`).

## Réglages facultatifs (variables d'environnement)

| Variable | Défaut | Rôle |
|---|---|---|
| `MODELE` | `claude-haiku-5-5` | modèle utilisé |
| `N1_PAR_JOUR` | 10 | avis rapides gratuits par installation et par jour |
| `N2_PAR_MOIS` | 3 | analyses complètes gratuites par installation et par mois |
| `PLAFOND_JOUR` | 2000 | avis au total par jour, toutes installations |
| `IDS_EXTENSION` | (vide) | identifiants d'extension autorisés, séparés par des virgules (à remplir après publication dans les boutiques) |

## Limites connues

- Les plafonds sont tenus en mémoire : ils repartent à zéro si la fonction redémarre. La vraie barrière de coût est le plafond de dépense de la console Claude. L'offre payante demandera une petite base de données.
- Claude traite les données aux États-Unis : à indiquer dans la politique de confidentialité.

## Essais

- `npm test` : 20 tests (masquage, plafonds, CORS, format de réponse), sans appel réel à l'IA.
- `node dev-server.js` : serveur d'essai sur http://localhost:8080 avec un faux avis, sans clé.
