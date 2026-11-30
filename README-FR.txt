JOHANN.STUDIO | SERVICE — PLATEFORME AVEC ADMINISTRATION
=======================================================

CONTENU
- public/index.html : site public, services et formulaire de commande.
- public/admin.html : espace administrateur (connexion, commandes, clients, notifications, livraisons, factures, vérification des paiements déclarés).
- public/client.html : espace privé de suivi client, téléchargement des créations et accès aux factures.
- server.js : API, sessions, base SQLite, stockage des fichiers et génération PDF.

FONCTIONS FOURNIES
1. Connexion administrateur avec mot de passe haché (bcrypt) et session serveur.
2. Enregistrement des commandes dans SQLite et création/recherche de fiches clients.
3. Statuts de commandes modifiables dans l'administration.
4. Livraison de fichiers PDF, JPG, PNG, WEBP, ZIP et DOCX (20 Mo max.) dans le portail client protégé par un lien secret.
5. Factures PDF générées par commande.
6. Notifications de nouvelles commandes et demandes de vérification de paiement, visibles dans le tableau de bord (actualisation automatique).
7. Déclaration d'une référence de paiement T-Money et validation/refus manuel par l'administrateur.

IMPORTANT — T-MONEY
Cette version ne réalise PAS de débit T-Money automatique. Elle permet de transmettre une référence de transaction et de la faire vérifier par l'administrateur. Pour une intégration automatique, il faut obtenir auprès de l'opérateur / partenaire T-Money les accès marchands et la documentation API officielle. Ne demandez jamais au client son PIN, code secret ou OTP. Ne placez aucune clé API dans le navigateur ou dans le dépôt public.

DÉPLOIEMENT
Cette application a besoin d'un hébergement Node.js (Render, Railway ou VPS) et d'un disque persistant. Netlify seul ne peut pas exécuter server.js ni conserver la base SQLite et les fichiers livrés.

Étapes générales :
1. Déployer ce dossier comme application Node.js sur un hébergeur compatible.
2. Commande d'installation : npm install
3. Commande de démarrage : npm start
4. Ajouter les variables d'environnement depuis .env.example :
   - SESSION_SECRET : chaîne aléatoire longue (32 caractères minimum)
   - ADMIN_EMAIL : adresse e-mail administrateur
   - ADMIN_PASSWORD : mot de passe unique d'au moins 12 caractères
   - DATA_DIR : chemin du disque persistant monté par l'hébergeur
   - PUBLIC_URL : URL HTTPS publique de l'application
   - NODE_ENV=production
5. Monter un disque persistant sur DATA_DIR. La base, les sessions et les fichiers sont stockés à cet endroit.
6. Ouvrir https://VOTRE-DOMAINE/admin.html pour l'administration.
7. Le site public est à la racine : https://VOTRE-DOMAINE/

SÉCURITÉ ET LIMITES
- N'envoyez jamais ADMIN_PASSWORD, SESSION_SECRET ou des clés API dans une conversation ou un fichier public.
- Le lien client est un secret : le client doit le conserver et ne pas le partager.
- Les notifications sont dans le tableau de bord; elles ne sont pas encore des SMS/e-mails/push mobiles.
- Les factures sont des documents générés par l'application; renseignez les informations légales/fiscales nécessaires avant usage commercial officiel.
- La vérification T-Money est manuelle tant que l'accès API marchand officiel n'est pas configuré.
- Prévoir sauvegardes régulières du dossier DATA_DIR.

CONTACT WHATSAPP configuré : +228 72 72 22 39. Vérifiez le numéro avant mise en production.
