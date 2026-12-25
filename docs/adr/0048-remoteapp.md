# ADR-0048 : Une application publiée au lieu du bureau (RemoteApp)

- **Statut** : Proposé ; mis en œuvre (ligne 14)
- **Date** : 2026-12-25
- **Portée** : jalon M5, ligne 14 de [plan-m5.md](../plan-m5.md)
- **Complète** : [ADR-0019](0019-driver-rdp-et-passthrough-navigateur.md) (driver RDP), [ADR-0028](0028-rdp-natif-et-rd-gateway.md) (portes natives), [ADR-0042](0042-fermes-rds.md) (fermes RDS)

## Contexte

Un serveur Windows peut publier une **application** au lieu d'un bureau ([MS-RDPERP]). Pour beaucoup d'accès, une console d'administration suffit : la personne trouve son outil tout de suite, et ne voit pas le reste du serveur.

Deux façons de la montrer :

- **fenêtres intégrées** : chaque fenêtre de l'application devient une fenêtre du poste de la personne. Le client dessine alors lui-même les cadres, les icônes, les zones de notification et les déplacements ;
- **une seule image** : la session a la taille de la fenêtre ou de l'onglet, et l'application la remplit.

## Décision

### 1. L'agent est le client RemoteApp

L'agent annonce la capacité à la cible, demande le programme et suit les fenêtres. Le navigateur et le client natif **ne savent rien** de RemoteApp : ils reçoivent une image, comme pour un bureau. Les deux portes fonctionnent donc de la même façon, avec les clients existants, et l'enregistrement, le presse-papiers, l'observation et la coupure ne changent pas.

- L'application est **agrandie** à sa première ouverture. Une fenêtre qui ne s'agrandit pas (boîte de dialogue, petit outil) reste où la cible la place, sur un fond uni.
- Une fenêtre réduite est **aussitôt restaurée** : sans barre des tâches, la personne ne pourrait pas la retrouver.
- Les déplacements et redimensionnements se font sur la cible. L'agent n'annonce aucune des fonctions facultatives du protocole.
- La session finit quand la cible la ferme, après la dernière fenêtre.

### 2. Jamais le bureau à la place

Si l'application ne s'ouvre pas, la session finit avec `RDP-E040` et sa cause : application non publiée, introuvable, session verrouillée, ou cible qui n'offre pas RemoteApp. Un agent d'avant cette version refuse la session (`RDP-E017`), parce qu'il ne connaît pas le champ. Il n'ouvre pas le bureau.

### 3. Le réglage est sur la ressource

```bash
ostena core resource remote-app console-ad '||dsa'
ostena core resource remote-app console-ad 'C:\Windows\System32\mmc.exe' --arguments 'dsa.msc'
ostena core resource remote-app console-ad          # le bureau, de nouveau
```

- `||alias` désigne une application **publiée** sur la cible. Un chemin demande que la cible accepte les programmes non publiés, ce que Windows refuse par défaut.
- Une ressource ouvre **une** application. Pour en offrir plusieurs sur le même serveur, on inscrit une ressource par application, chacune avec son nom affiché, ses comptes et ses règles d'accès. Aucune nouvelle notion n'entre dans la politique.
- Bornes : 260 caractères pour le programme, 2 048 pour les arguments, sans caractère de contrôle. Les arguments ne sont **pas** un endroit pour un secret : la cible et ses administrateurs les voient.
- Migration 53, réversible tant qu'aucune ressource n'ouvre d'application : l'ancienne version ouvrirait le bureau.

### 4. Ce n'est pas une barrière de sécurité

RemoteApp change ce qui est **montré**, pas ce que le compte peut faire. Depuis une boîte « Ouvrir » ou l'aide d'une application, une personne peut souvent lancer autre chose. Les droits du compte sur la cible, AppLocker ou WDAC restent la vraie limite. Le guide le dit.

### 5. Audit

- `resource.remote_app_set` (**accordant**) : la ressource et le programme (`remote_app`), absent quand on revient au bureau.
- `access.session_opened` porte `remote_app` quand la ressource ouvre une application.
- Les arguments ne sont pas dans la chaîne, comme le texte d'une commande `exec`.

### 6. Données de la cible

Les messages du canal `rail` et les ordres de fenêtre viennent d'une cible peut-être hostile. Un module sans entrées ni sorties les lit avec des bornes : 1 Mio par mise à jour, 1 024 fenêtres suivies. Un message mal formé finit la session. Tests de propriétés et cible de fuzz `rdp_remote_app`.

## Solutions écartées

- **Fenêtres intégrées au poste** : impossible dans un navigateur, et la porte native devrait traduire les identifiants de fenêtre, les icônes et les déplacements entre deux connexions. Beaucoup de code exposé pour un confort d'affichage. À revoir si des utilisateurs le demandent.
- **Programme de démarrage de la session** (champ `AlternateShell`) : la stratégie de la cible peut l'ignorer, et rien ne dit alors pourquoi le programme ne s'est pas ouvert. La personne aurait le bureau.
- **Plusieurs applications par ressource** : il faudrait une décision d'accès par application, donc une nouvelle notion dans la politique et ses explications.

## Conséquences

- Aucune dépendance nouvelle, aucun octet de plus sur le chemin d'un bureau ordinaire.
- **Limites connues** : pas de fenêtres intégrées, pas de zone de notification, pas de titre de fenêtre dans la recherche de l'historique ([ADR-0046](0046-recherche-dans-l-historique.md), section 4, l'annonçait). L'enregistrement RDP n'a pas de place pour du texte ; l'y ajouter change un format que `ostena-verify` et le rejeu relisent. L'image, elle, est enregistrée.
- **Pas encore essayé sur un vrai Windows Server** : les échanges sont vérifiés contre une cible de test qui suit la spécification. À jouer avec la démonstration du jalon.
