# ADR-0051 : Métriques

- **Statut** : Proposé
- **Date** : 2026-12-25
- **Portée** : jalon M5, ligne 17 de [plan-m5.md](../plan-m5.md)
- **Exploitation** : [metriques.md](../exploitation/metriques.md)

## Contexte

Un exploitant surveille déjà ses serveurs avec Prometheus, ou un outil qui lit le même format. Il veut savoir si le bastion va bien sans ouvrir le portail ni lire les journaux : agents reliés, sessions ouvertes, audit signé, refus en hausse.

Deux risques : une page de métriques est une porte de plus sur une machine sensible, et des étiquettes mal choisies y publient qui se connecte où.

## Décision

1. **Le format texte de Prometheus, en lecture seule** : `GET /metrics`, rien d'autre. Désactivé par défaut, activé par `[metrics] listen`.
2. **Sur la machine seulement.** Une adresse hors de la boucle locale est refusée au démarrage, dans tous les modes (`CFG-V032`). La page est donc en clair et sans mot de passe, et n'ajoute ni certificat, ni secret, ni port à ouvrir. Le collecteur déjà présent sur le serveur la lit et la transmet avec ses propres protections.
3. **Aucun nom.** Les étiquettes sont : la version, le rôle, le protocole, le niveau et le nom d'un événement du programme. Ni personne, ni compte, ni machine cible, ni groupe, ni adresse. Un nom d'événement qui n'a pas la forme de ceux du programme est compté sous `other`.
4. **Tout événement nommé est compté**, là où il est écrit : une couche du journal technique, et l'ajout à la chaîne d'audit. Il n'y a pas de compteur à poser dans le code, donc pas d'événement oublié. La liste des événements d'audit est celle de l'[ADR-0012](0012-chaine-d-audit-du-core.md).
5. **Des jauges pour ce qu'un compteur ne dit pas** : sessions ouvertes par protocole, agents reliés, demandes en attente, enregistrements d'audit non signés, lien de l'agent, durée d'ouverture d'une session du portail (l'objectif est de 5 s).
6. **Une lecture ne charge pas le bastion** : quatre connexions à la fois, une réponse gardée 5 secondes, deux requêtes SQL au plus par lecture.
7. **Une panne des métriques n'arrête rien.** Port déjà pris : `metrics.unavailable`, et le service continue. Le service du navigateur isolé et le témoin d'une paire n'en ont pas : le premier n'a pas de réseau, le second se surveille par son journal.

## Alternatives écartées

- **Écoute distante en TLS** : un écouteur de plus à durcir et un certificat de plus à renouveler, pour un service que tout collecteur local rend déjà.
- **OpenTelemetry** : un protocole en écriture, donc une sortie réseau du bastion, et plusieurs dizaines de dépendances. Un collecteur OpenTelemetry sait lire ce format.
- **Une bibliothèque de métriques** : le format tient en quelques lignes, et aucune dépendance n'est ajoutée.

## Conséquences

- Les compteurs repartent de zéro à chaque démarrage, comme le veut le format.
- Un enregistrement d'audit dont la transaction échoue ensuite est compté quand même : la chaîne fait foi, pas le compteur.
- Tout compte de la machine peut lire la page. Elle ne contient que des nombres, mais elle dit l'activité du bastion.
- Les événements sont comptés à partir du niveau `info`, même si le journal est réglé plus haut.
