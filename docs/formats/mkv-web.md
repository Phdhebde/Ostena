# Format `mkv-web` : enregistrement d'une application en navigateur isolé

Une session du navigateur isolé ([ADR-0013](../adr/0013-applications-web-et-navigateur-isole.md)) donne un fichier Matroska, `<session>.mkv` : les images que la personne a vues et les requêtes de l'application. L'agent l'écrit en continu, le core le lit avec un lecteur strict (`ostena_recorder::graphics`), l'écrit tel quel, chiffré ([ADR-0035](../adr/0035-chiffrement-des-enregistrements.md)), puis le scelle (`transcript.sealed`, `format = "mkv-web"`).

C'est le conteneur de l'[ADR-0023](../adr/0023-enregistrement-des-sessions-rdp.md) (en-tête, *clusters* de 5 s au plus, une seule écriture possible), avec un autre profil.

## Pistes

| Piste | Codec | Contenu |
|---|---|---|
| 1 | `S_OSTENA/WEB` | blocs privés ; le premier octet donne la sorte |
| 2 | `V_MJPEG` | les images, JPEG tel que le navigateur l'a fait |

## Blocs de la piste 1

| Octet | Sorte | Suite du bloc |
|---|---|---|
| 5 | image | largeur et hauteur, deux entiers de 16 bits gros-boutistes ; le bloc suivant, au même instant, est l'image sur la piste 2. La taille est celle de l'en-tête du JPEG |
| 6 | requête | une ligne [`web-jsonl-v1`](web-jsonl-v1.md), sans son retour à la ligne, pour cette session |
| 15 | fin | la raison, un octet ; rien ne suit. Sans ce bloc, l'enregistrement est incomplet (`REC-E005`) |

Les autres sortes, un JPEG d'une autre taille, une ligne d'une autre session ou une ligne `end` sont refusés.

## Bornes

- une image toutes les 500 ms au plus, moins souvent si elles sont lourdes (128 Kio/s en moyenne) ; la dernière est toujours gardée ;
- 4 Mio par image, 4 Gio et 8 h 10 par enregistrement.

## Ce que l'enregistrement ne contient jamais

- les touches, les mouvements et les clics de la souris ;
- ce que le [journal des requêtes](web-jsonl-v1.md) exclut : corps, valeurs d'en-tête, requête et fragment des URL.

## Lire un fichier

Le portail le relit avec ses requêtes. Une fois déchiffré, un lecteur vidéo courant qui connaît `V_MJPEG` montre les images.
