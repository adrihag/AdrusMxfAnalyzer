# AdrusMxfAnalyzer

Outil en ligne de commande qui contrôle l'intégrité d'un fichier **MXF** et produit un **rapport HTML** lisible par un client (verdict en clair, erreurs localisées par timecode et offset), plus un **JSON** exploitable par machine.

## Dépendances

| Dépendance | Version | Rôle | Installation |
|---|---|---|---|
| **Python** | ≥ 3.8 | exécute le script (bibliothèque standard uniquement, aucun `pip install`) | https://www.python.org/downloads/ |
| **ffmpeg** + **ffprobe** | ≥ 5 (testé 9.0) | lecture des flux, continuité des paquets, décodage complet | Windows : `winget install Gyan.FFmpeg` · macOS : `brew install ffmpeg` · Linux : `apt install ffmpeg` |

`ffmpeg` et `ffprobe` doivent être dans le `PATH`, sinon : `--tools-dir "C:\chemin\vers\ffmpeg\bin"`.
La structure MXF (partitions, index, essence) est lue directement par le script, sans MXFInspect.

## Utilisation

```
python AdrusMxfAnalyzer.py fichier.mxf [-o dossier_sortie] [--no-decode] [--no-hash] [--tools-dir DIR]
```

- `-o` : dossier du rapport (défaut : à côté du MXF) → `<nom>_rapport.html` et `<nom>_rapport.json`
- `--no-decode` : saute le décodage complet (beaucoup plus rapide, moins exhaustif)
- `--no-hash` : saute le SHA-256 (sinon inclus dans le rapport pour identifier le fichier)

Code de sortie : `0` intègre · `1` avec réserves · `2` anomalies (utilisable en script/CI).

## Ce qui est contrôlé

| Domaine | Contrôles |
|---|---|
| **Structure** | parcours KLV complet, troncature, octets illisibles, partitions (header/body/footer, état fermée/complète, chaînage `ThisPartition`/`PreviousPartition`, `FooterPartition`), Random Index Pack |
| **Essence** | nombre d'éléments image/son par piste, localisation du content package où une piste manque, éléments de taille 0 |
| **Index** | segments présents, continuité, total d'unités d'édition = nombre d'images |
| **Vidéo** | images manquantes (trous de PTS, avec timecode), doublons, DTS, nombre d'images vs durée, images anormalement petites, paquets corrompus |
| **Audio** | continuité de chaque piste (trous/chevauchements), durée alignée sur la vidéo |
| **Décodage** | décodage complet de toutes les pistes, erreurs ffmpeg, images décodées = images présentes |

Le rapport classe chaque contrôle en `OK` / `INFO` / `WARN` / `FAIL`, avec une explication, puis liste les problèmes localisés (temps, timecode, offset dans le fichier).

## Limites

- Les offsets sont en octets depuis le début de la header partition.
- Le timecode du rapport est dérivé du timecode de départ lu par ffprobe (00:00:00:00 sinon) ; la continuité de la piste timecode elle-même n'est pas contrôlée.
- Les mesures « image anormalement petite » sont des indices (images noires très compressées), pas des erreurs.
- Les messages de ffmpeg n'incluent pas toujours une position : ils sont listés sans timecode.
