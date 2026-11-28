# Rapport d'analyse : <titre du scénario>

> Modèle à compléter avec les résultats de **votre** capture de laboratoire. Les sections « Réponse » et « Règles »
> peuvent reprendre `report/response_procedure.md` et `docs/regles_detection.md` (générés par PyHunter).

## 1. Contexte et périmètre
- Date, durée, réseau de laboratoire (schéma, adresses IP, fuseaux horaires des machines).
- Machines : attaquant, cibles, système et services exposés.
- Données collectées : PCAP, auth.log, EVTX (nom, taille, **SHA-256** : voir le tableau « Evidence sources » du rapport).

## 2. Scénario d'attaque réalisé
Pour chaque action : heure de début/fin, outil et commande, objectif.

| Heure (UTC) | Action | Outil | Technique ATT&CK | Étape Kill Chain |
|---|---|---|---|---|
| | | | | |

## 3. Chronologie reconstruite
Coller la chronologie de `pyhunter analyze` (INC-001...). Pour chaque étape : règle, preuves (`pcap:N`, `auth.log:N`,
`evtx:N`), lecture de l'analyste.

## 4. Analyse
- Quelles règles ont détecté quoi, avec quel délai ? Lesquelles ont manqué, et pourquoi (voir blind spots) ?
- Faux positifs observés sur le trafic normal et réglages faits (`pyhunter tune`).
- Lien avec la **Cyber Kill Chain** (étapes atteintes) et **MITRE ATT&CK** (techniques).
- Enrichissement des IOC : résultats VirusTotal ou cache, limites.

## 5. Réponse à incident (NIST SP 800-61r2)
Détection et analyse, confinement, éradication, récupération, retour d'expérience. Adapter les étapes proposées à ce
qui a réellement été fait dans le laboratoire.

## 6. Limites et améliorations
Données de laboratoire, règles à seuil, fuseau horaire des journaux, aveugles connus, suite possible.

## Annexes
Règles de détection (`docs/regles_detection.md`), commandes exécutées, fichiers de preuves et empreintes.
