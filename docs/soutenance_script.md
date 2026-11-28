# Script de démonstration (soutenance, ~10 min)

Préparer avant : `pip install -e .`, VM de laboratoire éteintes ou isolées, `samples/vt_cache_demo.json` présent,
une capture réelle de laboratoire dans `samples/lab/`.

| Min | Action | Ce qu'on dit / ce que ça prouve |
|---|---|---|
| 0-1 | Présenter l'objectif | Outil hors ligne : PCAP + journaux en entrée, incident reconstruit en sortie. Ce n'est pas un SIEM. |
| 1-3 | `pyhunter analyze` sur la **capture réelle** du labo | Les alertes correspondent à ce qu'on a vraiment fait (nmap, hydra, RDP). Citer les preuves `pcap:N`, `auth.log:N`. |
| 3-4 | Ouvrir `report.html` | Chronologie, Kill Chain, liens ATT&CK, empreintes SHA-256 des preuves, procédure NIST. |
| 4-5 | `pyhunter coverage` | Techniques couvertes et lacunes, avec rappel mesuré. |
| 5-7 | `pyhunter test-rules --scenarios scenarios` puis `pyhunter blindspots` | Précision/rappel mesurés ; jusqu'où un attaquant peut ralentir avant que chaque règle devienne aveugle. |
| 7-8 | `pyhunter tune --rule BF-001 --scenarios scenarios` | Le réglage recommandé ferme la lacune sans faux positif. |
| 8-9 | Montrer une règle YAML et `pyhunter validate-rules` | Règles séparées du code, modifiables sans toucher au code. |
| 9-10 | Limites et suite | Données synthétiques ; faux positif connu de SCAN-002 (outil d'admin) ; format d'export SOAR non encore convenu avec le projet 3. |

Questions probables : pourquoi ce seuil ? (voir `docs/regles_detection.md` et `tune`) ; que ne détectez-vous pas ?
(blind spots) ; comment éviter de se faire bloquer par la limite VirusTotal ? (cache local, mode `--offline`).
