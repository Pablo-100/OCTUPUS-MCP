# OCTUPUS dans un SOC — guide d'intégration

Ce document décrit la couche SOC ajoutée à `mcp-threat-intel` : ce qu'elle
change pour l'analyste, comment la brancher à un SIEM (Wazuh en premier),
quelles garanties de sécurité elle conserve, et ce qui n'a **pas** été
vérifié.

## 1. Le problème qu'elle résout

Avant, OCTUPUS répondait à une question posée à la main : « que vaut cet
indicateur ? ». Un analyste SOC ne travaille pas ainsi. Il reçoit des
centaines d'alertes, dont la plupart sont du bruit, et doit décider **dans quel
ordre** les traiter, **lesquelles** ignorer, et **quoi écrire** dans le ticket.

| Corvée de l'analyste | Ce que fait OCTUPUS |
|---|---|
| Quelles alertes d'abord ? | File classée par priorité 0-100, avec les raisons du classement |
| La même alerte revient 40 fois | Rejeu ignoré (idempotence), répétitions fusionnées, la récurrence pèse dans la priorité |
| 80 % de bruit | Les faux positifs probables sortent de la file (onglet *Bruit*, jamais perdus) |
| « Déjà vu ? Qui a tranché ? » | Mémoire par indicateur : verdicts, listes blanche / de surveillance, autres alertes liées |
| Un faux positif jugé hier revient | Le verdict instruit la file : l'alerte suivante est classée bien plus bas, les alertes ouvertes portant le même indicateur sont reclassées |
| Onglets VirusTotal / AbuseIPDB / Shodan | Déjà fait, source par source, avec le TLP appliqué |
| Écrire le ticket | Note générée (FR/EN), prête à coller, sans modèle de langage |
| Passer la main au poste suivant | Relevé de poste : escalades sans propriétaire, à transmettre, actions en attente |
| « Propre hier, listé aujourd'hui » | Ré-évaluation périodique sur les feeds locaux (gratuite, sans divulgation) |
| Bloquer, mais pas à l'aveugle | Blocage **proposé**, jamais exécuté sans approbation nominative |

## 2. Architecture

```
 Sondes / journaux ──► Wazuh manager ──► alerte (niveau ≥ 7)
                                              │  integratord
                                              ▼
                              custom-octupus.py ── POST /api/v1/alerts?wait=25 ──┐
                                              ▲                                   ▼
        règles 0900-octupus_rules.xml ◄── événement                  ┌──────────────────────────┐
        (relèvent ou abaissent le niveau)  integration=octupus       │ soc/ingest   normalisation│
                                                                     │ soc/triage   enrichissement│──► core/pipeline
   Autres sources (SOAR, e-mail, ChatOps) ── POST /api/v1/alerts ──► │ soc/policy   priorité/décision│   (24 sources,
                                                                     │ soc/store    mémoire chiffrée │    TLP, SSRF, quotas)
   Analyste : onglet Triage ──────────────── /api/v1/* ────────────► └───────┬──────────────┘
   Claude Desktop : 3 outils MCP ────────────────────────────────────────────┤
                                                                             ▼
                          soc/sinks  ──► NDJSON (Wazuh localfile) · syslog CEF · webhook signé · TheHive
                                     ──► réponse approuvée : fichier de blocage · webhook SOAR/pare-feu
```

Un seul chemin d'enrichissement : chaque indicateur passe par
`core/pipeline.analyze_ioc()`, donc par les mêmes gardes que partout ailleurs
(garde SSRF, cloisonnement TLP, quotas, ordre d'interrogation). La couche SOC
ajoute de la **mémoire**, de la **déduplication** et de la **politique** ; elle
ne recalcule jamais un score.

## 3. Essai en cinq minutes (sans SIEM)

```bash
python scripts/bootstrap.py                 # feeds locaux, une fois
python dashboard/app.py                     # ouvre l'onglet Triage
python scripts/soc_demo.py --tlp AMBER      # sept alertes réalistes, rien ne sort du poste
```

Le scénario utilise des indicateurs **réels** tirés des feeds locaux (un C2
actif de Feodo, un hash MalwareBazaar) : il se rejoue hors ligne. Il montre un
C2 qui escalade avec un blocage proposé, un résolveur public écarté comme bruit,
une alerte purement interne qui n'interroge personne, un rejeu ignoré, une
répétition fusionnée, et une règle grave dont l'indicateur est propre (jamais
écartée d'office).

## 4. Brancher Wazuh

Vérifié par des tests contre le **script**, l'**API** et les **fichiers de
règles**, puis de bout en bout contre un Wazuh 4.14.11 en Docker (voir § 10).

**Laboratoire Docker** (`wazuh-docker` v4.14.11, `single-node`, OCTUPUS sur
l'hôte) : publier tous les ports Wazuh sur `127.0.0.1` ; côté OCTUPUS, rester sur
`127.0.0.1` et définir `SOC_ALLOWED_HOSTS=host.docker.internal` plus
`SOC_API_TOKENS` ; dans `config/wazuh_cluster/wazuh_manager.conf`, utiliser
`hook_url` = `http://host.docker.internal:8420/api/v1/alerts`. Copier les scripts
et les règles avec `docker compose cp`, avec les droits ci-dessous. HTTP n'est
acceptable ici que parce que le trafic ne quitte pas le poste.

1. **Côté OCTUPUS** — exposer le service avec un jeton par intégration :
   ```bash
   export SOC_BIND_HOST=0.0.0.0
   export SOC_ALLOWED_HOSTS=octupus.soc.example
   export SOC_API_TOKENS="wazuh:$(python -c 'import secrets;print(secrets.token_urlsafe(32))'),alice:..."
   export SOC_TLS_CERT=/etc/octupus/tls.crt SOC_TLS_KEY=/etc/octupus/tls.key
   python dashboard/app.py
   ```
   Le service **refuse de démarrer** hors de `127.0.0.1` sans jeton d'au moins
   24 caractères. Sans TLS il avertit : le jeton transiterait en clair.
2. **Côté manager Wazuh** — copier `integrations/wazuh/custom-octupus` et
   `custom-octupus.py` dans `/var/ossec/integrations/` (`chmod 750`, propriétaire
   `root:wazuh`), le bloc de `ossec-integration.xml` dans `ossec.conf`, et
   `0900-octupus_rules.xml` dans `/var/ossec/etc/rules/`. Redémarrer
   `wazuh-manager`.
3. **Contrôler** — `scripts/soc_demo.py --url https://octupus.soc.example:8420
   --token ...` doit remplir la file ; les événements `integration=octupus`
   apparaissent dans Wazuh avec les règles 100900-100903.

Ce que Wazuh reçoit en retour : un événement dont la règle **relève** le niveau
(12 pour *escalate*, 8 pour *investigate*) ou le **ramène à 0** (*faux positif
probable*). La décision est calculée par OCTUPUS ; Wazuh ne fait que la
refléter. Facultatif : `SOC_SINK_NDJSON=/var/ossec/logs/octupus-events.json` et
le `<localfile>` fourni renvoient aussi les **verdicts rendus dans
l'interface**.

Autres SIEM : tout ce qui sait envoyer du JSON en HTTP appelle
`POST /api/v1/alerts` ; tout ce qui lit du syslog lit le CEF
(`SOC_SINK_SYSLOG=siem:514/udp`) ; un SOAR reçoit le webhook signé
(`SOC_SINK_WEBHOOK`, en-tête `X-Octupus-Signature: sha256=<HMAC du corps>`).

## 5. API (`/api/v1`)

Authentification : `Authorization: Bearer <jeton>` (ou `X-Octupus-Token`).
Les requêtes à effet doivent déclarer `Content-Type: application/json`
(règle du tableau de bord contre le CSRF, y compris pour `DELETE`).

| Méthode | Route | Rôle |
|---|---|---|
| POST | `/alerts?wait=<s>` | Dépose une alerte (Wazuh, générique, texte) ou `{"alerts":[…]}` (200 max). `wait` attend l'enrichissement (60 s max). 202 nouvelle · 200 rejeu / fusion / ignorée |
| GET | `/queue?view=open\|noise\|closed\|all&min_priority=&limit=` | File classée + compteurs |
| GET | `/alerts/{id}` | Détail : enrichissement, raisons, actions, historique, notes |
| POST | `/alerts/{id}/claim` · `/notes` · `/verdict` · `/tlp` | Prendre · annoter · juger (`true_positive`, `false_positive`, `benign`, `needs_info`, option `list`: `allow`/`watch`) · relever le TLP |
| GET | `/alerts/{id}/note?lang=fr&format=text\|markdown\|json` | Note de ticket |
| GET | `/actions?status=proposed` · POST `/actions/{id}/approve\|reject` | Réponses proposées / décision |
| GET | `/handoff?hours=12&lang=fr&format=json\|text\|markdown` | Relevé de poste |
| GET·POST·DELETE | `/lists/allow` · `/lists/watch` | Listes de l'organisation |
| POST | `/enrich` | Enrichissement sans alerte (20 indicateurs max) |
| GET | `/stats` · `/health` | Chiffres de la file · sonde (aucune donnée sensible) |

Format générique : `{"source","alert_id","title","severity"(0-15, 0-100 ou
low/medium/high/critical),"asset":{"name","ip"},"indicators":[…],"text","tlp"}`.

```bash
curl -s -X POST "$OCTUPUS/api/v1/alerts?wait=20" -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"title":"Phishing click","severity":"high","asset":"laptop-7",
          "text":"user clicked hxxp://bad-actor.example.net/login from 45.9.148.17"}'
```

## 6. Politique de triage

Fonction pure (`soc/policy.py`), déterministe, refaisable à la main.

```
poids(indicateur) = score × (0,6 + 0,4 × confiance)           # un score peu fondé pèse moins
                    plancher 85 si désigné par une liste curée (Feodo, URLhaus, MalwareBazaar…)
                    plancher 85 si déjà confirmé ici · 70 si en surveillance
                    × 0,2 si déjà jugé faux positif ici · 0 si en liste blanche
priorité = 0,75 × poids(pire indicateur) + 0,25 × (gravité de la règle / 15 × 100)
           + 10 actif critique + min(8, 2 × répétitions)         (borné à 100)
```

| Décision | Condition |
|---|---|
| `escalate` | priorité ≥ 75, **ou** indicateur confirmé ici / en surveillance / désigné par une liste curée |
| `investigate` | priorité ≥ 40 |
| `likely_false_positive` | priorité < 20, verdicts fiables (confiance ≥ 40 %) ou liste blanche, règle de gravité < 10, **aucun** verdict en mode dégradé |
| `review` | le reste |

Garde-fous : une règle grave n'est jamais écartée d'office ; un verdict issu du
mode dégradé n'écarte jamais une alerte ; la liste blanche et le faux positif
connu l'emportent sur une liste curée. Chaque point du calcul est une *raison*
lisible (EN/FR) dans le détail de l'alerte.

## 7. Réponse : proposer, jamais exécuter

Pour une alerte `escalate`, OCTUPUS **propose** le blocage des IP / domaines /
URL dont le score ≥ 80 et la confiance ≥ 50 %, ou désignés par une liste curée
(Feodo, URLhaus, MalwareBazaar…) même sous ces seuils. Sont exclus d'office : liste
blanche (dure ou souple), infrastructure partagée (CDN, cloud), adresses non
routables. L'exécution exige l'approbation d'un analyste identifié ; elle
**revérifie** la cible, puis :

* ajoute la cible au fichier `SOC_BLOCKLIST_FILE` (défaut `reports/blocklist.txt`,
  une entrée par ligne — à publier comme alias d'URL table pfSense/OPNsense, ou
  comme liste CDB Wazuh) ;
* et/ou notifie `SOC_RESPONDER_WEBHOOK` (action, cible, alerte, approbateur).

Chaque décision est tracée dans la table d'audit. Claude Desktop ne peut ni
approuver, ni juger, ni inscrire en liste (aucun outil MCP ne le permet ; un test
le vérifie).

## 8. Sécurité : ce qui change, ce qui ne change pas

Le projet défendait « écoute sur 127.0.0.1 uniquement ». Brancher un SIEM
oblige à écouter ailleurs ; ce n'est acceptable qu'avec les contrôles suivants,
tous testés :

| Risque | Contrôle |
|---|---|
| Service exposé sans authentification | Refus de démarrer hors bouclage sans jeton ≥ 24 car. ; comparaison à temps constant ; un jeton par analyste / intégration, donc un audit nominatif |
| DNS rebinding | Un nom distant n'est accepté que déclaré (`SOC_ALLOWED_HOSTS`) **et** sur présentation d'un jeton qu'une page hostile ne connaît pas ; tout autre nom reste refusé (403) |
| CSRF / requêtes inter-sites | Inchangé : Origin, Sec-Fetch-Site, `application/json` exigé |
| Jeton sur le réseau | TLS natif (`SOC_TLS_CERT/KEY`, ≥ TLS 1.2) ou proxy TLS ; avertissement sinon |
| **Texte écrit par l'attaquant** (User-Agent, URL, nom de fichier dans un journal) | Un champ de journal ne peut jamais désigner un fichier local (le typage ne touche pas au disque) ; tout ce qui est rendu à Claude repasse par `core/sanitizer.py` ; l'UI échappe toute valeur |
| Fuite d'un indicateur interne | Adresses privées, plages `SOC_INTERNAL_NETWORKS`, domaines `SOC_INTERNAL_DOMAINS` et noms internes ne sont **jamais** envoyés : ils restent du contexte |
| Classification | TLP par défaut `SOC_DEFAULT_TLP` (GREEN) ; groupes de règles sensibles → AMBER ; le TLP d'une alerte se relève, **jamais** ne se baisse ; illisible = RED |
| Données au repos | Alertes et indicateurs AMBER/RED **chiffrés** (même clé que le cache) ; indicateurs retrouvés par HMAC, pas par valeur ; brut des alertes non conservé par défaut (`SOC_STORE_RAW`) ; rétention 90 jours (les verdicts survivent : c'est de la connaissance) |
| Fuite via le retour vers le SIEM | `SOC_SINK_MAX_TLP` (AMBER par défaut) : au-delà, l'événement reste dans la base locale ; RED ne sort jamais |
| Boucle d'intégration | Les alertes du groupe `octupus` sont écartées côté script **et** côté serveur |
| Réponse automatique erronée | Jamais automatique ; cible revérifiée ; audit nominatif |

Limite assumée : le nom d'analyste affiché dans l'interface locale
(`X-Analyst`) est déclaratif, pas authentifié. L'audit nominatif s'obtient avec
un jeton par analyste.

## 9. Variables d'environnement

| Variable | Défaut | Rôle |
|---|---|---|
| `SOC_BIND_HOST` / `SOC_PORT` | `127.0.0.1` / `8420` | Écoute |
| `SOC_ALLOWED_HOSTS` | — | Noms distants acceptés (avec jeton) |
| `SOC_API_TOKEN` / `SOC_API_TOKENS` | — | Jeton unique (acteur `api`) / `nom:jeton,…` |
| `SOC_TLS_CERT` / `SOC_TLS_KEY` | — | TLS natif |
| `SOC_DEFAULT_TLP` | `GREEN` | TLP des indicateurs d'alerte |
| `SOC_SENSITIVE_RULE_GROUPS` | — | Groupes de règles forcés en AMBER |
| `SOC_INTERNAL_NETWORKS` / `SOC_INTERNAL_DOMAINS` | — | Réseaux / domaines internes en plus des plages privées |
| `SOC_CRITICAL_ASSETS` | — | Sous-chaînes de noms ou IP d'actifs critiques |
| `SOC_WORKERS`, `SOC_REUSE_MINUTES`, `SOC_DEDUP_MINUTES`, `SOC_MAX_IOCS_PER_ALERT` | 3, 15, 60, 15 | Parallélisme, réutilisation d'un verdict, fenêtre de fusion, budget |
| `SOC_RESCORE_MINUTES` | `30` | Ré-évaluation sur feeds locaux (0 = off) |
| `SOC_STORE_RAW` | `false` | Conserver le brut de l'alerte |
| `SOC_DB_PATH`, `SOC_BLOCKLIST_FILE` | `cache/soc.db`, `reports/blocklist.txt` | Fichiers |
| `SOC_SINK_NDJSON`, `SOC_SINK_SYSLOG`, `SOC_SINK_WEBHOOK`, `SOC_SINK_WEBHOOK_SECRET` | — | Canaux de retour |
| `SOC_THEHIVE_URL`, `SOC_THEHIVE_KEY` | — | Création d'alertes TheHive 5 |
| `SOC_RESPONDER_WEBHOOK` | — | Notification d'une réponse approuvée |
| `SOC_SINK_MAX_TLP` | `AMBER` | Plafond de diffusion vers le SIEM |
| `SOC_FIM_PATHS` | — | Racines surveillées, séparées par des virgules (vide = FIM éteint) |
| `SOC_FIM_INTERVAL_MINUTES` / `SOC_FIM_MASS_THRESHOLD` | `60` / `100` | Intervalle des passages / fichiers modifiés = modification de masse |
| `SOC_FIM_EXCLUDE` / `SOC_FIM_ALERT_ON_BASELINE` | — / `false` | Motifs ignorés / signaler le risque dès la référence |

## 10. Ce qui n'est pas vérifié, et ce qui manque

* **Wazuh : validé en laboratoire** (4.14.11, Docker, un nœud, 29/11/2026). Une
  force brute SSH **simulée par des lignes de journal** a déclenché la règle 5712,
  OCTUPUS a escaladé l'alerte (priorité 80,4) et la règle 100901 (niveau 12) est
  revenue et a été indexée. Validé aussi avec un agent Wazuh dans un conteneur
  victime (`lab/`) : force brute SSH réelle depuis un conteneur attaquant (règles
  5712 et 5551, priorité 53, règle 100902 en retour). Non couverts : agent sur
  un poste physique, TLS entre Wazuh et OCTUPUS, retour des verdicts (canal
  NDJSON), charge.
* **Aucune instance TheHive, SOAR ou pare-feu réelle n'a été utilisée.** Les
  corps TheHive / CEF / webhook sont testés ; leur acceptation par ces produits
  ne l'est pas.
* Le temps gagné affiché (`estimated_minutes_saved`) applique l'estimation du
  cahier des charges (≈ 50 min par indicateur à la main), qui est **une
  estimation interne, pas une mesure**. Une vraie mesure demande un chronométrage
  avant / après sur des analystes.
* Pas de haute disponibilité (SQLite local, un processus), pas de multi-tenant,
  jetons statiques sans expiration ni rotation automatique, pas de SSO.
* L'interface de triage a été utilisée dans un navigateur pendant la
  démonstration de laboratoire ; son rendu n'est pas couvert par les tests
  automatisés.
* **Défaut connu** : juger une alerte « Bénin » ou « Faux positif » la ferme
  mais laisse son blocage proposé approuvable.
* La priorité est une formule d'analyste, **auditable mais pas calibrée** :
  seuils et poids sont des choix, à ajuster sur des alertes réelles.

## 11. Surveillance de l'intégrité des fichiers (FIM)

Tout fichier nouveau ou modifié est un signal potentiel : exécutable déposé
dans un dossier temporaire, binaire système remplacé, persistance ajoutée,
centaines de documents rechiffrés. `soc/fim.py` les voit et les confie au
triage ; l'analyste les retrouve dans la même file, classés et expliqués.

Sur les machines qui ont un agent Wazuh, `syscheck` fait déjà ce travail en
temps réel et ses alertes arrivent par l'intégration du § 4 (les empreintes
`syscheck.*_after` sont déjà lues). Le moniteur intégré sert aux machines sans
agent, aux démonstrations et aux déploiements autonomes.

```bash
python scripts/fim_scan.py C:/Users/moi/Downloads D:/partage      # un passage
# ou, en continu, avec le tableau de bord :
export SOC_FIM_PATHS="/tmp,/usr/bin,/etc"  SOC_FIM_INTERVAL_MINUTES=15
python dashboard/app.py
```

**Pourquoi ce n'est pas « tout hacher et tout chercher en ligne »**

| Piège | Réponse |
|---|---|
| La première exécution produit 80 000 « nouveaux fichiers » | Le premier passage sur une racine établit la référence **sans alerte** (option `SOC_FIM_ALERT_ON_BASELINE`) |
| Relire tout le disque à chaque passage | Taille et date inchangées : le fichier n'est pas relu ; lecture par blocs de 64 Ko, sans limite de taille |
| Envoyer le hash de chaque fichier d'un poste à des tiers | **Deux étages.** Tout hash nouveau ou changé est comparé gratuitement aux feeds locaux ; seuls les changements **à risque** deviennent des alertes, donc seuls leurs hash peuvent partir (selon le TLP de la politique). Un document ordinaire est enregistré, jamais signalé |
| Un disque démonté = 40 000 « supprimés » | Racine absente ou dossier illisible : aucune suppression déclarée |
| Chiffrement en cours par un rançongiciel | Au-delà de `SOC_FIM_MASS_THRESHOLD` modifications en un passage : **une seule** alerte critique (règle 14, T1486), escaladée d'office |
| Un fichier dont aucune source ne connaît le hash passe pour sain | Un hash inconnu n'est **pas** une preuve d'innocuité (tout binaire neuf l'est) : il ne dilue plus le signal du SIEM |
| Contenu et chemins sensibles | Le contenu ne quitte jamais le poste, rien n'est exécuté, les liens symboliques ne sont pas suivis ; chemins scellés et contenu représenté par un condensat à clé (jamais le SHA-256 nu) dans la base |
| Horloge à ~15 ms sous Windows | Les suppressions se détectent par un compteur de passages, pas par la date (test de non-régression) |

Ce qui est signalé : exécutable nouveau dans une zone de persistance (démarrage,
cron, systemd) ou système (12), dans un dossier temporaire ou de téléchargement
(10), binaire système ou persistance modifié (12 / 11), exécutable déguisé en
document ou image (12), fichier de configuration modifié (8), suppression d'un
fichier système (9), hash connu de MalwareBazaar où que ce soit (14).
`GET /api/v1/fim/status` donne l'état ; `POST /api/v1/fim/scan` lance un passage.

Limites assumées : passages **périodiques**, pas de surveillance temps réel (une
alerte arrive au plus tard à l'intervalle suivant ; `watchdog` ou `syscheck` en
temps réel sont la suite logique) ; la modification de masse se mesure en nombre
de fichiers, pas par l'entropie du contenu ; les zones sensibles sont des
chemins types Windows et Linux, à compléter pour un environnement particulier ;
un attaquant qui remet la date d'un fichier modifié à l'identique **et** garde
la même taille échappe à l'économie de relecture (un hachage complet périodique
serait la parade, non implémenté).

## 12. Écarts avec le cahier des charges (§ 3.4)

Étaient exclus et ne le sont plus : *interface web*, *intégration SIEM / SOAR*
(en perspective d'évolution). Reste exclu : *réponse à incident automatisée* —
une réponse n'est proposée qu'à un analyste qui l'approuve. Le rapport de
soutenance doit refléter ce périmètre et le modèle de menace du § 8.
