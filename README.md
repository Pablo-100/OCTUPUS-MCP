<p align="center">
  <img src="image/octupus.png" alt="Logo OCTUPUS" width="170">
</p>

<h1 align="center">OCTUPUS MCP</h1>

<p align="center">
  <b>Développement d'un serveur MCP intelligent de Threat Intelligence,<br>avec un poste de triage SOC branché sur Wazuh</b>
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-12%20outils-6E56CF">
  <img alt="Connecteurs" src="https://img.shields.io/badge/connecteurs-24%20sur%205%20niveaux-00b8d4">
  <img alt="Tests" src="https://img.shields.io/badge/tests-1137-2ea043">
  <img alt="Wazuh" src="https://img.shields.io/badge/Wazuh-4.14.11%20(labo)-005571">
  <img alt="Usage" src="https://img.shields.io/badge/usage-acad%C3%A9mique-lightgrey">
</p>

<p align="center">
  <img src="docs/images/tableau-de-bord.png" alt="Tableau de bord OCTUPUS : analyse d'une adresse IP, score 75 sur 100" width="850">
</p>

| | |
|---|---|
| **Cadre** | Projet académique, cycle ingénieur Cybersécurité, TEK-UP, 2026 — 2027 |
| **Matières** | *Cyber OPS* et *Art de Protection du Secret* |
| **Encadrant** | M. Tarek Hdiji |
| **Réalisé par** | TBINI Mustapha Amin · YACCOUBI Med Aziz · BEN MOHRA Rayen |

---

## Table des matières

1. [Présentation](#1-présentation)
2. [Vocabulaire](#2-vocabulaire)
3. [Fonctionnalités](#3-fonctionnalités)
4. [Environnement et technologies](#4-environnement-et-technologies)
5. [Architecture](#5-architecture)
6. [Sources de renseignement](#6-sources-de-renseignement)
7. [Calcul du score](#7-calcul-du-score)
8. [Protection du secret](#8-protection-du-secret)
9. [Installation](#9-installation)
10. [Utilisation](#10-utilisation)
11. [Les 12 outils MCP](#11-les-12-outils-mcp)
12. [Poste d'analyste SOC](#12-poste-danalyste-soc)
13. [Intégration avec Wazuh](#13-intégration-avec-wazuh)
14. [Laboratoire Docker et démonstration](#14-laboratoire-docker-et-démonstration)
15. [Tests et performance](#15-tests-et-performance)
16. [Dépannage](#16-dépannage)
17. [Difficultés rencontrées](#17-difficultés-rencontrées)
18. [Limites et feuille de route](#18-limites-et-feuille-de-route)
19. [Documentation, cadre d'usage et références](#19-documentation-cadre-dusage-et-références)

---

## 1. Présentation

### Le problème

Quand un analyste reçoit un indicateur suspect, il ouvre VirusTotal, AbuseIPDB,
Shodan, plusieurs listes noires, recopie les résultats, les compare puis rédige.
Nous estimons ce travail à **environ 50 minutes par indicateur** (estimation
interne, non mesurée). Trois conséquences :

- **fatigue d'alerte** : les alertes s'accumulent et sont traitées vite ;
- **divulgation involontaire** : chaque recherche chez un tiers lui révèle notre intérêt ;
- **résultats inégaux** : une source oubliée change la conclusion.

### La solution

OCTUPUS reçoit un indicateur ou une alerte, interroge les sources du plus
discret au plus exposé, calcule un **score de menace de 0 à 100** par une formule
fixe, explique chaque point, puis prépare le dossier. Il est accessible de trois
façons : un **tableau de bord web**, un **serveur MCP** (utilisable depuis Claude
Desktop) et une **API REST** pour le SIEM.

```mermaid
flowchart LR
    A["1 · Signaler<br/>indicateur ou alerte"] --> B["2 · Vérifier<br/>validité et TLP"]
    B --> C["3 · Interroger<br/>les sources"]
    C --> D["4 · Calculer<br/>score et confiance"]
    D --> E["5 · Décider<br/>l'humain approuve"]
```

### Les principes

1. **Le score n'est jamais calculé par une IA.** Le modèle de langage est un client qui reçoit un résultat.
2. **Aucun fichier n'est envoyé.** Seules des empreintes et des indicateurs peuvent sortir.
3. **Chaque requête évitée est une divulgation évitée.**
4. **L'outil propose, l'analyste décide.** Aucune réponse automatique.

---

## 2. Vocabulaire

| Terme | Signification |
|---|---|
| **Threat Intelligence** | Renseignement sur les menaces : qui est dangereux, et pourquoi |
| **IOC** | Indicateur de compromission : IP, domaine, URL ou empreinte suspecte |
| **SOC** | Centre qui surveille la sécurité et traite les alertes |
| **SIEM** | Logiciel qui collecte les journaux et lève les alertes (ici Wazuh) |
| **MCP** | *Model Context Protocol* : protocole qui permet à un assistant IA d'appeler des outils |
| **LLM** | Modèle de langage derrière l'assistant (ex. Claude) |
| **TLP** | *Traffic Light Protocol* : code couleur de diffusion d'une information |
| **SSRF** | Attaque qui pousse un programme à interroger le réseau interne |
| **C2** | Serveur de commande et contrôle d'un logiciel malveillant |
| **CVE / KEV** | Numéro d'une vulnérabilité / liste de celles exploitées en conditions réelles |
| **MITRE ATT&CK** | Catalogue des techniques d'attaque (T1110, T1071…) |
| **FIM** | Surveillance de l'intégrité des fichiers |

---

## 3. Fonctionnalités

| Domaine | Fonctions |
|---|---|
| **Analyse d'indicateurs** | IPv4/IPv6, domaine, URL, MD5, SHA-1, SHA-256 |
| **Analyse locale** | fichier (empreintes), exécutable PE (sans exécution), capture `.pcap`/`.pcapng`, CSV en masse |
| **Renseignement** | 24 connecteurs, MITRE ATT&CK, croisement CVE × CISA KEV × Exploit-DB |
| **Restitution** | score et confiance expliqués, rapport PDF, exports JSON, CSV, STIX 2.1 |
| **Confidentialité** | TLP, garde SSRF, cache chiffré, indicateurs internes jamais envoyés |
| **SOC** | file de triage priorisée, dédoublonnage, mémoire des verdicts, note de ticket, relève de poste, blocage proposé |
| **Intégrations** | Wazuh, API `/api/v1`, NDJSON, syslog CEF, webhook signé, TheHive |
| **Assistant IA** | 12 outils MCP, dont 3 pour le triage |
| **Surveillance** | intégrité de fichiers par passages périodiques |

<table>
  <tr>
    <td width="50%"><img src="docs/images/analyse-masse.png" alt="Analyse en masse : cinq indicateurs classés"></td>
    <td width="50%"><img src="docs/images/analyse-statique.png" alt="Analyse statique d'un exécutable sans exécution"></td>
  </tr>
  <tr>
    <td align="center"><i>Analyse en masse, triée par menace</i></td>
    <td align="center"><i>Analyse statique : le fichier n'est jamais exécuté</i></td>
  </tr>
</table>

---

## 4. Environnement et technologies

### Environnement de développement et de démonstration

| Élément | Détail |
|---|---|
| Poste | Intel Core i5-11320H (4 cœurs, 8 threads), 16 Go de RAM |
| Système | Windows 11 |
| Python | 3.11.9 |
| Conteneurs | Docker Desktop (WSL 2), moteur 29.8.0, Compose 5.5.1 |
| SIEM | Wazuh 4.14.11 : manager, indexer, dashboard |
| Machines du labo | Ubuntu 22.04 (victime et attaquant) |
| Client MCP | Claude Desktop |

### Bibliothèques

| Rôle | Bibliothèques |
|---|---|
| Protocole | `mcp` (SDK 2.x), `pydantic` |
| Réseau | `aiohttp`, `certifi`, `dnspython`, `requests` |
| Scraping | `beautifulsoup4`, `lxml` |
| Analyse de fichiers | `scapy`, `pyshark`, `pefile`, `python-magic` |
| Secrets et chiffrement | `cryptography`, `keyring`, `python-dotenv` |
| Rapports | `reportlab` |
| Qualité | `pytest`, `pytest-asyncio`, `pyflakes`, `coverage` |
| Interface | HTML, CSS, JavaScript, **sans bibliothèque externe** |

---

## 5. Architecture

### Vue d'ensemble

```mermaid
flowchart TD
    CD["Claude Desktop<br/>client MCP"] -- "JSON-RPC, stdio" --> SRV
    DASH["Tableau de bord<br/>127.0.0.1:8420"] --> SRV
    WZ["Wazuh<br/>alertes de niveau 7 et plus"] -- "API /api/v1 + jeton" --> SOC

    subgraph POSTE["Poste de l'analyste"]
        SOC["soc/<br/>triage, politique, mémoire"] --> PIPE
        SRV["server.py<br/>point d'entrée des outils"] --> PIPE
        PIPE["core/pipeline<br/>analyze_ioc()"] --> MGR["core/source_manager<br/>24 connecteurs"]
        MGR --> GARDES["Gardes<br/>TLP, SSRF"]
        GARDES --> HTTP["core/http_client<br/>sortie HTTP centralisée"]
        MGR --> CACHE[("Cache SQLite chiffré")]
        PIPE --> CORR["tools/correlator<br/>score déterministe"]
        SOC --> MEM[("Mémoire SOC")]
    end

    HTTP --> EXT["Sources externes"]
```

### Les couches

| Couche | Composants |
|---|---|
| Utilisateurs | analyste SOC, assistant IA, SIEM |
| Interfaces | tableau de bord, protocole MCP, API REST |
| Orchestration | `server.dispatch()`, `core/pipeline`, `soc/` |
| Métier et gardes | `source_manager`, `correlator`, `mitre`, `tlp`, `validators`, `sanitizer` |
| Données locales | cache chiffré, mémoire SOC, feeds, journal |
| Extérieur | feeds, API, pages web, DNS, RDAP |

### Trajet d'une analyse

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as server.dispatch
    participant P as pipeline
    participant M as source_manager
    participant X as Sources
    participant R as correlator

    C->>S: outil, indicateur, TLP
    S->>P: analyze_ioc()
    P->>P: validation, garde SSRF, TLP
    P->>M: collect()
    loop niveau par niveau, jusqu'à verdict suffisant
        M->>X: requêtes en parallèle
        X-->>M: verdicts
    end
    M-->>P: rapport de collecte
    P->>R: correlate()
    R-->>P: score, confiance, ajustements
    P-->>C: verdict expliqué et MITRE
```

### Modèle objet du cœur

```mermaid
classDiagram
    class IOC {
        +str value
        +IOCType type
        +TLPLevel tlp
        +dict companions
    }
    class SourceResult {
        +str source
        +SourceLevel level
        +str status
        +float score
        +datetime observed_at
        +list evidence
    }
    class Analysis {
        +IOC ioc
        +float score
        +float confidence
        +str band
        +list results
        +list adjustments
        +bool degraded
    }
    Analysis --> IOC : porte sur
    Analysis o-- SourceResult : agrège
```

### Organisation du dépôt

```
server.py                 serveur MCP : 9 outils d'analyse + 3 de triage
config.py                 poids, demi-vies, durées de cache, quotas, plages SSRF
core/                     validators, sanitizer, tlp, http_client, rate_limiter,
                          source_manager, pipeline, degraded_mode, narrator, journal
tools/                    correlator, mitre, analyseurs (fichier, pcap, statique),
                          bulk, report, feeds, vuln_enrichment
tools/apis/               connecteurs API et feeds
tools/scrapers/           connecteurs par lecture de pages
cache/database.py         cache SQLite chiffré
dashboard/                serveur web local, exports, interface statique
soc/                      ingest, triage, policy, store, api, auth, sinks,
                          notes, fim, mcp_tools
integrations/wazuh/       script d'intégration, règles, bloc de configuration
lab/                      Docker : victime web01 et attaquant
scripts/                  bootstrap, demo, soc_demo, demo_attack, fim_scan
tests/                    suite de tests (dont tests/soc/)
docs/                     documentation et images
```

---

## 6. Sources de renseignement

### Les cinq niveaux

```mermaid
flowchart LR
    N0["0 · Cache"] --> N1["1 · Feeds locaux"] --> N2["2 · Scraping"] --> N3["3 · API ouvertes"] --> N4["4 · API avec clé"] --> N5["5 · API à quota"]
```

| Niveau | Nombre | Sources |
|---|---|---|
| 0 · Cache | — | SQLite chiffré |
| 1 · Feeds locaux | 4 | Feodo Tracker, Spamhaus DROP, URLhaus, MalwareBazaar |
| 2 · Scraping | 4 | CyberCrime Tracker, Hybrid Analysis *(clé)*, Malpedia, URLVoid |
| 3 · API ouvertes | 11 | CAPE Sandbox, DNSBL, MalShare *(clé)*, MalwareBazaar *(clé)*, OpenPhish, PassiveDNS, PhishTank, RDAP, Shodan InternetDB, ThreatFox *(clé)*, URLhaus *(clé)* |
| 4 · API avec clé | 2 | GreyNoise, AlienVault OTX |
| 5 · API à quota | 3 | AbuseIPDB, Shodan, VirusTotal |

Soit **24 connecteurs pour 22 sources distinctes**. Cinq scrapers supplémentaires
sont désactivés car les sites bloquent l'accès (Talos, IPVoid, MXToolbox,
Any.run, Joe Sandbox).

- Dans un même niveau, les sources sont interrogées **en parallèle**.
- La collecte **s'arrête tôt** quand le verdict est suffisamment établi : au moins trois réponses couvrant assez de poids, et un signal net.
- MalwareBazaar et URLhaus existent en feed et en API : **une source n'a qu'une voix** dans le calcul.

### Poids dans le score

| Poids | Sources |
|---|---|
| 25 | VirusTotal |
| 20 | Feodo, URLhaus, MalwareBazaar, Spamhaus, AbuseIPDB |
| 15 | AlienVault OTX |
| 12 | DNSBL, PassiveDNS |
| 10 | ThreatFox, PhishTank, OpenPhish, RDAP, CISA KEV |
| 8 | Hybrid Analysis, CAPE Sandbox |
| 7 | MalShare, URLVoid, CyberCrime Tracker, Malpedia |
| 5 | Shodan, Shodan InternetDB, GreyNoise, NVD |

Ces poids sont des **choix d'analyste** (`config.py`), pas des mesures.

### Vulnérabilités

Chaque CVE découverte sur une adresse est croisée avec **CISA KEV** (exploitée ?),
**Exploit-DB** (exploit public ?) et **NVD** (gravité). Une machine vulnérable est
une victime possible, pas forcément un attaquant.

### Quotas et durées de cache

| Élément | Valeur |
|---|---|
| VirusTotal | 4 requêtes par minute, 500 par jour |
| AbuseIPDB | 1000 par jour |
| Scraping | 2 à 3 s entre deux requêtes sur un même site, `robots.txt` consulté |
| Compteurs | persistés : un redémarrage ne les remet pas à zéro |
| Cache d'un résultat positif | IP 6 h · domaine et URL 24 h · empreinte 30 jours |
| Cache d'un « inconnu » | IP 1 h · domaine et URL 2 h · empreinte 6 h |
| Rétention | 90 jours |

### Quand une source ne répond pas

Elle ne pèse sur aucun score, et la raison est affichée :

| Nature | Signification |
|---|---|
| `unreachable` | site en panne ou réseau coupé |
| `auth_required` | une clé est désormais exigée |
| `quota_exceeded` | forfait ou cadence dépassés |
| `layout_changed` | la page a changé, le connecteur doit être corrigé |

**Mode dégradé** : sans Internet, l'outil utilise le cache (même expiré, avec son
âge) et les feeds locaux, sous une bannière explicite. Aucune donnée n'est simulée.

---

## 7. Calcul du score

```
Score     = 100 × Σ(poids × verdict × fraîcheur) / Σ(poids)     sources ayant répondu
fraîcheur = 0,5 ^ (âge en jours / demi-vie)
Confiance = couverture × concordance × ampleur × temporel
```

| Facteur de confiance | Ce qu'il mesure |
|---|---|
| Couverture | part du poids interrogé qui a répondu |
| Concordance | accord entre les sources qui se prononcent |
| Ampleur | `min(1, sources ayant répondu / 3)` |
| Temporel | part des observations datées (de 0,60 à 1) |

**Demi-vies** : IP 3 jours · domaine et URL 7 jours · empreinte : aucune décroissance
(un fichier malveillant le reste).

### Corrections, toutes tracées

```mermaid
flowchart TD
    S["Liste étroite sans résultat :<br/>poids × 0,25"] --> B["Score brut"]
    B --> W["Liste blanche :<br/>plafond à 10"]
    W --> G["Scanner de masse (GreyNoise) :<br/>− 15 points"]
    G --> P["Désigné par une liste curée :<br/>minimum 75"]
    P --> F["Score final, de 0 à 100"]
```

La liste blanche a deux niveaux : *dure* (résolveurs publics, le plafond
l'emporte) et *souple* (plages cloud et CDN, le plafond cède devant une liste
curée).

### Classement

| Score | Classement | Action recommandée |
|---|---|---|
| 0 – 19 | bénin | aucune action |
| 20 – 39 | suspect faible | surveillance passive |
| 40 – 59 | suspect | investigation complémentaire |
| 60 – 79 | probablement malveillant | blocage après validation d'un analyste |
| 80 – 100 | malveillant confirmé | blocage et recherche de compromission |

Ce sont des **recommandations** affichées : rien n'est bloqué automatiquement.

---

## 8. Protection du secret

Interroger une source, c'est lui révéler qu'on s'intéresse à un indicateur.

### Les exigences

| Réf. | Exigence | Réalisation |
|---|---|---|
| REQ-S-01 | Aucun contenu de fichier transmis | empreintes calculées localement ; aucune fonction d'envoi |
| REQ-S-02 | Aucun secret dans le code ou Git | `.env` ignoré, règles gitleaks |
| REQ-S-03 | Cloisonnement TLP strict | contrôle avant chaque requête (`core/tlp.py`) |
| REQ-S-04 | Résistance à l'injection de prompt | texte neutralisé, score hors du modèle |
| REQ-S-05 | Garde SSRF | validation des adresses (`core/validators.py`) |
| REQ-S-06 | SHA-256 comme identifiant pivot | MD5 et SHA-1 en recherche seulement |
| REQ-S-07 | Cache chiffré au repos | Fernet (AES et HMAC), clé dans le trousseau système |
| REQ-S-08 | Traçabilité complète | chaque point du score est expliqué |

### TLP

| Niveau | Comportement |
|---|---|
| `CLEAR` | toutes les sources |
| `GREEN` | toutes les sources, chaque requête journalisée |
| `AMBER` | aucune source externe : cache et feeds locaux |
| `RED` | aucune sortie réseau, ni DNS, ni test de connexion |

Un niveau illisible est traité comme `RED`.

<p align="center">
  <img src="docs/images/analyse-amber.png" alt="Analyse en TLP AMBER : sources externes bloquées" width="700">
</p>

### Menaces et gardes

| Menace | Garde |
|---|---|
| SSRF (ex. `169.254.169.254`) | adresses internes et réservées refusées, redirections revalidées |
| Injection de prompt cachée dans une source | texte neutralisé ; le chiffre ne dépend pas du modèle |
| DNS rebinding contre le tableau de bord | en-tête `Host` vérifié |
| CSRF depuis une page web | `Origin` et `Sec-Fetch-Site` vérifiés, type de contenu imposé |
| Appel non autorisé de l'API | jeton obligatoire hors de `127.0.0.1` |
| Fuite d'un indicateur interne | réseaux et domaines internes jamais envoyés |

### Rédaction externe (optionnelle)

Un module peut faire rédiger le résumé par un modèle distant. Il est **désactivé
par défaut**, bloqué en `AMBER` et `RED`, et n'a aucun effet sur le score.

---

## 9. Installation

**Prérequis :** Python 3.11 ou plus, Git. Docker Desktop seulement pour le laboratoire.

```bash
git clone https://github.com/Pablo-100/OCTUPUS-MCP.git
cd OCTUPUS-MCP

python -m venv .venv
.venv\Scripts\activate            # Windows
source .venv/bin/activate         # Linux / macOS

pip install -r requirements.txt
cp .env.example .env              # puis renseigner les clés souhaitées
python scripts/bootstrap.py       # télécharge les feeds locaux
python dashboard/app.py           # http://127.0.0.1:8420
```

### Clés d'API (toutes facultatives)

Le serveur fonctionne sans clé. Les clés ajoutent des sources.

| Variable dans `.env` | Service |
|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal |
| `ABUSEIPDB_API_KEY` | AbuseIPDB |
| `SHODAN_API_KEY` | Shodan |
| `OTX_API_KEY` | AlienVault OTX |
| `GREYNOISE_API_KEY` | GreyNoise |
| `ABUSECH_AUTH_KEY` | URLhaus, MalwareBazaar, ThreatFox (API) |
| `MALSHARE_API_KEY` | MalShare |
| `HYBRID_ANALYSIS_API_KEY` | Hybrid Analysis |
| `PHISHTANK_APP_KEY` | PhishTank (augmente le débit) |

### Vérifier l'installation

```bash
python scripts/demo.py --inventory      # sources détectées et configurées
python scripts/demo.py --self-test      # jeu de référence
python scripts/bootstrap.py --check     # état des feeds, sans réseau
```

---

## 10. Utilisation

### Tableau de bord

`python dashboard/app.py` puis `http://127.0.0.1:8420`. Interface en anglais ou en français.

| Vue | Usage |
|---|---|
| Triage | file d'alertes du SOC |
| Analyse | un indicateur, jauge de score et détail du calcul |
| Fichiers | fichier, capture réseau, analyse statique |
| En masse | liste collée ou CSV (500 indicateurs au maximum) |
| Session | journal, exports, rapport PDF |
| Diagnostic | contrôles rejoués en conditions réelles |
| Sources | état des sources, feeds et quotas |

### Claude Desktop

Ajouter au fichier `claude_desktop_config.json`
(Windows : `%APPDATA%\Claude\`), puis **quitter** complètement et relancer Claude Desktop :

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "C:\\chemin\\vers\\OCTUPUS-MCP\\.venv\\Scripts\\python.exe",
      "args": ["C:\\chemin\\vers\\OCTUPUS-MCP\\server.py"]
    }
  }
}
```

Exemples de demandes :

- « Analyse l'adresse 8.8.8.8 en TLP:GREEN. »
- « Vérifie les empreintes de ce fichier, sans l'envoyer : `C:\...\echantillon.exe` »
- « Montre-moi la file de triage et dis laquelle traiter en premier. »
- « Rédige la note de ticket de cette alerte en français. »

### En ligne de commande

```bash
python scripts/demo.py 50.16.16.211                 # analyse complète
python scripts/demo.py 50.16.16.211 --tlp AMBER     # rien ne sort du poste
python scripts/soc_demo.py --tlp AMBER              # alertes d'exemple (OCTUPUS lancé)
python scripts/fim_scan.py C:/Users/moi/Downloads   # surveillance de fichiers
```

### Exports

PDF marqué TLP, JSON, CSV et **STIX 2.1** (indicateur, observation, technique
MITRE et marquage TLP officiel). L'import dans MISP ou OpenCTI n'a pas été testé
sur une instance réelle.

---

## 11. Les 12 outils MCP

Les noms commencent par `threat_intel_`. Les niveaux `tlp` acceptés sont
`CLEAR`, `GREEN`, `AMBER`, `RED`.

| Outil | Paramètres | Rôle |
|---|---|---|
| `check_ip` | `ip`, `tlp`, `verbose` | réputation d'une adresse IP |
| `check_domain` | `domain`, `tlp`, `verbose` | réputation d'un domaine |
| `check_url` | `url`, `tlp`, `verbose` | analyse d'une URL après la garde SSRF |
| `check_hash` | `hash`, `tlp`, `verbose` | recherche d'une empreinte |
| `analyze_file` | `path`, `tlp`, `static_analysis` | empreintes locales et analyse statique |
| `analyze_pcap` | `path`, `tlp`, `max_iocs` (1–200) | indicateurs extraits d'une capture |
| `static_analysis` | `path`, `tlp`, `analyze_extracted` | binaire ou script, sans exécution |
| `bulk_analyze` | `path`, `tlp`, `export_csv` | traitement d'un CSV |
| `generate_report` | `title`, `analyst`, `output_path` | rapport PDF |
| `triage_alert` | `alert`, `tlp`, `wait_seconds` (0–60) | trier une alerte (JSON ou texte) |
| `triage_queue` | `view` (open, noise, closed, all), `limit` (1–50) | lire la file |
| `alert_note` | `alert_id`, `lang` (en, fr) | note de ticket |

**Par conception, l'IA ne peut pas** approuver une réponse, rendre un verdict ni
modifier les listes. Au pire, un modèle manipulé demande un triage de plus.

<table>
  <tr>
    <td width="40%"><img src="docs/images/claude-outils.png" alt="Les 12 outils dans Claude Desktop"></td>
    <td width="60%"><img src="docs/images/claude-file.png" alt="Claude Desktop interroge la file de triage"></td>
  </tr>
  <tr>
    <td align="center"><i>Les outils vus par Claude Desktop</i></td>
    <td align="center"><i>La file interrogée en langage naturel</i></td>
  </tr>
</table>

La file ne transmet pas encore l'adresse source à l'assistant : ses hypothèses
sur l'origine d'une alerte sont à vérifier.

---

## 12. Poste d'analyste SOC

### Parcours d'une alerte

```mermaid
flowchart LR
    A["Recevoir<br/>soc/api"] --> B["Normaliser<br/>soc/ingest"]
    B --> C["Dédoublonner<br/>soc/triage"]
    C --> D["Classer TLP<br/>soc/policy"]
    D --> E["Enrichir<br/>core/pipeline"]
    E --> F["Prioriser<br/>soc/policy"]
    F --> G["Mémoriser<br/>soc/store"]
    G --> H["Retourner<br/>soc/sinks"]
```

Une alerte rejouée n'est pas doublée ; des répétitions (même règle, même actif,
mêmes indicateurs) sont fusionnées sur 60 minutes.

### Priorité

```
poids(indicateur) = score × (0,6 + 0,4 × confiance)
priorité          = 0,75 × poids du pire indicateur + 0,25 × (niveau de règle / 15 × 100)
                    + 10 si actif critique + 2 par répétition (8 au maximum)
```

| Cas d'un indicateur | Effet sur son poids |
|---|---|
| désigné par une liste curée, ou déjà confirmé ici | au moins 85 |
| sur la liste de surveillance | au moins 70 |
| déjà jugé faux positif ici | × 0,2 |
| sur la liste blanche | 0 |

Sans aucun indicateur externe : `priorité = 0,8 × gravité de la règle`.

### Décision

| Décision | Condition |
|---|---|
| `escalate` | priorité ≥ 75, indicateur confirmé, surveillé ou listé par une liste curée, ou règle ≥ 14 |
| `investigate` | priorité ≥ 40 |
| `likely_false_positive` | priorité < 20, verdicts fiables, règle < 10, hors mode dégradé |
| `review` | tous les autres cas |

### Ce que l'analyste obtient

- **Verdicts** : vrai positif, faux positif, bénin, informations manquantes.
- **Mémoire** : un verdict instruit la file et reclasse les alertes liées.
- **Listes** blanche et de surveillance.
- **Ré-évaluation** périodique sur les feeds locaux, sans divulgation (30 min par défaut).
- **Note de ticket** en français ou en anglais, par gabarit, sans modèle de langage.
- **Relève de poste** : escalades sans propriétaire, éléments à transmettre, actions en attente.
- **Blocage proposé** : écrit dans `reports/blocklist.txt` ou envoyé à un webhook **après approbation**.

<p align="center">
  <img src="docs/images/triage-file.png" alt="File de triage : l'alerte à 80 en tête" width="600"><br><br>
  <img src="docs/images/triage-detail.png" alt="Indicateur Feodo Tracker et blocage en attente d'approbation" width="720"><br><br>
  <img src="docs/images/ticket.png" alt="Note de ticket générée" width="620">
</p>

### Canaux de retour (facultatifs)

| Variable | Canal |
|---|---|
| `SOC_SINK_NDJSON` | fichier JSON Lines lu par un agent |
| `SOC_SINK_SYSLOG` | syslog au format CEF |
| `SOC_SINK_WEBHOOK` | webhook signé HMAC-SHA256 |
| `SOC_THEHIVE_URL`, `SOC_THEHIVE_KEY` | alerte TheHive |
| `SOC_RESPONDER_WEBHOOK` | réponse approuvée |
| `SOC_SINK_MAX_TLP` | plafond de diffusion (AMBER par défaut ; RED ne sort jamais) |

### API REST `/api/v1`

Authentification : `Authorization: Bearer <jeton>`.

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/health`, `/stats` | sonde et chiffres de la file |
| POST | `/alerts?wait=<s>` | déposer une alerte (ou un lot de 200 au maximum) |
| GET | `/queue` | file classée |
| GET | `/alerts/{id}` | détail d'une alerte |
| POST | `/alerts/{id}/claim`, `/notes`, `/verdict`, `/tlp` | prendre, annoter, juger, relever le TLP |
| GET | `/alerts/{id}/note` | note de ticket |
| GET | `/actions` | réponses proposées |
| POST | `/actions/{id}/approve`, `/reject` | décider |
| GET | `/handoff` | relève de poste |
| GET, POST, DELETE | `/lists/allow`, `/lists/watch` | listes de l'organisation |
| POST | `/enrich` | enrichissement sans alerte |
| GET, POST | `/fim/status`, `/fim/scan` | surveillance de fichiers |

### Variables principales

| Variable | Défaut | Rôle |
|---|---|---|
| `SOC_BIND_HOST`, `SOC_PORT` | `127.0.0.1`, `8420` | écoute |
| `SOC_ALLOWED_HOSTS` | — | noms d'hôte acceptés avec jeton |
| `SOC_API_TOKENS` | — | `nom:jeton`, un par intégration ou analyste |
| `SOC_TLS_CERT`, `SOC_TLS_KEY` | — | TLS natif |
| `SOC_DEFAULT_TLP` | `GREEN` | TLP des indicateurs d'alerte |
| `SOC_INTERNAL_NETWORKS`, `SOC_INTERNAL_DOMAINS` | — | réseaux et domaines internes |
| `SOC_CRITICAL_ASSETS` | — | actifs critiques |
| `SOC_FIM_PATHS` | — | dossiers surveillés |

Hors de `127.0.0.1`, le service **refuse de démarrer** sans jeton d'au moins 24 caractères.

### Surveillance de l'intégrité des fichiers (FIM)

Le premier passage établit la référence sans alerte ; les suivants signalent les
changements à risque (exécutable dans un dossier temporaire, binaire système
modifié, exécutable déguisé en document). Au-delà de 100 fichiers modifiés en un
passage, **une** alerte critique de type rançongiciel est levée. La surveillance
est **périodique**, pas en temps réel.

---

## 13. Intégration avec Wazuh

```mermaid
flowchart LR
    A["Machine surveillée<br/>agent Wazuh"] --> B["Wazuh manager<br/>détecte"]
    B -- "alerte niveau 7 et plus" --> C["OCTUPUS<br/>enrichit et priorise"]
    C -- "décision" --> B
    C --> D["Analyste<br/>juge, approuve, documente"]
```

| Règle | Quand | Niveau |
|---|---|---|
| 100900 | alerte enrichie (parent) | 3 |
| 100901 | `escalate` | 12 |
| 100902 | `investigate` | 8 |
| 100903 | faux positif probable | 0 |
| 100910 | verdict de l'analyste (canal NDJSON, non testé en laboratoire) | 3 |

### Mise en place avec wazuh-docker

**1. Démarrer Wazuh** (dans un autre dossier que ce projet) :

```bash
wsl -d docker-desktop sysctl -w vm.max_map_count=262144    # Windows, à refaire après un redémarrage
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.11
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Avant le premier démarrage, préfixer chaque port par `127.0.0.1:` dans
`docker-compose.yml`, puis changer les mots de passe par défaut.

**2. Côté OCTUPUS**, dans `.env` :

```bash
SOC_ALLOWED_HOSTS=host.docker.internal
SOC_API_TOKENS=wazuh:<jeton>
```

Générer le jeton : `python -c "import secrets; print(secrets.token_urlsafe(32))"`

**3. Côté Wazuh**, ajouter dans `config/wazuh_cluster/wazuh_manager.conf` :

```xml
<integration>
  <name>custom-octupus</name>
  <hook_url>http://host.docker.internal:8420/api/v1/alerts</hook_url>
  <api_key><!-- le même jeton --></api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

**4. Copier le script et les règles** (depuis `wazuh-docker/single-node`, en
adaptant le chemin vers ce projet) :

```bash
docker compose cp ../../OCTUPUS-MCP/integrations/wazuh/custom-octupus wazuh.manager:/var/ossec/integrations/
docker compose cp ../../OCTUPUS-MCP/integrations/wazuh/custom-octupus.py wazuh.manager:/var/ossec/integrations/
docker compose cp ../../OCTUPUS-MCP/integrations/wazuh/0900-octupus_rules.xml wazuh.manager:/var/ossec/etc/rules/
docker compose exec wazuh.manager sh -c "chown root:wazuh /var/ossec/integrations/custom-octupus* && chmod 750 /var/ossec/integrations/custom-octupus*"
docker compose restart wazuh.manager
```

HTTP n'est acceptable ici que parce que le trafic ne quitte pas le poste. En
production, activer TLS.

---

## 14. Laboratoire Docker et démonstration

### Les fichiers

| Fichier | Rôle |
|---|---|
| `lab/docker-compose.yml` | démarre les deux conteneurs sur le réseau de Wazuh, sans port publié |
| `lab/victim/Dockerfile` | Ubuntu 22.04, serveur SSH, rsyslog, agent Wazuh 4.14.11 |
| `lab/victim/start.sh` | démarre les services et l'agent |
| `lab/attacker/Dockerfile` | Ubuntu 22.04, client SSH et `sshpass` |
| `lab/attacker/attack.sh` | 12 tentatives SSH contre la victime |

### Topologie

```mermaid
flowchart LR
    subgraph DOCKER["Réseau Docker single-node_default"]
        ATT["attacker"] -- "SSH" --> WEB["web01<br/>victime, agent 001"]
        WEB --> MGR["Wazuh manager"]
        MGR --> IDX["indexer"] --> UI["dashboard"]
    end
    MGR <--> OCT["OCTUPUS sur l'hôte<br/>127.0.0.1:8420"]
```

### Dérouler la démonstration

```bash
docker compose -f lab/docker-compose.yml up -d --build   # Wazuh doit déjà tourner
python dashboard/app.py                                   # dans une autre fenêtre

docker exec attacker /attack.sh                           # scénario 1 : attaque réelle
python scripts/demo_attack.py external                    # scénario 2 : simulation
```

Remise à zéro avant une nouvelle démonstration (OCTUPUS arrêté) :

```bash
docker exec web01 truncate -s 0 /var/log/auth.log
python scripts/demo_attack.py reset                       # déplace la base, ne supprime rien
```

Le guide pas à pas, avec les captures à prendre, est dans
[docs/DEMO_SCREENSHOTS.md](docs/DEMO_SCREENSHOTS.md).

### Résultats observés

| | Scénario 1 | Scénario 2 |
|---|---|---|
| Nature | force brute SSH **réelle** | attaque **simulée** par des lignes de journal |
| Source | conteneur attaquant (interne) | adresse listée par Feodo Tracker |
| Détection Wazuh | règles 5712 et 5551 | règle 5712 |
| Sources externes | aucune interrogée | oui |
| Priorité | 53 / 100 | 80 / 100 |
| Décision | `investigate` (100902) | `escalate` (100901), blocage proposé |

Calcul du scénario 2 : `0,75 × 85 + 0,25 × 66,7 = 80,4`.

<p align="center">
  <img src="docs/images/wazuh-agent.png" alt="Agent Wazuh actif sur la victime web01" width="850">
</p>

<table>
  <tr>
    <td width="50%"><img src="docs/images/attaque-ssh.png" alt="Douze tentatives SSH depuis le conteneur attaquant"></td>
    <td width="50%"><img src="docs/images/journal-victime.png" alt="Journal de la victime : échecs de mot de passe"></td>
  </tr>
  <tr>
    <td align="center"><i>L'attaque</i></td>
    <td align="center"><i>Les traces chez la victime</i></td>
  </tr>
</table>

<p align="center">
  <img src="docs/images/wazuh-escalade.png" alt="Dans Wazuh : la décision OCTUPUS revient sous forme de règles" width="850">
</p>

---

## 15. Tests et performance

```bash
pip install -r requirements-dev.txt
python -m pytest -q                    # 1137 tests
python -m pytest -q -m "not network"   # 1129, sans réseau
```

Sur un clone neuf, quelques tests sont ignorés (*skipped*) tant que les feeds
n'ont pas été téléchargés avec `scripts/bootstrap.py`.

| Famille de tests | Nombre |
|---|---|
| Non-régression issue de l'audit | 372 |
| Sources et connecteurs | 214 |
| Couche SOC | 195 |
| TLP, SSRF, secret | 126 |
| Analyse et exports | 110 |
| Score, fraîcheur, MITRE | 76 |
| Interface et protocole | 44 |

Exemples de ce qui est vérifié : score identique sur 50 exécutions, aucune requête
en `AMBER`, 7 injections de prompt sans effet sur le score, absence de fonction
d'envoi de fichier, protocole MCP interrogé en JSON-RPC.

**Intégration continue** (GitHub Actions) : `pyflakes` et tests hors ligne sur
Linux et Windows, Python 3.11 et 3.12.

<p align="center">
  <img src="docs/images/tests.png" alt="Résultat pytest : 1137 tests réussis" width="650">
</p>

**Performance** (mesures du 11 octobre 2026, cache vidé, réseau domestique ;
objectif : moins de 10 s) : empreinte 3,3 s · domaine 3,0 s · adresse IP 4,4 à 7,9 s.

---

## 16. Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| Wazuh : `ERR_CONNECTION_REFUSED` ou API en attente | démarrage pas terminé | attendre quelques minutes, `docker compose logs -f` |
| L'indexer s'arrête au démarrage | `vm.max_map_count` trop bas | commande `sysctl` de la section 13 |
| Le serveur n'apparaît pas dans Claude Desktop | application non redémarrée | quitter aussi depuis la zone de notification |
| `401 Unauthorized` | jeton absent ou différent | comparer `.env` et `wazuh_manager.conf` |
| `403` depuis un conteneur | hôte non déclaré | `SOC_ALLOWED_HOSTS=host.docker.internal` |
| `demo_attack.py` : « OCTUPUS ne répond pas » | tableau de bord arrêté | `python dashboard/app.py` |
| « Pas de nouvelle alerte » | alerte fusionnée avec une ancienne | faire la remise à zéro |
| Connecteur « sans clé » | variable absente de `.env` | ajouter la clé (facultatif) |

---

## 17. Difficultés rencontrées

| Difficulté | Ce que nous avons fait |
|---|---|
| Machine virtuelle Wazuh : disque saturé | passage à Docker |
| Le SDK MCP 2.x a remplacé l'API 1.x | version bornée dans `requirements.txt` |
| Analyse d'une IP passée à 17–28 s | requêtes PassiveDNS, NVD et DNSBL réorganisées |
| Empreinte de test EICAR classée « bénin » | arrêt anticipé corrigé : un silence n'est pas un verdict |
| Malware connu retombant à « bénin » avec le temps | plus de décroissance pour les empreintes |
| Défauts aux jointures entre modules (audit) | tests qui rejouent le chemin réel du client |
| Captures faussées par d'anciennes alertes | script de remise à zéro |
| Un test échouant en intégration continue | test rendu indépendant de `python-magic` |

---

## 18. Limites et feuille de route

### Limites actuelles

- Prototype validé en laboratoire sur **un seul poste**, pas en production.
- **Pas de TLS** entre Wazuh et OCTUPUS dans le laboratoire.
- Aucun pare-feu, SOAR ou TheHive réel n'a été branché.
- Score et seuils **auditables mais non calibrés** sur des alertes réelles.
- Temps gagné **non mesuré**.
- Pas de haute disponibilité (SQLite local), jetons sans expiration automatique.
- La file MCP ne transmet pas l'adresse source.
- **Défaut connu** : juger une alerte « Bénin » ou « Faux positif » la ferme mais laisse son blocage proposé approuvable.

### Feuille de route proposée

| Phase | Contenu |
|---|---|
| 1 · Laboratoire (réalisée) | boucle alerte → décision → approbation |
| 2 · Pilote | TLS, un jeton par analyste, un seul groupe de règles |
| 3 · Intégration | agents sur postes réels, alias pare-feu, TheHive |
| 4 · Exploitation | sauvegardes, rotation des jetons, calibrage, mesure du temps gagné |

---

## 19. Documentation, cadre d'usage et références

| Document | Contenu |
|---|---|
| [docs/TECHNIQUE.md](docs/TECHNIQUE.md) | justifications détaillées : formule, TLP, sécurité, performance |
| [docs/SOC_INTEGRATION.md](docs/SOC_INTEGRATION.md) | intégration SIEM, API, politique, modèle de menace |
| [docs/DEMO_SCREENSHOTS.md](docs/DEMO_SCREENSHOTS.md) | démonstration pas à pas |

### Cadre d'usage

Outil **strictement défensif** : aucun scan actif, aucune action sur un système
tiers. L'attaque du laboratoire vise uniquement un conteneur local. Une adresse IP
est une donnée personnelle (RGPD) : minimisation, rétention de 90 jours, finalité
limitée à la sécurité. Les sources interrogées gardent leurs
[conditions d'utilisation](docs/TECHNIQUE.md#sources-et-attributions).

### Références

- Model Context Protocol : <https://modelcontextprotocol.io>
- MITRE ATT&CK : <https://attack.mitre.org>
- Traffic Light Protocol (FIRST) : <https://www.first.org/tlp/>
- STIX 2.1 (OASIS) : <https://oasis-open.github.io/cti-documentation/>
- Wazuh : <https://documentation.wazuh.com>
- CISA Known Exploited Vulnerabilities : <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
