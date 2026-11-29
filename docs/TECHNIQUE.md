<p align="center">
  <img src="../image/octupus.png" alt="OCTUPUS" width="150">
</p>

<h1 align="center">mcp-threat-intel — documentation technique</h1>

<p align="center"><a href="../README.md">← Retour à la présentation du projet</a></p>

<p align="center">
  Serveur MCP de Threat Intelligence — analyse d'indicateurs de compromission
  depuis Claude Desktop. Le serveur tourne sans machine virtuelle ni conteneur ;
  Docker ne sert qu'au laboratoire SOC.
</p>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-stdio-6E56CF">
  <img alt="Tests" src="https://img.shields.io/badge/tests-1137%20(1129%20hors%20ligne)-2ea043">
  <img alt="Sources" src="https://img.shields.io/badge/connecteurs-24%20sur%205%20niveaux-00b8d4">
  <img alt="Licence" src="https://img.shields.io/badge/usage-acad%C3%A9mique-lightgrey">
</p>

---

**Projet académique** — cycle ingénieur Cybersécurité, TEK-UP
Matières : *Art de Protection du Secret* + *Cyber OPS* · Encadrant : M. Tarek Hdiji
Équipe : TBINI Mustapha Amin · BEN MOHRA Rayen · YACCOUBI Med Aziz

---

## Sommaire

| | |
|---|---|
| [Ce que fait le projet](#ce-que-fait-le-projet) | [Installation](#installation) |
| [Les trois décisions structurantes](#les-trois-décisions-qui-structurent-le-projet) | [Branchement sur Claude Desktop](#branchement-sur-claude-desktop) |
| [Les 9 outils exposés](#les-9-outils-exposés) | [Comment se déroule une analyse](#comment-se-déroule-une-analyse) |
| [Le calcul du score](#le-calcul-du-score) | [Performance](#performance) |
| [Protection du secret](#protection-du-secret) | [Tableau de bord OCTUPUS](#octupus-mcp--tableau-de-bord) |
| [Quand une source ne répond pas](#quand-une-source-ne-répond-pas) | [Tests et vérification](#tests-et-vérification) |
| [Mode dégradé](#mode-dégradé) | [Sources et attributions](#sources-et-attributions) |
| [Structure du dépôt](#structure-du-dépôt) | [Limites assumées](#limites-assumées) |

---

## Ce que fait le projet

Soumettez une adresse IP, un domaine, une URL, une empreinte, un fichier, une
capture Wireshark ou un exécutable. Le serveur interroge jusqu'à **24
connecteurs** répartis sur cinq niveaux — 22 sources distinctes, deux d'entre
elles étant consultées à la fois en feed local et en API — recoupe leurs
verdicts et rend :

- un **score de menace 0-100**, calculé par une formule déterministe ;
- le **détail de chaque source** ayant contribué, avec son poids ;
- le **rattachement MITRE ATT&CK**, toujours sourcé ;
- les **vulnérabilités exposées**, croisées avec CISA KEV et Exploit-DB ;
- un **rapport PDF** marqué TLP.

### Vue d'ensemble

```mermaid
flowchart TD
    CD["Claude Desktop / Claude Code<br/>(client MCP)"] -- "JSON-RPC sur stdio" --> SRV
    DASH["Tableau de bord OCTUPUS<br/>127.0.0.1:8420"] -- "même chemin, aucun raccourci" --> SRV

    subgraph POSTE["Poste de l'analyste — rien ne sort sans passer par les gardes"]
        SRV["server.py<br/>dispatch() — point d'entrée unique, 9 outils"]
        TLP3["core/tlp.py<br/>cloisonnement TLP"]
        PIPE3["core/pipeline.py<br/>analyze_ioc()"]
        MGR3["core/source_manager.py<br/>5 niveaux, 24 connecteurs"]
        VALID3["core/validators.py<br/>garde SSRF"]
        HTTP3["core/http_client.py<br/>seul point de sortie réseau"]
        CORR3["tools/correlator.py<br/>score déterministe"]
        CACHE3["cache/database.py<br/>SQLite chiffré"]
        JOURNAL3["core/journal.py<br/>journal quotidien"]
    end

    EXT3["Sources externes<br/>feeds, API, scrapers"]

    SRV --> TLP3
    SRV --> PIPE3
    PIPE3 --> MGR3
    PIPE3 --> CORR3
    PIPE3 --> JOURNAL3
    MGR3 --> CACHE3
    MGR3 -- "si le cloisonnement l'autorise" --> VALID3
    VALID3 --> HTTP3
    HTTP3 -- "requête sortante" --> EXT3
```

Le modèle de langage est toujours le **client** ; il ne reçoit qu'un verdict
déjà calculé. Le tableau de bord n'ouvre aucun raccourci : il appelle le même
`dispatch()` que le protocole MCP, donc les mêmes gardes s'appliquent.

### Les 24 connecteurs, par niveau d'interrogation

| Niveau | Nb | Sources |
|---|---|---|
| **0 — Cache** | — | SQLite chiffré, clés indexées par empreinte |
| **1 — Feeds locaux** | 4 | Feodo · Spamhaus DROP · URLhaus · MalwareBazaar |
| **2 — Scraping** | 4 | CyberCrime Tracker · Hybrid Analysis *(clé)* · Malpedia · URLVoid |
| **3 — API ouvertes** | 11 | CAPE Sandbox · DNSBL · MalShare *(clé)* · MalwareBazaar *(clé abuse.ch)* · OpenPhish · PassiveDNS · PhishTank · RDAP · Shodan InternetDB · ThreatFox *(clé abuse.ch)* · URLhaus *(clé abuse.ch)* |
| **4 — API avec clé** | 2 | GreyNoise · AlienVault OTX |
| **5 — API à quota** | 3 | AbuseIPDB · Shodan · VirusTotal |

Cinq scrapers supplémentaires existent dans `tools/scrapers/` mais sont
**désactivés** — une source qui échoue à coup sûr n'est pas une information,
c'est du bruit dans le rapport (et une requête espacée de 3 s à chaque analyse) :

| Scraper | Raison, vérifiée sur le site |
|---|---|
| Talos, IPVoid, MXToolbox | protection anti-robot (HTTP 403 / jeton de formulaire) |
| Any.run | une page de rapport s'adresse par **tâche** : `/report/<empreinte>` répond 404 pour toute empreinte, y compris connue |
| Joe Sandbox | la recherche publique répond 403 (compte exigé) |

Hybrid Analysis n'est enregistré que si `HYBRID_ANALYSIS_API_KEY` est posée :
sa page publique est désormais rendue côté client, donc illisible. Les trois
connecteurs abuse.ch (URLhaus, MalwareBazaar, ThreatFox) se déclarent « sans
clé » **sans émettre de requête** tant que `ABUSECH_AUTH_KEY` est absente.

### Enrichissement des vulnérabilités

Shodan InternetDB rend la liste des CVE associées à une adresse. Brute, elle
n'apprend rien : `CVE-2021-44228` n'est exploitable comme information que si
l'on sait qu'elle est **activement exploitée** et qu'il existe un **exploit
public**. `tools/vuln_enrichment.py` croise donc chaque CVE découverte avec :

| Référentiel | Question à laquelle il répond | Accès |
|---|---|---|
| **CISA KEV** (1 713 CVE) | exploitée en conditions réelles ? liée à un rançongiciel ? | feed local, instantané |
| **Exploit-DB** (25 091 CVE) | un exploit public existe-t-il ? | feed local |
| **NVD** | quelle sévérité CVSS, et de quoi s'agit-il ? | API, plafonnée à 3 requêtes et 8 s au total |

Le croisement s'exécute **après** la collecte — il dépend de ce que les sources
ont rendu — et produit un verdict de source à part entière, qui entre dans la
formule comme les autres. Ce n'est pas un bonus appliqué en douce au score.

**Une exposition n'est pas une accusation.** Une vulnérabilité exposée désigne
une machine *potentiellement compromise ou compromettable* — une victime
possible, pas un attaquant. Le signal pèse dans la formule (poids 10, silence
abattu) parce qu'il éclaire le risque ; la preuve le dit en toutes lettres, et
le lecteur ne doit pas le lire comme un verdict sur l'hôte. Les fiches NVD,
elles, ne servent qu'à décorer : leur temps total est borné, le score n'en
dépend pas.

---

## Les trois décisions qui structurent le projet

### 1. Le score est calculé hors du modèle de langage

Une IA qui invente un score le rend impossible à justifier et différent d'une
exécution à l'autre. Ici, `tools/correlator.py` applique une formule pure —
mêmes entrées, même sortie, sur n'importe quelle machine. Le modèle de langage
(Claude Desktop, côté client) ne fait que rédiger le résumé à partir d'un
verdict déjà établi.

**Conséquence de sécurité :** une injection de prompt glissée dans un
commentaire VirusTotal ne peut altérer que la formulation d'une phrase, jamais
le chiffre. Ce n'est pas un filtre — c'est une propriété d'architecture, et
elle ne se contourne pas.

### 2. Aucun fichier ne quitte le poste

`tools/file_analyzer.py` calcule MD5, SHA-1 et SHA-256 **localement**, par blocs
de 64 Ko. Seule l'empreinte est transmise. Aucune fonction de téléversement
n'existe dans le code — elle n'est pas désactivée, elle est **absente**, et un
test le vérifie (`test_module_sans_fonction_de_televersement`).

Déposer un fichier sur une plateforme d'analyse publique le rend téléchargeable
par tout compte de niveau chercheur. Des contrats et des fichiers de mots de
passe ont fuité ainsi, parce qu'un employé voulait vérifier une pièce jointe.

### 3. L'ordre d'interrogation est une mesure de confidentialité

```
Cache → Feeds locaux → Scraping → API sans clé → API avec clé → API à quota
```

Chaque niveau absorbe une partie de la charge. Le gain n'est pas seulement de
quota : **chaque requête évitée est une divulgation évitée**. Interroger une
base publique au sujet d'un indicateur révèle qu'on s'y intéresse.

```mermaid
flowchart LR
    N0["Niveau 0<br/>Cache<br/>SQLite chiffré"] --> N1["Niveau 1<br/>Feeds locaux<br/>4 sources, en mémoire"]
    N1 --> N2["Niveau 2<br/>Scraping<br/>4 sources, 1 sur clé"]
    N2 --> N3["Niveau 3<br/>API ouvertes<br/>11 sources"]
    N3 --> N4["Niveau 4<br/>API avec clé<br/>2 sources"]
    N4 --> N5["Niveau 5<br/>API à quota<br/>3 sources"]

    N1 -. "≥ 3 sources ont répondu<br/>et couverture pondérée ≥ 55 %" .-> STOP["Arrêt anticipé<br/>verdict déjà établi,<br/>les niveaux suivants sont économisés"]
    N2 -. "idem" .-> STOP
    N3 -. "idem" .-> STOP
    N4 -. "idem" .-> STOP
```

Au sein d'un même niveau, les sources sont interrogées **en parallèle**
(`asyncio.gather`) ; c'est l'ordonnanceur (`core/rate_limiter.py`) qui
sérialise ce qui doit l'être — notamment deux scrapers visant le même domaine.
L'arrêt anticipé ne se déclenche jamais sur une source isolée, même lourde :
il faut à la fois assez de sources et assez de poids répondant. Et un « absent
de ma liste » n'est pas un verdict : cinq listes spécialisées qui ne
connaissent pas une empreinte ne forment pas un consensus « propre » (il faut
qu'une source généraliste l'ait dit), et un signal fort entouré de silences
n'est pas « concordant » (il faut deux vrais verdicts). Sans cette règle,
l'empreinte de test EICAR — détectée par 66 moteurs sur 68 — sortait « Bénin
0/100 » dès qu'une clé abuse.ch faisait répondre trois listes de plus,
VirusTotal n'étant jamais interrogé.

---

## Installation

```bash
git clone <depot> && cd mcp-threat-intel
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # Linux / macOS

pip install -r requirements.txt       # exécution
pip install -r requirements-dev.txt   # + tests (pytest, pyflakes, coverage)
cp .env.example .env            # puis renseigner les clés souhaitées
python scripts/bootstrap.py     # télécharge les feeds locaux (~66 Mo)
```

> **Windows** — `python-magic` exige une DLL native ; `requirements.txt`
> installe `python-magic-bin` à sa place. Si l'import échoue malgré tout,
> la détection de type bascule sur les signatures intégrées à
> `tools/file_analyzer.py`, qui couvrent PE, ELF, PDF, Office, archives et
> captures. Aucune fonctionnalité n'est perdue.

**Le serveur fonctionne sans aucune clé API.** Les feeds locaux et les APIs
sans clé suffisent à produire un verdict. Les clés ajoutent VirusTotal,
AbuseIPDB, OTX, GreyNoise et Shodan.

`.env.example` liste toutes les variables reconnues, y compris
`ABUSECH_AUTH_KEY` : abuse.ch a rendu l'authentification obligatoire sur
URLhaus, MalwareBazaar et ThreatFox en cours de projet. Sans cette clé, les
trois connecteurs de niveau 3 se déclarent « sans clé » et n'émettent aucune
requête (ils répondaient `401` à chaque appel) — les feeds locaux
correspondants, eux, continuent de fonctionner.

### Vérification en trente secondes

```bash
python scripts/demo.py --inventory     # sources détectées et configurées
python scripts/demo.py --self-test     # jeu de référence known-bad / known-good
python scripts/demo.py 8.8.8.8         # analyse complète en terminal
python -m pytest -q                    # 1137 tests
python -m pytest -q -m "not network"   # 1129, strictement hors ligne
```

---

## Branchement sur Claude Desktop

Éditer `claude_desktop_config.json` :

- **Windows** — `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS** — `~/Library/Application Support/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "C:\\chemin\\vers\\mcp-threat-intel\\.venv\\Scripts\\python.exe",
      "args": ["C:\\chemin\\vers\\mcp-threat-intel\\server.py"]
    }
  }
}
```

Si le fichier contient déjà d'autres serveurs, **fusionner** l'entrée
`threat-intel` dans `mcpServers` sans écraser le reste. Quitter complètement
Claude Desktop (icône de la zone de notification comprise) puis le rouvrir :
les 12 outils apparaissent dans le menu des outils. Les journaux du serveur sont
dans `%APPDATA%\Claude\logs\mcp-server-threat-intel.log`.

Avec Claude Code :

```bash
claude mcp add threat-intel -- "C:\chemin\vers\python.exe" "C:\chemin\vers\mcp-threat-intel\server.py"
```

---

## Les 9 outils exposés

| Outil | Entrée | Ce qu'il fait |
|---|---|---|
| `threat_intel_check_ip` | IPv4 / IPv6 | Réputation, pays, ASN, ports, signalements |
| `threat_intel_check_domain` | domaine | Réputation, listes noires, publications |
| `threat_intel_check_url` | URL | **Garde SSRF** puis analyse |
| `threat_intel_check_hash` | MD5 / SHA-1 / SHA-256 | Recherche dans les bases de malwares |
| `threat_intel_analyze_file` | chemin | Empreintes locales + analyse statique |
| `threat_intel_analyze_pcap` | .pcap / .pcapng | Extraction et analyse des IOC du trafic |
| `threat_intel_static_analysis` | PE / DLL / script | Analyse **sans exécution** |
| `threat_intel_bulk_analyze` | CSV | Traitement en masse hiérarchisé |
| `threat_intel_generate_report` | — | PDF marqué TLP |

Tous acceptent un paramètre `tlp` contraint aux quatre niveaux
(`CLEAR`, `GREEN`, `AMBER`, `RED`).

> Les noms respectent `^[a-zA-Z0-9_-]{1,128}$`. Une nomenclature à points
> (`threat_intel.ip.analyze`) serait **rejetée dès le premier appel** : le point
> n'est pas un caractère valide.

## Poste d'analyste SOC

Un analyste ne soumet pas un indicateur : il reçoit des alertes, en grand
nombre, et doit décider dans quel ordre les traiter, lesquelles ignorer et quoi
écrire dans le ticket. La couche `soc/` fait de l'outil un **poste de triage**
branchable sur un SIEM (Wazuh en premier), pas un tableau de bord de plus.

| Pour l'analyste | Ce que fait la couche SOC |
|---|---|
| Quelles alertes d'abord ? | File classée 0-100, **chaque point expliqué** (fonction pure, refaisable à la main) |
| Le bruit | Rejeux ignorés, répétitions fusionnées, faux positifs probables écartés (onglet *Bruit*) |
| « Déjà vu ? » | Mémoire chiffrée : verdicts, liste blanche, liste de surveillance ; un verdict instruit la file et reclasse les alertes liées |
| Le ticket | Note FR/EN prête à coller, gabarit déterministe (aucun modèle de langage) |
| La relève | Relevé de poste : escalades sans propriétaire, à transmettre, actions en attente |
| « Propre hier, listé aujourd'hui » | Ré-évaluation sur les feeds locaux : gratuite, sans divulgation |
| Réagir | Blocage **proposé**, exécuté seulement après approbation nominative, audit complet |
| Fichiers nouveaux ou modifiés | Surveillance d'intégrité (FIM) : référence silencieuse, puis seuls les changements à risque deviennent des alertes (exécutable dans un dossier temporaire, binaire système modifié, exécutable déguisé en PDF, **modification de masse = rançongiciel**) ; les contenus ne quittent jamais le poste |
| Où il travaille | Wazuh (script d'intégration + règles), API `/api/v1`, NDJSON / syslog CEF / webhook signé / TheHive, trois outils MCP en lecture et triage |

```bash
python dashboard/app.py                  # onglet Triage
python scripts/soc_demo.py --tlp AMBER   # sept alertes réalistes, rien ne sort du poste
```

Le moteur d'enrichissement, les gardes TLP / SSRF et le calcul du score sont
**inchangés** ; les indicateurs internes ne sont jamais envoyés à une source.
Brancher un SIEM oblige à écouter hors de `127.0.0.1` : le service refuse alors
de démarrer sans jeton fort, et chaque contrôle ajouté est testé. Détail,
modèle de menace, API et limites (validé contre un Wazuh 4.14.11 en laboratoire
Docker, jamais en production) :
[SOC_INTEGRATION.md](SOC_INTEGRATION.md).

Trois outils MCP s'ajoutent aux neuf précédents (`threat_intel_triage_alert`,
`threat_intel_triage_queue`, `threat_intel_alert_note`). Claude peut demander un
triage ; il ne peut ni approuver une réponse, ni rendre un verdict.

---

## Comment se déroule une analyse

`core/pipeline.analyze_ioc()` est le chemin commun aux neuf outils : seule la
façon d'obtenir l'indicateur initial change (texte, fichier, capture, CSV).

```mermaid
sequenceDiagram
    autonumber
    participant Client as Claude Desktop / Tableau de bord
    participant Srv as server.dispatch()
    participant Pipe as core/pipeline.analyze_ioc()
    participant Deg as core/degraded_mode
    participant Mgr as core/source_manager.collect()
    participant Src as Connecteurs (par niveau)
    participant Vuln as tools/vuln_enrichment
    participant Corr as tools/correlator.correlate()
    participant Mitre as tools/mitre
    participant Narr as core/narrator (optionnel)

    Client->>Srv: outil MCP + indicateur + TLP
    Srv->>Pipe: analyze_ioc(valeur, tlp)
    Pipe->>Pipe: ioc_detector.build() — validation + garde SSRF
    alt TLP cloisonné (AMBER ou RED)
        Pipe->>Pipe: online = None, aucune sonde réseau émise
    else TLP ouvert (CLEAR ou GREEN)
        Pipe->>Deg: check_connectivity()
        Deg-->>Pipe: en ligne ou hors ligne
    end
    Pipe->>Mgr: collect(ioc, gate, max_level)
    loop par niveau croissant, tant que non arrêté
        Mgr->>Src: fetch() en parallèle, niveau courant
        Src-->>Mgr: SourceResult (ou no_key / blocked)
        Mgr->>Mgr: couverture suffisante ? évalue l'arrêt anticipé
    end
    Mgr-->>Pipe: CollectionReport
    Pipe->>Vuln: enrich(résultats) — CVE × KEV × Exploit-DB
    Vuln-->>Pipe: SourceResult additionnel
    Pipe->>Corr: correlate(ioc, résultats)
    Corr-->>Pipe: Analysis (score, confiance, ajustements tracés)
    Pipe->>Mitre: enrich(techniques observées + famille)
    opt narrateur activé et TLP non restreint
        Pipe->>Narr: narrate(analysis)
        Narr-->>Pipe: texte neutralisé, sans effet sur le score
    end
    Pipe-->>Srv: Analysis complète
    Srv-->>Client: verdict + bloc audit (REQ-S-08)
```

Trois points n'apparaissent dans aucun autre diagramme de ce document :

- la sonde de connectivité n'est **jamais** appelée sous TLP:AMBER ou RED —
  pas « appelée puis ignorée », absente de la séquence ;
- l'arrêt anticipé se décide **à chaque niveau**, pas une fois à la fin ;
- la narration externe est la seule étape après le calcul du score : elle ne
  peut donc pas l'influencer, et son échec ne fait pas échouer l'analyse.

---

## Le calcul du score

```
Score     = 100 × Σ(wᵢ · sᵢ · fᵢ) / Σ(wᵢ)    sur les sources ayant répondu
fᵢ        = 0,5 ^ (Δt_jours / demi_vie)

Confiance = couverture × concordance × ampleur × temporel
temporel  = plancher + (1 − plancher) × part_du_poids_datée
```

- **couverture** — part du poids *interrogé* qui a répondu. Une source dont la
  clé est absente, ou que le cloisonnement TLP a bloquée, n'a **pas** été
  interrogée : elle ne compte pas au dénominateur (un poste sans clé était
  plafonné à ~23 %). Seule une *panne* — source sollicitée, restée muette —
  abaisse la couverture. Le silence d'une liste à couverture étroite y est
  abattu au même coefficient que dans le score.
- **concordance** — part des sources qui partagent le verdict. Le silence d'une
  liste spécialisée n'est ni un accord ni un désaccord : il ne vote pas
  (un C2 actif confirmé par Feodo tombait à 4 % de confiance parce que d'autres
  listes étroites ne le connaissaient pas — c'est leur rôle). Une source *large*
  qui dit « propre » reste, elle, un vrai désaccord.

Les **quatre facteurs** de confiance sont publiés séparément dans le bloc
`audit` de chaque réponse (`coverage`, `concordance`, `breadth`,
`temporal_factor`), avec le contexte qui permet de les refaire à la main :
`temporal_coverage`, `temporal_floor` et la liste des sources non datées. Le
produit des quatre doit redonner la confiance publiée — un test le vérifie.

```mermaid
flowchart LR
    COV["Couverture<br/>poids des sources ayant répondu<br/>÷ poids des sources interrogées"] --> CONF["Confiance<br/>= produit des 4 facteurs"]
    CONC["Concordance<br/>accord entre sources qui votent<br/>(le silence d'une liste étroite<br/>ne vote pas)"] --> CONF
    AMP["Ampleur<br/>min(1, sources ayant répondu / 3)"] --> CONF
    TEMP["Facteur temporel<br/>plancher 0,60 + 0,40 × part datée"] --> CONF
```

Les quatre facteurs ne pèsent que sur la **confiance** : qu'une source ait
été absente, muette, discordante ou non datée ne modifie jamais le score
lui-même, déjà figé par la formule ci-dessus sur les seules sources ayant
répondu.

**Le facteur temporel** répond à une question que le moteur passait sous
silence : que vaut une source qui ne date pas son observation ?

Elle était traitée comme parfaitement fraîche. C'était juste pour un feed
local — il ne contient que des entrées vivantes — et appliqué à tort à
tout le reste. La plupart des sources datent désormais leur réponse ; trois
(DNSBL, Malpedia, RDAP) déclarent une fraîcheur **exacte** et seulement celles-là
(`config.FRESHNESS_EXACT_SOURCES`) : une requête DNSBL en direct *est*
l'état courant, et la documentation d'une famille de malware ne se périme
pas.

Pour le résidu réellement inconnu, l'incertitude porte sur la **confiance**,
jamais sur le score. Ne pas connaître la date d'une observation ne la rend
pas fausse : pénaliser le verdict d'un bac à sable pour cette raison serait
une faute d'analyse — c'est du comportement observé, le signal le plus
probant dont on dispose. Le plancher
(`config.TEMPORAL_COVERAGE_FLOOR`, 0,60) borne la baisse : un faisceau
entièrement non daté conserve 60 % de sa confiance.

Demi-vies : **IP 3 j** · **domaine et URL 7 j** · **empreinte : aucune décroissance**.

Une adresse change de main en quelques jours ; un fichier ne change pas de
nature. Avec l'ancienne demi-vie de 90 jours pour les empreintes, VirusTotal à
70/72 et MalwareBazaar donnaient 75 à 90 jours, 17 à six mois et 4 à un an :
un malware connu et documenté tombait au rang de « bénin ». La décroissance ne
s'applique plus qu'à ce qui peut changer de nature.

### Poids des sources

| Poids | Sources |
|---|---|
| **25** | VirusTotal |
| **20** | Feodo · URLhaus · MalwareBazaar · Spamhaus · AbuseIPDB |
| **15** | AlienVault OTX |
| **12** | DNSBL · PassiveDNS |
| **10** | ThreatFox · PhishTank · OpenPhish · RDAP · CISA KEV |
| **8** | Hybrid Analysis · Any.run · Joe Sandbox · CAPE Sandbox |
| **7** | MalShare · URLVoid · CyberCrime Tracker · Malpedia |
| **5** | Shodan · Shodan InternetDB · GreyNoise · NVD |

`config.SOURCE_WEIGHTS` conserve également une entrée pour les cinq scrapers
désactivés (Talos, IPVoid, MXToolbox, Any.run, Joe Sandbox) : le jour où leur
accès redevient possible, le poids est déjà arbitré.

### Quatre corrections, toutes tracées

| Règle | Effet | Pourquoi |
|---|---|---|
| **Liste blanche** (deux niveaux) | plafond à 10 | `8.8.8.8` cumule des milliers de signalements erronés. *Dure* (résolveurs publics) : le plafond l'emporte sur tout. *Souple* (plages CDN et cloud partagées, sous-domaines de grands sites) : le plafond s'applique **sauf** si une liste curée désigne l'indicateur — 1,25 million d'adresses Cloudflare/Google/Microsoft étaient plafonnées à 10 quelle que soit la preuve (10 contre 93 pour la même adresse hors de la plage). |
| **GreyNoise** | −15 points | Une machine qui balaie Internet entier ne cible pas l'organisation. |
| **Silence spécialisé** | poids × 0,25 | Feodo ne connaît que des C2 : son « absent de ma liste » ne prouve pas la bénignité. Sans ce correctif, trois listes muettes dilueraient le verdict d'une quatrième qui a identifié la menace. |
| **Plancher probant** | minimum 75 | À l'inverse, un C2 actif confirmé par une liste curée ne redevient pas bénin faute de confirmation ailleurs. |

Les quatre corrections s'appliquent dans cet ordre précis, et seulement les
unes après les autres (`tools/correlator.py`) :

```mermaid
flowchart TD
    E["Score brut<br/>100 × Σ(wᵢ·sᵢ·fᵢ) ÷ Σ(wᵢ)"] --> F{"Liste blanche ?<br/>dure, ou souple sans<br/>preuve probante"}
    F -- "oui" --> G["Plafond à 10"]
    F -- "non" --> H
    G --> H{"GreyNoise classe<br/>l'adresse en scanner<br/>de masse ?"}
    H -- "oui, et score > 0" --> I["−15 points"]
    H -- "non" --> J
    I --> J{"Source autoritaire formelle,<br/>score encore sous 75,<br/>liste blanche non appliquée ?"}
    J -- "oui" --> K["Remonte à 75"]
    J -- "non" --> L
    K --> L["Bornage 0–100<br/>→ score final"]
```

Le silence d'une liste à couverture étroite (Feodo, ThreatFox…) n'apparaît
pas dans ce schéma : il est absorbé plus tôt, en réduisant le **poids
effectif** de la source à 25 % avant même le calcul du score brut — ce n'est
pas une correction appliquée après coup.

`python scripts/demo.py <ioc>` affiche la décomposition complète : chaque point
du score remonte à la source qui l'a produit (REQ-S-08). Le jury doit pouvoir
refaire le calcul à la main.

### Une source, une voix

MalwareBazaar et URLhaus sont interrogés à deux niveaux — feed local et API.
Le corrélateur les dédoublonne (`_deduplicate()`) et ne retient que le verdict
le plus informé : une même source ne peut pas peser deux fois, et deux niveaux
d'un même fournisseur ne comptent pas comme une concordance entre sources
indépendantes. Le cache les distingue également par niveau, de sorte que le
verdict du feed ne peut pas être resservi comme s'il venait de l'API.

Le principe vaut au niveau du **fournisseur** : Shodan InternetDB est dérivé des
scans de l'API Shodan, les compter tous deux ferait peser deux fois la même
observation (`config.SOURCE_PROVIDERS`). PassiveDNS, pour sa part, ne traite
plus que les domaines : pour une adresse, sa « corrélation » relisait le
classement Feodo/Spamhaus déjà compté par ces feeds.

### Cache : un inconnu expire vite, une accusation reste

Un échantillon frais est presque toujours inconnu des moteurs pendant quelques
heures, puis détecté. Mémoriser ce « inconnu » 30 jours (le TTL d'une
empreinte) le faisait passer pour sain tout un mois. Les résultats *négatifs*
suivent donc `config.NEGATIVE_CACHE_TTL_SECONDS` (1 h pour une adresse, 2 h
pour un domaine ou une URL, 6 h pour une empreinte) ; les positifs gardent leur
durée longue, et au moins 24 h pour un scraper (règle 5). Les feeds locaux ne
passent plus par le cache SQL : ils se lisent en mémoire.

---

## Protection du secret

| Réf. | Exigence | Où |
|---|---|---|
| REQ-S-01 | Aucun contenu de fichier transmis | `tools/file_analyzer.py` |
| REQ-S-02 | Zéro secret dans le code ou Git | `config.py`, `.gitignore`, `.gitleaks.toml` |
| REQ-S-03 | Cloisonnement TLP strict | `core/tlp.py` |
| REQ-S-04 | Résistance à l'injection de prompt | `core/sanitizer.py` + architecture |
| REQ-S-05 | Garde SSRF | `core/validators.py` |
| REQ-S-06 | SHA-256 comme pivot | `tools/file_analyzer.py` |
| REQ-S-07 | Cache chiffré au repos | `cache/database.py` |
| REQ-S-08 | Traçabilité complète | `tools/correlator.py` |

### TLP

| Niveau | Comportement |
|---|---|
| `CLEAR` | toutes sources autorisées |
| `GREEN` | toutes sources, chaque requête journalisée |
| `AMBER` | **sources externes bloquées** — cache et feeds locaux uniquement |
| `RED` | **toute sortie réseau bloquée** — ni requête, ni résolution DNS de l'hôte analysé, ni sonde de connectivité |

```mermaid
stateDiagram-v2
    direction LR
    CLEAR: CLEAR — toutes sources autorisées
    GREEN: GREEN — toutes sources, chaque requête journalisée
    AMBER: AMBER — sources externes bloquées, cache et feeds locaux seulement
    RED: RED — toute sortie réseau bloquée, y compris DNS et sonde de connectivité

    [*] --> CLEAR
    CLEAR --> GREEN: plus sensible
    GREEN --> AMBER: plus sensible
    AMBER --> RED: plus sensible
```

Avant toute requête vers une source, `TLPGate.permits()` tranche :

```mermaid
flowchart TD
    Q["Une source doit être interrogée"] --> L{"Niveau purement local ?<br/>cache ou feed local"}
    L -- "oui" --> OK["Autorisée, dans tous les cas"]
    L -- "non" --> E{"Le TLP de l'indicateur<br/>permet-il une sortie externe ?<br/>CLEAR ou GREEN"}
    E -- "oui" --> OK2["Autorisée<br/>journalisée si GREEN"]
    E -- "non, AMBER ou RED" --> BLOCK["Bloquée<br/>consignée dans tlp_restriction"]
```

```bash
python scripts/demo.py 50.16.16.211 --tlp AMBER
```

Le rapport indique alors explicitement quelles sources n'ont **pas** été
consultées (bloc `tlp_restriction`). Les IOC AMBER et RED sont stockés dans une
base séparée, non exportable, et ne figurent au journal quotidien que
**chiffrés** (même clé que le cache) ; les niveaux CLEAR et GREEN, déjà partis
vers des sources publiques, y restent lisibles.

Ce qui change l'interprétation d'une URL : un **indicateur n'est jamais ouvert**.
Sa validation ne résout donc pas le nom (la résolution divulguait l'hôte, y
compris sous RED, et refusait comme « invalide » un malware démantelé qui ne
résout plus). Une cible littéralement interne (`http://10.0.0.5/…`,
`localhost`) reste refusée en CLEAR et GREEN, puisqu'elle partirait vers une
source publique ; en AMBER et RED elle est analysée **localement** — c'est
exactement le cas d'usage de ces niveaux. La garde SSRF complète, avec
résolution, protège les requêtes que le projet émet lui-même.

Le niveau transmis par la couche MCP (`"AMBER"`) et celui du format canonique
(`"TLP:AMBER"`) sont lus par la même fonction ; un niveau illisible se traite
comme `RED`, jamais comme `CLEAR`, et une chaîne vide vaut « non fourni ». En
traitement en lot, le niveau demandé est un **plancher** : il relève une ligne
moins classifiée, il n'en déclasse jamais une.

### MD5 et SHA-1

Les deux sont **cryptographiquement cassés**. Ils sont conservés comme clés de
recherche historiques — beaucoup de bases n'indexent que le MD5 — mais SHA-256
est l'identifiant pivot. En cas de divergence de verdict entre empreintes, le
verdict le plus défavorable est retenu **et la divergence est signalée** : elle
peut signer une attaque par collision.

---

## Quand une source ne répond pas

Une source sans verdict ne pèse sur aucun score : le calcul se fait sur celles
qui ont répondu, et la question est réglée. Mais du point de vue de
l'exploitant, toutes les absences ne se valent pas — et les confondre sous un
même « source indisponible » laissait des connecteurs muets pendant des
semaines sans que personne ne comprenne pourquoi.

Chaque échec porte donc sa **nature**, lisible dans `data.failure_kind` et
affichée telle quelle dans le tableau de bord :

| Nature | Ce qui s'est passé | Qui doit agir |
|---|---|---|
| `unreachable` | site en panne, réseau coupé, `robots.txt` interdisant l'accès | personne — cela repassera |
| `auth_required` | la plateforme exige désormais une clé (`401`, `403`) | l'exploitant : fournir la clé |
| `quota_exceeded` | forfait journalier ou cadence saturée (`429`) | personne — cela repasse à la période suivante |
| `layout_changed` | le site a **répondu**, mais sa page n'est plus lisible par le connecteur | un développeur : le connecteur est cassé |

La distinction ne modifie **aucun** calcul. Elle répond à une seule question :
faut-il attendre, fournir une clé, ou reprendre du code ?

> Les refus d'accès observés aujourd'hui — abuse.ch, PhishTank, Joe Sandbox —
> viennent des fournisseurs, pas du code. Aucun contournement n'a été mis en
> place : une source qui refuse l'accès est déclarée comme telle, pas
> maquillée en source disponible.

---

## Rédaction narrative externe — optionnelle, désactivée par défaut

Dans l'architecture normale, le modèle de langage est le **client**
(Claude Desktop) : le serveur renvoie un verdict calculé, le client rédige.
Aucune donnée ne sort vers un service de modèle.

`core/narrator.py` ajoute un second chemin — faire rédiger le résumé par un
modèle distant — avec un **coût de confidentialité réel** : appeler un
fournisseur externe divulgue l'indicateur investigué, exactement comme le
ferait une requête VirusTotal. C'est le paradoxe de la requête, appliqué à
soi-même.

Il couvre les **cinq** sorties du projet : analyse d'un indicateur, empreintes
de fichier, capture réseau, analyse statique et traitement en lot. Chacune
passe par les mêmes trois garde-fous, sans exception, et **aucune ne touche à
un score** : ils sont calculés par `tools/correlator.py` avant que le modèle ne
reçoive quoi que ce soit.

| # | Garde-fou | Vérifié par |
|---|---|---|
| 1 | **Désactivé par défaut** — il faut poser `NARRATOR_ENABLED=true` | `test_desactive_par_defaut` |
| 2 | **Bloqué sur TLP:AMBER et RED** — aucun appel émis, message explicite | `test_tlp_restrictif_bloque_la_redaction` |
| 3 | **Seule la charge neutralisée sort** — champs typés, textes libres retirés | `test_aucun_texte_libre_de_source_ne_sort` |

Deux comportements méritent d'être connus :

- **Une reprise unique sur refus de débit.** Les paliers gratuits répondent
  souvent `429` sur deux appels rapprochés ; une seule reprise suffit à passer.
  Une clé refusée (`401`), elle, ne donne lieu à aucune reprise : elle ne
  s'arrangera pas en attendant.
- **Une indisponibilité se dit — sur les deux chemins.** Que la rédaction porte
  sur un indicateur ou sur un rapport, un échec produit une phrase qui nomme la
  cause et rappelle que le verdict chiffré est complet sans elle. Un bloc qui
  disparaît en silence laisse croire à une panne de l'outil entier.

Et la propriété centrale tient : **le score ne dépend pas de ce module**.
`tools/correlator.py` n'importe pas `narrator`, ne connaît aucun fournisseur,
et la narration est attachée après coup à un verdict déjà figé. Mesuré :
75,0 avec narration, 75,0 sans.

La réponse du tiers est elle-même traitée comme du contenu non fiable et
repasse par `core/sanitizer.py` avant d'atteindre l'utilisateur.

```bash
NARRATOR_ENABLED=true
NARRATOR_BASE_URL=https://votre-fournisseur/v1
NARRATOR_MODEL=nom-du-modele
NARRATOR_API_KEY=...
```

Format attendu : API compatible OpenAI (`POST /chat/completions`).

**Une instance locale est admise** (`NARRATOR_BASE_URL=http://127.0.0.1:11434/v1`
pour Ollama, ou un nom de service `http://ollama:11434/v1`) : c'est l'option la
plus respectueuse de la vie privée, et l'adresse vient de la configuration de
l'exploitant, pas d'une donnée non fiable. Le blocage sur TLP:AMBER et RED reste
en vigueur dans tous les cas. Le chemin absolu du fichier analysé n'est jamais
transmis au modèle.

---

## Aucun refus fondé sur la taille d'un fichier

Une première version opposait trois plafonds : 100 Mo pour la dissection,
32 Go pour l'empreinte, 2 Go pour une capture. Vérification faite, **aucun
des trois ne protégeait de quoi que ce soit** :

| Opération | Ce qui borne réellement la mémoire |
|---|---|
| Empreinte | lecture par blocs de 64 Ko — mesuré à **0,2 Mo de pic sur un fichier de 700 Mo** |
| Dissection | la fenêtre de lecture, pas le fichier |
| Capture | `PcapReader` est incrémental — borné par le nombre de paquets |

Trois refus, zéro protection, et un analyste bloqué devant une image
disque ou un dump mémoire — précisément le matériel qu'on veut examiner.

**La règle est donc : on ne refuse jamais un fichier pour sa taille. On
traite ce qu'on peut traiter, et on dit exactement ce qui a été couvert.**

```
Dissection portant sur les 64.0 Mo premiers octets sur 700.0 Mo,
soit 9.1 % du fichier. L'empreinte, elle, porte sur la totalité.
Fenêtre réglable par DEEP_SCAN_WINDOW_MB.
```

Le rapport porte `scanned_bytes`, `total_bytes` et `coverage_percent` : la
couverture est une donnée, pas une note de bas de page.

Aucun contenu de fichier ne ressort non plus **par un message d'erreur** : si un
fichier texte quelconque est soumis au traitement en lot, les lignes rejetées ne
sont pas reproduites quand le fichier ne ressemble pas à une liste
d'indicateurs (moins de 25 % de lignes valides), ni dans la valeur ni dans le
motif. Et un rapport PDF ne s'écrit que sous `reports/` : le chemin de sortie
venait tel quel du client, ce qui permettait d'écraser un fichier existant. Un rapport partiel
annoncé est exploitable ; un refus ne l'est pas, et un rapport partiel
silencieux est pire que les deux.

---

## Mode dégradé

Pas de données simulées en exploitation. Présenter du fictif avec l'apparence du
réel ferait courir le risque qu'un analyste décide sur un verdict fabriqué.

Hors ligne, la solution s'appuie sur des données **réelles mais potentiellement
obsolètes** — cache et feeds locaux — sous un bandeau non dissimulable indiquant
l'âge exact de chaque source. Les simulations restent cantonnées aux tests.

Vérifié en coupant la sortie réseau au niveau de la socket, là où le système la
couperait : la sonde de connectivité bascule, l'analyse va jusqu'au bout sans
exception, les feeds locaux répondent seuls, la confiance est divisée, et le
bandeau nomme la cause et l'âge de chaque feed.

```mermaid
flowchart LR
    C["TLP restreint ?<br/>AMBER ou RED"] -- "oui" --> N["online = None<br/>aucune sonde réseau émise"]
    C -- "non" --> P["Sonde de connectivité<br/>check_connectivity()"]
    P -- "en ligne" --> FULL["max_level inchangé<br/>tous les niveaux accessibles"]
    P -- "hors ligne" --> CLAMP["max_level = Feeds locaux<br/>cache et feeds locaux seulement<br/>+ bandeau mode dégradé"]
```

```
MODE DEGRADE — DONNEES POTENTIELLEMENT OBSOLETES
  Aucune connectivite reseau detectee.
  2 verdict(s) proviennent du cache local.
  Feed feodo : 3.1 jour(s).
  ...
  Ce verdict NE DOIT PAS fonder une decision de blocage sans revalidation.
```

---

## Performance

REQ-NF-01 vise **moins de 10 s pour un indicateur unique**, hors traitement en
masse. Mesuré le 11 octobre 2026, cache vidé à chaque fois, toutes les clés
renseignées, réseau domestique :

| Cas | Durée observée |
|---|---|
| Empreinte (EICAR, VirusTotal 66/68) | 3,3 s |
| Domaine | 3,0 s |
| Adresse IP | 4,4 – 7,9 s |

La mesure précédente de ce document (2,9 – 4,3 s pour une adresse) était juste
*au moment où elle a été prise*. Deux sources ajoutées depuis l'avaient fait
passer à 17 – 28 s, et les corriger est l'objet de ces lignes :

- **PassiveDNS** lisait quatre pages de 25 résultats, séparées chacune du débit
  obligatoire de 4 s : 16 s pour un signal qui, sur une adresse, doublonnait
  Feodo. Il ne traite plus que les domaines, par pages de 100, deux au plus.
- **NVD** : trente CVE exposées à six secondes d'intervalle, soit jusqu'à
  48 s d'attente pour décorer un verdict déjà connu. Trois fiches au plus, huit
  secondes au total ; les fiches en cache (30 jours) sont servies sans attente.
- **DNSBL** interrogeait ses trois résolveurs l'un après l'autre, pour chacune
  des sept listes (une adresse propre répond NXDOMAIN, et les parcourait donc
  tous). Ils sont interrogés ensemble : la latence est celle du plus lent, pas
  leur somme — de 4,4 s à environ 1,5 s. Le nombre de requêtes, et donc ce qui
  est divulgué à chaque résolveur, ne change pas.

Un avertissement de principe : ces durées dépendent du réseau et des sources
tierces. Le test `test_passivedns_ne_fait_plus_quatre_requetes_espacees_de_quatre_secondes`
protège la borne de PassiveDNS, pas la latence d'Internet.

Le goulot d'étranglement initial n'était pas le réseau mais notre propre
ordonnanceur : VirusTotal cumulait une fenêtre de 4 requêtes par minute **et**
un intervalle minimal de 15 s. La fenêtre suffit à garantir la règle du
fournisseur ; l'intervalle, lui, faisait payer quinze secondes à toute analyse
suivant une autre de moins d'un quart de minute. Ramené à une seconde de
politesse, il rend la rafale que le palier gratuit autorise — sans jamais
dépasser quatre requêtes par minute, ce qu'un test vérifie. Pour un fichier, seul
le SHA-256 interroge les API à quota : MD5 et SHA-1 s'arrêtent avant (trois
requêtes VirusTotal par fichier contre un forfait de quatre par minute), et la
comparaison de divergence (REQ-S-06) se fait à portée égale.

Quand le créneau d'une source dépasse le budget de l'analyse, l'ordonnanceur
renonce à l'interroger plutôt que de bloquer le reste : la source est déclarée
`quota_exceeded`, et le score est recalculé sur celles qui ont répondu. Les
quotas sont partagés entre le serveur MCP et le tableau de bord (deux
processus, un fichier verrouillé, fusion par maximum).

---

## Structure du dépôt

```
server.py                 point d'entrée MCP, 9 outils d'analyse + 3 de triage
config.py                 TTL, poids, demi-vies, quotas, plages SSRF
core/
  validators.py           validation + garde SSRF          REQ-S-05
  sanitizer.py            neutralisation du texte tiers    REQ-S-04
  tlp.py                  cloisonnement                    REQ-S-03
  http_client.py          point unique de sortie réseau
  rate_limiter.py         quotas, persistés entre exécutions
  source_manager.py       orchestration des 5 niveaux
  pipeline.py             chaîne d'analyse partagée
  degraded_mode.py        mode dégradé signalé
  narrator.py             rédaction externe OPTIONNELLE, off par défaut
  journal.py              journal de session
  models.py               IOC, SourceResult, Analysis
tools/
  correlator.py           scoring déterministe             REQ-S-08
  file_analyzer.py        empreintes locales               REQ-S-01
  pcap_analyzer.py        extraction depuis .pcap
  static_analyzer.py      analyse PE sans exécution
  ioc_detector.py         typage et extraction d'indicateurs
  mitre.py                rattachement ATT&CK sourcé
  feeds.py                niveau 1 — feeds locaux
  bulk.py                 traitement CSV
  report.py               PDF marqué TLP
  report_journal.py       rapport de session
  vuln_enrichment.py      croisement CVE × KEV × Exploit-DB
  apis/                   base.py + 16 modules — niveaux 1, 3, 4 et 5
  scrapers/               base.py + 9 modules — 3 actifs, 1 sur clé, 5 désactivés
cache/database.py         SQLite chiffré                   REQ-S-07
dashboard/
  app.py                  serveur local 127.0.0.1:8420
  routes_pro.py           dépôt de fichier, collage, exports
  selftest.py             26 contrôles rejoués en conditions réelles
  exports.py              JSON · CSV · STIX 2.1
  static/                 interface, sans bibliothèque externe
soc/                      poste d'analyste : triage, mémoire, politique, API, retour SIEM
integrations/wazuh/       script, règles et configuration Wazuh
scripts/soc_demo.py       flux d'alertes de démonstration
scripts/fim_scan.py       un passage de surveillance des fichiers
scripts/bootstrap.py      téléchargement des feeds, validés avant d'écraser les précédents
scripts/demo.py           démonstration hors MCP
tests/                    39 fichiers, 1137 tests (1129 hors ligne)
requirements*.txt         exécution / développement (bornes de version majeure)
.github/workflows/        intégration continue : pyflakes + tests hors ligne
image/
  octupus.png             logo source
  octupus-mark.png        logo détouré, en-tête du PDF
```

Deux modules ne figuraient pas dans la spécification initiale.
`core/http_client.py` centralise **toute** sortie réseau : les contraintes
« jamais `verify=False` », « TLP = zéro requête » et « revalider chaque
redirection » ne peuvent être garanties que si elles sont appliquées à un seul
endroit — les disperser dans une vingtaine de connecteurs reviendrait à espérer
qu'aucun ne les oublie. `core/pipeline.py` factorise la séquence d'analyse
commune aux neuf outils.

---

## OCTUPUS MCP — tableau de bord

Interface locale pour piloter le serveur sans passer par Claude Desktop.
Utile pour la mise au point et pour la démonstration en soutenance.

```bash
python dashboard/app.py
```

Ouvre `http://127.0.0.1:8420`. Sept vues : **Triage** (file d'alertes du SOC, voir plus haut), **Analyse** (indicateur unique avec
jauge de score et décomposition du calcul), **Fichiers** (fichier, capture
réseau, analyse statique), **En masse** (liste collée ou CSV, avec l'entonnoir
hiérarchisé), **Session** (journal, exports, génération du rapport PDF),
**Diagnostic** (contrôles rejoués en conditions réelles), **Sources**
(inventaire, feeds, quotas consommés). Chaque vue a son adresse : `#masse`,
`#diagnostic` — un lien vers une vue reste un lien.

### Usage réel, pas démonstration

| Manque | Levée |
|---|---|
| Interface uniquement en français | **Anglais par défaut**, français au choix, mémorisé par navigateur. L'anglais est la langue de travail du renseignement sur les menaces ; le français reste disponible pour la soutenance. |
| Chemin absolu à taper au clavier | **Sélecteur de fichier et glisser-déposer**. Le fichier transite par `127.0.0.1` et est effacé dès l'analyse terminée, y compris en cas d'erreur. Au-delà de 512 Mo, le champ « chemin » lit le fichier sur place, sans copie. |
| CSV à fabriquer pour trois indicateurs | **Collage direct** d'une liste — un par ligne, ou séparés par virgules, points-virgules, espaces. Types détectés automatiquement, 500 indicateurs au maximum. |
| Conclusions prisonnières de l'interface | **Export JSON, CSV et STIX 2.1.** Le bundle STIX porte les marquages TLP officiels du FIRST — sur l'indicateur **et** sur l'observation — et s'importe tel quel dans MISP, OpenCTI ou ThreatConnect. |

Raccourcis : `/` pour le champ de recherche, `1`–`7` pour changer de vue,
`Ctrl+Entrée` pour soumettre, `Échap` pour quitter un champ.

### Sécurité du tableau de bord

« Écoute sur 127.0.0.1 » empêche un *autre poste* de joindre le tableau de bord ;
cela n'empêche pas une **page web** ouverte dans le navigateur de l'analyste de
le faire, puisque le navigateur est sur la machine. Deux attaques classiques
l'exploitent : le **DNS rebinding** (un site hostile fait pointer son nom vers
127.0.0.1 et lit les réponses) et le **CSRF** (une requête « simple » — corps
JSON déclaré `text/plain`, donc sans demande de permission — déclenche une
action). Constat d'origine : avec un `Host` et un `Origin` hostiles, le tableau
de bord répondait 200, acceptait un POST `text/plain`, et `POST /api/report`
écrasait un document existant par un PDF.

Trois contrôles sans état ferment ces voies (`dashboard/app.py`, middleware
`securite`) : le **nom d'hôte** doit être `127.0.0.1`, `localhost` ou `::1` ;
l'**origine** (`Origin`) et la relation `Sec-Fetch-Site` doivent désigner la page
elle-même ; une requête à effet n'est acceptée qu'en `application/json` ou
`multipart/form-data`. S'y ajoutent une politique de contenu stricte (aucun
script en ligne, aucune ressource distante), `X-Frame-Options: DENY`,
`nosniff` et `no-referrer`. Les polices Google ont été retirées : chaque
ouverture de la page prévenait un tiers. Un lien `?ioc=…` ou `?list=…`
**pré-remplit** le champ mais ne lance plus l'analyse — n'importe quelle page
peut envoyer le navigateur vers cette adresse.

```mermaid
flowchart TD
    REQ["Requête HTTP entrante"] --> H{"En-tête Host =<br/>127.0.0.1, localhost<br/>ou ::1 ?"}
    H -- "non" --> R403a["403 — hôte non autorisé<br/>(DNS rebinding)"]
    H -- "oui" --> O{"Origin présent et<br/>différent de la page ?"}
    O -- "oui" --> R403b["403 — origine non autorisée"]
    O -- "non" --> SF{"Sec-Fetch-Site = cross-site<br/>sur /api/ ou /reports/ ?"}
    SF -- "oui" --> R403c["403 — requête inter-sites refusée"]
    SF -- "non" --> CT{"Méthode à effet<br/>POST / PUT / PATCH / DELETE<br/>avec un type de contenu refusé ?"}
    CT -- "oui" --> R415["415 — type de contenu refusé<br/>(CSRF via text/plain)"]
    CT -- "non" --> OK["handler() — server.dispatch()"]
```

**Le dépôt de fichier n'est pas une entorse à REQ-S-01.** Cette exigence
interdit de transmettre le contenu d'un fichier à un TIERS. Ici le navigateur
et le serveur tournent sur la même machine, l'écoute est sur `127.0.0.1`, et
seule l'empreinte part vers les sources. Rien ne quitte le poste.

### Pourquoi local et non hébergé

Un tableau de bord publié en ligne devrait recevoir les indicateurs pour les
afficher — c'est-à-dire les faire sortir du poste vers un tiers. Exactement la
divulgation que le cloisonnement TLP interdit. Le serveur écoute donc sur
`127.0.0.1` uniquement, jamais `0.0.0.0`.

### Un seul chemin de code

Chaque action du tableau de bord passe par `server.dispatch()`, le même point
d'entrée que le client MCP. L'interface ne peut donc pas contourner une garde :
la garde SSRF, le cloisonnement TLP et l'absence de téléversement s'appliquent
identiquement. Vérifié — un `http://169.254.169.254/` saisi dans le champ est
refusé avec le même message que par le protocole.

Le sélecteur TLP est fonctionnel, pas décoratif : en AMBER, la vue affiche le
score obtenu sur les seules sources locales et liste les sources bloquées.

> Le cahier des charges classait l'interface web en périmètre exclu (§ 3.4).
> Elle est ajoutée ici à la demande ; le rapport doit être mis à jour en
> conséquence si ce périmètre est présenté au jury.

### Charte

Reprend le système Oktopus SOC : cyan `#00d4ff`, violet `#a855f7`, danger
`#ff4757`, fond abyssal `#0a0e1a`, Inter + JetBrains Mono, **zéro bibliothèque
JavaScript externe** — réseau de nœuds et jauge de score en Canvas 2D natif.
Thème sombre unique, assumé : un analyste travaille en salle sombre.

---

## Tests et vérification

```bash
python -m pytest -q                      # 1137 tests
python -m pytest -q -m "not network"     # 1129, strictement hors ligne
python -m pytest tests/test_ssrf.py -v   # garde SSRF
python -m pytest tests/test_tlp.py -v    # cloisonnement
```

**1129 des 1137 tests s'exécutent strictement hors ligne** — vérifié en
instrumentant `socket.connect` : zéro connexion sortante. Les 8 restants
(`tests/test_mcp_protocol.py`) lancent `server.py` en sous-processus et
interrogent réellement les sources ; ils sont marqués `network` et s'excluent
avec `-m "not network"`.

La suite couvre :

- le jeu de référence obligatoire — known-bad > 70, known-good < 20,
  pièges à faux positifs < 40, entrées malformées rejetées proprement ;
- le déterminisme du score (50 exécutions, résultat identique) ;
- 7 charges d'injection de prompt réelles — le score reste inchangé ;
- TLP:AMBER — vérification qu'**aucune** requête réseau n'est émise ;
- l'absence de toute fonction de téléversement dans `file_analyzer.py` ;
- la conformité au protocole MCP — `server.py` est lancé en sous-processus et
  interrogé en JSON-RPC, exactement comme le fait Claude Desktop ;
- l'extraction d'IOC depuis une capture réseau synthétique générée par
  scapy — les adresses internes ne doivent **pas** en ressortir ;
- l'analyse statique d'un PE sans aucune exécution ni décompression ;
- les marquages TLP des exports STIX, sur l'indicateur **et** sur l'observation ;
- l'étanchéité du cache entre deux niveaux d'une même source ;
- la nature de chaque échec de connecteur — panne, refus d'accès, quota, page
  redessinée — et le fait qu'aucune d'elles ne modifie un score.

### Les tests ne touchent à rien de réel, et ne dépendent pas de la machine

`tests/conftest.py` s'exécute **avant** tout import du projet : il redirige
l'état écrit (cache chiffré, quotas, rapports, journaux) vers un dossier
jetable (`THREAT_INTEL_STATE_DIR`) et pose des clés d'API factices. Deux défauts
en découlaient : une exécution de la suite modifiait le cache chiffré *réel* de
l'analyste, et plusieurs tests de connecteurs ne passaient que parce que le
poste de développement possédait de vraies clés — sur une machine neuve ils se
déclaraient « sans clé » et échouaient. Le sous-processus des tests de
protocole hérite de la même isolation.

Les défauts corrigés lors de l'audit du 11 octobre 2026 avaient une cause
commune : chaque composant était testé **isolé**, et les défauts vivaient
**aux jointures** (la couche MCP envoie `"AMBER"`, l'énumération attend
`"TLP:AMBER"` ; la couche MCP envoie toujours `"CLEAR"`, et le lot s'en servait
pour écraser le niveau de chaque ligne). Les fichiers `tests/test_audit_*.py`
rejouent donc le **chemin réel**, avec les formes d'entrée du client MCP, contre
l'application réelle (client de test aiohttp pour le tableau de bord) ; ils
échouent sur l'arborescence d'avant correctif. Un test structurel interdit tout
appel sortant sans `gate=` ; un fuzzing déterministe vérifie que la validation
ne laisse fuir que `ValidationError`.

### Le code doit pouvoir s'exécuter

`tests/test_code_executable.py` passe l'ensemble du projet à l'analyse statique
et échoue sur tout **nom indéfini**. Ce test existe parce qu'un connecteur a
longtemps échoué à chaque appel sur un `NameError` sans que rien ne le signale :
le connecteur attrapait l'exception et se déclarait indisponible — comportement
correct face à une panne, mais qui masquait ici du code mort. Ni la suite de
tests ni la revue ne l'avaient vu ; une analyse statique le voit
immédiatement.

---

## Sources et attributions

abuse.ch (Feodo Tracker, URLhaus, MalwareBazaar, ThreatFox) — usage non
commercial, attribution requise · VirusTotal — usage non commercial, revente
interdite · AbuseIPDB — attribution requise · MITRE ATT&CK® — MITRE
Corporation · Shodan · GreyNoise · AlienVault OTX · Spamhaus · CISA KEV ·
Exploit-DB · MaxMind GeoLite2 · PhishTank · OpenPhish · MalShare ·
CAPE Sandbox · Hybrid Analysis · Any.run · Joe Sandbox · Malpedia ·
CyberCrime Tracker · URLVoid.

**Bacs à sable publics.** Hybrid Analysis, Any.run, Joe Sandbox et CAPE
n'acceptent de nous que des empreintes : aucun fichier ne leur est soumis,
et la fonction d'envoi n'existe dans aucun de ces quatre connecteurs. Ils
apportent ce que les listes ne donnent pas — un comportement observé, et
parfois une famille nommée, qui ouvre le rattachement MITRE de niveau 2.

**Scraping.** Priorité systématique à l'API officielle ; `robots.txt` consulté
avant tout accès ; `User-Agent` identifiant le projet ; délai minimal de 2 à 3 s
par domaine ; jamais deux requêtes simultanées sur le même domaine ; cache 24 h.
ThreatFox et Exploit-DB exposent des interfaces officielles — le scraping
initialement prévu a été abandonné.

**Cadre légal.** Une adresse IP est une donnée à caractère personnel au sens du
RGPD : minimisation, rétention 90 jours, finalité limitée à la sécurité du SI.
Outil strictement **défensif** — aucun scan actif, aucune action sur un système
tiers.

---

## Procédure de révocation des clés

En cas de fuite suspectée, révoquer **immédiatement** sur la plateforme
concernée, puis régénérer et mettre à jour `.env` :

| Service | Où révoquer |
|---|---|
| VirusTotal | virustotal.com → profil → API key → *Regenerate* |
| AbuseIPDB | abuseipdb.com → account → API → *Delete* |
| Shodan | account.shodan.io → *Reset API key* |
| OTX | otx.alienvault.com → settings → *Regenerate* |
| GreyNoise | greynoise.io → account → API key |
| abuse.ch | auth.abuse.ch → *Auth-Key* |

Un secret poussé sur Git puis supprimé **reste dans l'historique** et doit être
considéré comme compromis. Rotation prévue à chaque fin de sprint, et révocation
de l'ensemble des clés à la soutenance.

---

## Limites assumées

- **La formule est auditable, pas calibrée.** Poids et demi-vies sont des choix
  d'analyste, pas des mesures. Une moyenne pondérée dilue un signal unique fort :
  VirusTotal à 70/72, seul contre des sources muettes, donne « suspect » — par
  conception, un consensus de moteurs demande une corroboration avant de franchir
  le seuil de blocage. Le plancher probant ne s'applique qu'aux listes curées.
- **Une exposition n'est pas une accusation** (voir l'enrichissement des
  vulnérabilités) : le score d'un serveur vulnérable éclaire un risque, pas une
  intention.
- **Le DNSBL parle en clair.** Les listes noires se consultent par DNS : l'adresse
  analysée est visible des trois résolveurs et des sept opérateurs, comme d'une
  requête HTTP vers une API — ce que le « paradoxe de la requête » décrit déjà.
  Le niveau TLP:AMBER l'interdit comme le reste.
- **La garde SSRF résout un nom, puis aiohttp le résout à nouveau.** Les hôtes
  des requêtes sortantes sont fixés par le code (aucun n'est choisi par un
  indicateur), ce qui borne le risque de rebinding ; la connexion n'est pas
  épinglée sur l'adresse validée.
- **Les rattachements MITRE de niveau 2 sont des tables de correspondance** —
  étiquette, catégorie ou famille de la source vers une technique —, citées avec
  leur source ; ce ne sont pas des observations sur l'indicateur. Le niveau 3 est
  une hypothèse.
- **Le journal d'audit du cache ne garde qu'un condensat à clé** (HMAC) des
  indicateurs, calculable seulement avec la clé de chiffrement. Après la mise à
  jour qui l'a introduit, les anciennes entrées du cache (clés en SHA-256 nu)
  restent inaccessibles et expirent d'elles-mêmes.
- **L'intégration continue (`.github/workflows/ci.yml`) n'a pas été exécutée
  depuis ce dépôt** : la suite l'a été sous Windows, Python 3.11 ; Linux et
  Python 3.12 sont déclarés dans la matrice mais non vérifiés ici.
- Un fichier inconnu des bases publiques restera **sans verdict** : il ne peut
  pas être soumis. L'absence de verdict vaut mieux qu'une fuite de document.
- Les scrapers dépendent de pages tierces et peuvent cesser de fonctionner sans
  préavis. Leur poids est faible et leur panne n'interrompt jamais une analyse
  (résultat partiel, pas d'exception fatale). Trois d'entre eux sont
  actuellement désactivés pour cette raison.
- Plusieurs plateformes autrefois ouvertes exigent désormais une clé. Leur refus
  est déclaré tel quel (`auth_required`) : aucun contournement n'est tenté.
- `.env` est un fichier **en clair sur le disque**. Il protège de la divulgation
  par Git, pas d'un attaquant ayant accès au système de fichiers. Le stockage
  dans le trousseau système (`keyring`) est la parade, activée pour la clé de
  chiffrement du cache.
- Pas d'analyse dynamique, pas de rétro-ingénierie, pas de réponse à incident
  automatisée : la solution *informe*, elle n'*agit* pas.
- L'interface web figurait dans les exclusions du cahier des charges (§ 3.4).
  Elle a été ajoutée à la demande, et ce README la documente plus haut. Le
  rapport de soutenance doit refléter ce périmètre élargi.
