<p align="center">
  <img src="image/octupus.png" alt="OCTUPUS" width="150">
</p>

# mcp-threat-intel

Serveur MCP de Threat Intelligence — analyse d'indicateurs de compromission
depuis Claude Desktop, sans machine virtuelle ni conteneur.

**Projet académique** — cycle ingénieur Cybersécurité, TEK-UP
Matières : *Art de Protection du Secret* + *Cyber OPS* · Encadrant : M. Tarek Hdiji
Équipe : TBINI Mustapha Amin · BEN MOHRA Rayen · YACCOUBI Med Aziz

---

## Ce que fait le projet

Soumettez une adresse IP, un domaine, une URL, une empreinte, un fichier, une
capture Wireshark ou un exécutable. Le serveur interroge jusqu'à 24 sources de
renseignement, recoupe leurs verdicts et rend :

- un **score de menace 0-100**, calculé par une formule déterministe ;
- le **détail de chaque source** ayant contribué, avec son poids ;
- le **rattachement MITRE ATT&CK**, toujours sourcé ;
- les **vulnérabilités exposées**, croisées avec CISA KEV et Exploit-DB ;
- un **rapport PDF** marqué TLP.

### Enrichissement des vulnérabilités

Shodan InternetDB rend la liste des CVE associées à une adresse. Brute, elle
n'apprend rien : `CVE-2021-44228` n'est exploitable comme information que si
l'on sait qu'elle est **activement exploitée** et qu'il existe un **exploit
public**. `tools/vuln_enrichment.py` croise donc chaque CVE découverte avec :

| Référentiel | Question à laquelle il répond | Accès |
|---|---|---|
| **CISA KEV** (1 713 CVE) | exploitée en conditions réelles ? liée à un rançongiciel ? | feed local, instantané |
| **Exploit-DB** (25 098 CVE) | un exploit public existe-t-il ? | feed local |
| **NVD** | quelle sévérité CVSS, et de quoi s'agit-il ? | API, plafonnée à 8 requêtes |

Le croisement s'exécute **après** la collecte — il dépend de ce que les sources
ont rendu — et produit un verdict de source à part entière, qui entre dans la
formule comme les autres. Ce n'est pas un bonus appliqué en douce au score.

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

---

## Installation

```bash
git clone <depot> && cd mcp-threat-intel
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # Linux / macOS

pip install -r requirements.txt
cp .env.example .env            # puis renseigner les clés souhaitées
python scripts/bootstrap.py     # télécharge les feeds locaux (~65 Mo)
```

> **Windows** — `python-magic` exige une DLL native ; `requirements.txt`
> installe `python-magic-bin` à sa place. Si l'import échoue malgré tout,
> la détection de type bascule sur les signatures intégrées à
> `tools/file_analyzer.py`, qui couvrent PE, ELF, PDF, Office, archives et
> captures. Aucune fonctionnalité n'est perdue.

**Le serveur fonctionne sans aucune clé API.** Les feeds locaux et les APIs
sans clé suffisent à produire un verdict. Les clés ajoutent VirusTotal,
AbuseIPDB, OTX, GreyNoise et Shodan.

### Vérification

```bash
python scripts/demo.py --inventory     # sources détectées et configurées
python scripts/demo.py --self-test     # jeu de référence known-bad / known-good
python scripts/demo.py 8.8.8.8         # analyse complète en terminal
python -m pytest -q                    # 443 tests
python -m pytest -q -m "not network"   # 435, strictement hors ligne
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

Redémarrer Claude Desktop. Les 9 outils apparaissent dans le menu des outils.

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

> Les noms respectent `^[a-zA-Z0-9_-]{1,128}$`. Une nomenclature à points
> (`threat_intel.ip.analyze`) serait **rejetée dès le premier appel** : le point
> n'est pas un caractère valide.

---

## Le calcul du score

```
Score     = 100 × Σ(wᵢ · sᵢ · fᵢ) / Σ(wᵢ)    sur les sources ayant répondu
fᵢ        = 0,5 ^ (Δt_jours / demi_vie)

Confiance = couverture × concordance × ampleur × temporel
temporel  = plancher + (1 − plancher) × part_du_poids_datée
```

**Le facteur temporel** répond à une question que le moteur passait sous
silence : que vaut une source qui ne date pas son observation ?

Elle était traitée comme parfaitement fraîche. C'était juste pour un feed
local — il ne contient que des entrées vivantes — et appliqué à tort à
tout le reste. La plupart des sources datent désormais leur réponse ; deux
déclarent une fraîcheur **exacte** et seulement celles-là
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

Le rapport PDF et le tableau de bord nomment les sources concernées, et
`correlator.explain()` publie le facteur pour que le produit reste
refaisable à la main (REQ-S-08).

Demi-vies : **IP 3 j** · **domaine 7 j** · **empreinte 90 j**.

Poids : VirusTotal 25 · feeds abuse.ch / AbuseIPDB 20 · OTX 15 · ThreatFox 10 ·
Talos / IPVoid / Hybrid Analysis 8 · URLVoid / MXToolbox 7 · Shodan 5.

### Quatre corrections, toutes tracées

| Règle | Effet | Pourquoi |
|---|---|---|
| **Liste blanche** | plafond à 10 | `8.8.8.8` cumule des milliers de signalements erronés. Sans cette règle, l'outil le classerait malveillant et perdrait toute crédibilité. |
| **GreyNoise** | −15 points | Une machine qui balaie Internet entier ne cible pas l'organisation. |
| **Silence spécialisé** | poids × 0,25 | Feodo ne connaît que des C2 : son « absent de ma liste » ne prouve pas la bénignité. Sans ce correctif, trois listes muettes dilueraient le verdict d'une quatrième qui a identifié la menace. |
| **Plancher probant** | minimum 75 | À l'inverse, un C2 actif confirmé par une liste curée ne redevient pas bénin faute de confirmation ailleurs. |

`python scripts/demo.py <ioc>` affiche la décomposition complète : chaque point
du score remonte à la source qui l'a produit (REQ-S-08). Le jury doit pouvoir
refaire le calcul à la main.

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
| `RED` | **toute sortie réseau bloquée** |

```bash
python scripts/demo.py 50.16.16.211 --tlp AMBER
```

Le rapport indique alors explicitement quelles sources n'ont **pas** été
consultées. Les IOC AMBER et RED sont stockés dans une base séparée, non
exportable.

### MD5 et SHA-1

Les deux sont **cryptographiquement cassés**. Ils sont conservés comme clés de
recherche historiques — beaucoup de bases n'indexent que le MD5 — mais SHA-256
est l'identifiant pivot. En cas de divergence de verdict entre empreintes, le
verdict le plus défavorable est retenu **et la divergence est signalée** : elle
peut signer une attaque par collision.

---

## Rédaction narrative externe — optionnelle, désactivée par défaut

Elle couvre les **cinq** sorties du projet : analyse d'un indicateur,
empreintes de fichier, capture réseau, analyse statique et traitement en
lot. Chacune passe par les mêmes trois garde-fous, sans exception —
narrateur actif, cloisonnement TLP, charge neutralisée — et **aucune ne
touche à un score** : ils sont calculés par `tools/correlator.py` avant
que le modèle ne reçoive quoi que ce soit.

Deux comportements méritent d'être connus :

- **Une reprise unique sur refus de débit.** Les paliers gratuits
  répondent souvent `429` sur deux appels rapprochés ; une seule reprise
  suffit à passer. Une clé refusée (`401`), elle, ne donne lieu à aucune
  reprise : elle ne s'arrangera pas en attendant.
- **Une indisponibilité se dit.** Quand la rédaction échoue malgré tout,
  le rapport le mentionne et rappelle que le verdict chiffré est complet
  sans elle. Un bloc qui disparaît en silence laisse croire à une panne de
  l'outil.


Dans l'architecture normale, le modèle de langage est le **client**
(Claude Desktop) : le serveur renvoie un verdict calculé, le client rédige.
Aucune donnée ne sort vers un service de modèle.

`core/narrator.py` ajoute un second chemin — faire rédiger le résumé par un
modèle distant — avec un **coût de confidentialité réel** : appeler un
fournisseur externe divulgue l'indicateur investigué, exactement comme le
ferait une requête VirusTotal. C'est le paradoxe de la requête, appliqué à
soi-même.

Trois garde-fous non contournables :

| # | Garde-fou | Vérifié par |
|---|---|---|
| 1 | **Désactivé par défaut** — il faut poser `NARRATOR_ENABLED=true` | `test_desactive_par_defaut` |
| 2 | **Bloqué sur TLP:AMBER et RED** — aucun appel émis, message explicite | `test_tlp_restrictif_bloque_la_redaction` |
| 3 | **Seule la charge neutralisée sort** — champs typés, textes libres retirés | `test_aucun_texte_libre_de_source_ne_sort` |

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
couverture est une donnée, pas une note de bas de page. Un rapport partiel
annoncé est exploitable ; un refus ne l'est pas, et un rapport partiel
silencieux est pire que les deux.

---

## Mode dégradé

Pas de données simulées en exploitation. Présenter du fictif avec l'apparence du
réel ferait courir le risque qu'un analyste décide sur un verdict fabriqué.

Hors ligne, la solution s'appuie sur des données **réelles mais potentiellement
obsolètes** — cache et feeds locaux — sous un bandeau non dissimulable indiquant
l'âge exact de chaque source. Les simulations restent cantonnées aux tests.

---

## Structure

```
server.py                 point d'entrée MCP, 9 outils
config.py                 TTL, poids, demi-vies, plages SSRF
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
  models.py               IOC, SourceResult, Analysis
tools/
  correlator.py           scoring déterministe             REQ-S-08
  file_analyzer.py        empreintes locales               REQ-S-01
  pcap_analyzer.py        extraction depuis .pcap
  static_analyzer.py      analyse PE sans exécution
  mitre.py                rattachement ATT&CK sourcé
  feeds.py                niveau 1 — feeds locaux
  bulk.py                 traitement CSV
  report.py               PDF marqué TLP
  vuln_enrichment.py      croisement CVE x KEV x Exploit-DB
  apis/                   10 connecteurs
  scrapers/               7 connecteurs
cache/database.py         SQLite chiffré                   REQ-S-07
scripts/bootstrap.py      téléchargement des feeds
scripts/demo.py           démonstration hors MCP
tests/                    443 tests (435 hors ligne)
image/
  octupus.png             logo source
  octupus-mark.png        logo détouré, en-tête du PDF
dashboard/static/
  octupus.svg             logo vectoriel — favicon et réemploi
  octupus-64.png          favicon de repli (Safari)
```

Deux modules ne figuraient pas dans la spécification initiale.
`core/http_client.py` centralise **toute** sortie réseau : les contraintes
« jamais `verify=False` », « TLP = zéro requête » et « revalider chaque
redirection » ne peuvent être garanties que si elles sont appliquées à un seul
endroit — les disperser dans seize connecteurs reviendrait à espérer qu'aucun ne
les oublie. `core/pipeline.py` factorise la séquence d'analyse commune aux neuf
outils.

---

## OCTUPUS MCP — tableau de bord

Interface locale pour piloter le serveur sans passer par Claude Desktop.
Utile pour la mise au point et pour la démonstration en soutenance.

```bash
python dashboard/app.py
```

Ouvre `http://127.0.0.1:8420`. Six vues : **Analyse** (indicateur unique avec
jauge de score et décomposition du calcul), **Fichiers** (fichier, capture
réseau, analyse statique), **En masse** (liste collée ou CSV, avec l'entonnoir
hiérarchisé), **Session** (journal, exports, génération du rapport PDF),
**Diagnostic** (23 contrôles rejoués en conditions réelles), **Sources**
(inventaire, feeds, quotas consommés). Chaque vue a son adresse : `#masse`,
`#diagnostic` — un lien vers une vue reste un lien.

### Usage réel, pas démonstration

Quatre manques rendaient l'outil pénible à utiliser pour de bon. Ils sont
levés :

| Manque | Levée |
|---|---|
| Interface uniquement en français | **Anglais par défaut**, français au choix, mémorisé par navigateur. L'anglais est la langue de travail du renseignement sur les menaces ; le français reste disponible pour la soutenance. |
| Chemin absolu à taper au clavier | **Sélecteur de fichier et glisser-déposer**. Le fichier transite par `127.0.0.1` et est effacé dès l'analyse terminée, y compris en cas d'erreur. Au-delà de 512 Mo, le champ « chemin » lit le fichier sur place, sans copie. |
| CSV à fabriquer pour trois indicateurs | **Collage direct** d'une liste — un par ligne, ou séparés par virgules, points-virgules, espaces. Types détectés automatiquement, 500 indicateurs au maximum. |
| Conclusions prisonnières de l'interface | **Export JSON, CSV et STIX 2.1.** Le bundle STIX porte les marquages TLP officiels du FIRST et s'importe tel quel dans MISP, OpenCTI ou ThreatConnect. |

Raccourcis : `/` pour le champ de recherche, `1`–`6` pour changer de vue,
`Ctrl+Entrée` pour soumettre, `Échap` pour quitter un champ.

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

## Tests

```bash
python -m pytest -q                      # 443 tests
python -m pytest -q -m "not network"     # 435, strictement hors ligne
python -m pytest tests/test_ssrf.py -v   # garde SSRF
python -m pytest tests/test_tlp.py -v    # cloisonnement
```

**435 des 443 tests s'exécutent strictement hors ligne** — vérifié en
instrumentant `socket.connect` : zéro connexion sortante, 1,3 seconde. Les 8
restants (`tests/test_mcp_protocol.py`) lancent `server.py` en sous-processus
et interrogent réellement les sources ; ils sont marqués `network` et
s'excluent avec `-m "not network"`.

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
- l'analyse statique d'un PE sans aucune exécution ni décompression.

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

Un secret poussé sur Git puis supprimé **reste dans l'historique** et doit être
considéré comme compromis. Rotation prévue à chaque fin de sprint, et révocation
de l'ensemble des clés à la soutenance.

---

## Limites assumées

- Un fichier inconnu des bases publiques restera **sans verdict** : il ne peut
  pas être soumis. L'absence de verdict vaut mieux qu'une fuite de document.
- Les scrapers dépendent de pages tierces et peuvent cesser de fonctionner sans
  préavis. Leur poids est faible et leur panne n'interrompt jamais une analyse
  (résultat partiel, pas d'exception fatale).
- `.env` est un fichier **en clair sur le disque**. Il protège de la divulgation
  par Git, pas d'un attaquant ayant accès au système de fichiers. Le stockage
  dans le trousseau système (`keyring`) est la parade, activée pour la clé de
  chiffrement du cache.
- Pas d'analyse dynamique, pas de rétro-ingénierie, pas de réponse à incident
  automatisée : la solution *informe*, elle n'*agit* pas.
- L'interface web figurait dans les exclusions du cahier des charges (§ 3.4).
  Elle a été ajoutée à la demande, et ce README la documente plus haut : la
  ligne qui l'excluait encore ici a donc été retirée. Le rapport de soutenance
  doit refléter ce périmètre élargi.
