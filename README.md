<p align="center">
  <img src="image/octupus.png" alt="Logo OCTUPUS" width="170">
</p>

<h1 align="center">OCTUPUS MCP</h1>

<p align="center">
  <b>Serveur MCP intelligent de Threat Intelligence, avec poste de triage SOC branché sur Wazuh</b>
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

**Projet académique** — cycle ingénieur Cybersécurité, TEK-UP, 2026 — 2027
Matières : *Art de Protection du Secret* et *Cyber OPS* · Encadrant : **M. Tarek Hdiji**
Réalisé par : **TBINI Mustapha Amin** · **YACCOUBI Med Aziz** · **BEN MOHRA Rayen**

---

## Sommaire

- [En clair](#en-clair)
- [Fonctionnalités](#fonctionnalités)
- [Architecture](#architecture)
- [Protection du secret](#protection-du-secret)
- [Intégration SOC avec Wazuh](#intégration-soc-avec-wazuh)
- [Les 12 outils MCP](#les-12-outils-mcp)
- [Installation](#installation)
- [Laboratoire et démonstration](#laboratoire-et-démonstration)
- [Tests](#tests)
- [Limites](#limites)
- [Documentation](#documentation)

---

## En clair

Un analyste reçoit une adresse suspecte. À la main, il ouvre plusieurs sites,
recopie, compare puis rédige. OCTUPUS interroge les sources pour lui, calcule un
**score de menace de 0 à 100** avec une formule fixe, explique chaque point et
prépare le dossier. **L'humain garde la décision.**

| Terme | Signification |
|---|---|
| **IOC** | Indicateur de compromission : IP, domaine, URL ou empreinte suspecte |
| **MCP** | Protocole qui permet à un assistant IA (Claude) d'appeler des outils |
| **SIEM / Wazuh** | Logiciel qui collecte les journaux et lève les alertes |
| **SOC** | Centre qui surveille la sécurité et traite les alertes |
| **TLP** | Code couleur qui dit avec qui une information peut être partagée |

---

## Fonctionnalités

- Analyse d'**IP, domaine, URL, empreinte, fichier, capture réseau, exécutable et listes CSV**.
- Jusqu'à **24 connecteurs** interrogés du plus discret au plus exposé.
- **Score déterministe**, calculé hors du modèle de langage, avec sa confiance.
- Rattachement **MITRE ATT&CK** et croisement des CVE avec CISA KEV et Exploit-DB.
- **Tableau de bord** local, exports PDF, JSON, CSV et STIX 2.1.
- **Triage SOC** : file priorisée, mémoire des verdicts, note de ticket, blocage proposé.
- Utilisable depuis **Claude Desktop** par 12 outils MCP.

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

## Architecture

```mermaid
flowchart TD
    CD["Claude Desktop<br/>client MCP"] -- "JSON-RPC, stdio" --> SRV
    DASH["Tableau de bord<br/>127.0.0.1:8420"] --> SRV
    WZ["Wazuh<br/>alertes de niveau 7 et plus"] -- "API /api/v1 + jeton" --> SOC

    SOC["soc/<br/>triage, politique, mémoire"] --> PIPE
    SRV["server.py<br/>12 outils"] --> PIPE
    PIPE["core/pipeline<br/>analyze_ioc()"] --> GARDES["Gardes<br/>TLP, SSRF, neutralisation"]
    GARDES --> MGR["source_manager<br/>24 connecteurs"]
    MGR --> EXT["Feeds, API, DNS, pages web"]
    MGR --> CACHE[("Cache SQLite chiffré")]
    PIPE --> CORR["correlator<br/>score 0-100"]
```

### La collecte, du plus discret au plus exposé

```mermaid
flowchart LR
    N0["0 · Cache"] --> N1["1 · Feeds locaux"] --> N2["2 · Scraping"] --> N3["3 · API ouvertes"] --> N4["4 · API avec clé"] --> N5["5 · API à quota"]
```

La collecte s'arrête dès que le verdict est suffisamment établi : **chaque
requête évitée est une divulgation évitée.**

### Le score

```
Score     = 100 × Σ(poids × verdict × fraîcheur) / Σ(poids)
Confiance = couverture × concordance × ampleur × temporel
```

Des corrections tracées s'appliquent ensuite (liste blanche, GreyNoise, plancher
des listes curées). Le calcul ne passe par aucun modèle de langage : les mêmes
réponses des sources, au même instant, donnent le même score.

| Score | Classement |
|---|---|
| 0 – 19 | bénin |
| 20 – 39 | suspect faible |
| 40 – 59 | suspect |
| 60 – 79 | probablement malveillant |
| 80 – 100 | malveillant confirmé |

---

## Protection du secret

Interroger une source, c'est lui révéler qu'on s'intéresse à un indicateur.

- **Aucun fichier n'est envoyé** : seules les empreintes et les indicateurs extraits peuvent être interrogés.
- **TLP** : en `AMBER`, aucune source externe ; en `RED`, aucune sortie réseau, pas même DNS.
- **Garde SSRF** : adresses internes et métadonnées cloud refusées avant toute sortie.
- **Cache chiffré** au repos, secrets dans `.env` (jamais versionné).
- **Injection de prompt** : texte tiers neutralisé, et le score ne dépend pas du modèle.
- **Indicateurs internes** d'une alerte jamais envoyés à une source.

<p align="center">
  <img src="docs/images/analyse-amber.png" alt="Analyse en TLP AMBER : sources externes bloquées" width="700">
</p>

---

## Intégration SOC avec Wazuh

```mermaid
flowchart LR
    A["Machine surveillée<br/>agent Wazuh"] --> B["Wazuh manager<br/>détecte"]
    B -- "alerte" --> C["OCTUPUS<br/>enrichit et priorise"]
    C -- "décision<br/>règles 100900 à 100903" --> B
    C --> D["Analyste<br/>juge, approuve, documente"]
```

```
Priorité = 0,75 × poids du pire indicateur + 0,25 × gravité de la règle Wazuh
           + bonus actif critique et répétitions
```

| Décision | Condition | Règle Wazuh |
|---|---|---|
| `escalate` | priorité ≥ 75, liste curée, indicateur surveillé ou confirmé, règle critique | 100901 (niveau 12) |
| `investigate` | priorité ≥ 40 | 100902 (niveau 8) |
| `likely_false_positive` | priorité < 20 avec garde-fous | 100903 (niveau 0) |
| `review` | autres cas | 100900 (niveau 3) |

Un blocage est **proposé, jamais exécuté sans approbation**. L'assistant IA ne
peut ni approuver, ni rendre un verdict.

### Résultats observés en laboratoire

| | Scénario 1 | Scénario 2 |
|---|---|---|
| Nature | force brute SSH **réelle** | attaque **simulée** par des lignes de journal |
| Source | conteneur attaquant (interne) | adresse listée par Feodo Tracker |
| Priorité | 53 / 100 | 80 / 100 |
| Décision | `investigate` | `escalate`, blocage proposé |

<p align="center">
  <img src="docs/images/triage-file.png" alt="File de triage : l'alerte à 80 en tête" width="600"><br><br>
  <img src="docs/images/triage-detail.png" alt="Indicateur Feodo Tracker et blocage en attente d'approbation" width="720"><br><br>
  <img src="docs/images/wazuh-escalade.png" alt="Dans Wazuh : la décision OCTUPUS revient sous forme de règles" width="850">
</p>

---

## Les 12 outils MCP

| Outil | Rôle |
|---|---|
| `threat_intel_check_ip` | Réputation d'une adresse IP |
| `threat_intel_check_domain` | Réputation d'un domaine |
| `threat_intel_check_url` | Analyse d'une URL, après la garde SSRF |
| `threat_intel_check_hash` | Recherche d'une empreinte MD5, SHA-1 ou SHA-256 |
| `threat_intel_analyze_file` | Empreintes locales et analyse statique |
| `threat_intel_analyze_pcap` | Indicateurs extraits d'une capture réseau |
| `threat_intel_static_analysis` | Exécutable ou script, sans exécution |
| `threat_intel_bulk_analyze` | Traitement d'un CSV |
| `threat_intel_generate_report` | Rapport PDF marqué TLP |
| `threat_intel_triage_alert` | Trier une alerte |
| `threat_intel_triage_queue` | Lire la file priorisée |
| `threat_intel_alert_note` | Rédiger la note de ticket |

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

---

## Installation

Prérequis : Python 3.11 ou plus, Git.

```bash
git clone https://github.com/Pablo-100/OCTUPUS-MCP.git
cd OCTUPUS-MCP
python -m venv .venv
.venv\Scripts\activate            # Windows
source .venv/bin/activate         # Linux / macOS

pip install -r requirements.txt
cp .env.example .env              # clés d'API facultatives
python scripts/bootstrap.py       # télécharge les feeds locaux
python dashboard/app.py           # http://127.0.0.1:8420
```

Le serveur **fonctionne sans clé d'API** ; les clés (VirusTotal, AbuseIPDB, OTX,
GreyNoise, Shodan, abuse.ch) ajoutent des sources.

### Claude Desktop

Ajouter à `claude_desktop_config.json`
(Windows : `%APPDATA%\Claude\`), puis quitter et relancer Claude Desktop :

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

---

## Laboratoire et démonstration

Le laboratoire tient sur un seul poste avec Docker.

1. Installer [wazuh-docker](https://github.com/wazuh/wazuh-docker) `v4.14.11`
   (`single-node`), **publier les ports sur `127.0.0.1` seulement** et changer
   les mots de passe par défaut.
2. Brancher l'intégration en suivant [docs/SOC_INTEGRATION.md](docs/SOC_INTEGRATION.md)
   (script, règles, jeton).
3. Démarrer la victime et l'attaquant :

```bash
docker compose -f lab/docker-compose.yml up -d --build
docker exec attacker /attack.sh                  # attaque réelle, interne
python scripts/demo_attack.py external           # attaque externe simulée
```

Sans Wazuh, des alertes d'exemple peuvent être injectées :

```bash
python scripts/soc_demo.py --tlp AMBER           # rien ne sort du poste
```

<p align="center">
  <img src="docs/images/wazuh-agent.png" alt="Agent Wazuh actif sur la victime web01" width="850">
</p>

<table>
  <tr>
    <td width="50%"><img src="docs/images/attaque-ssh.png" alt="Douze tentatives SSH depuis le conteneur attaquant"></td>
    <td width="50%"><img src="docs/images/ticket.png" alt="Note de ticket générée"></td>
  </tr>
  <tr>
    <td align="center"><i>L'attaque lancée depuis le conteneur attaquant</i></td>
    <td align="center"><i>La note de ticket générée</i></td>
  </tr>
</table>

<p align="center">
  <img src="docs/images/journal-victime.png" alt="Journal de la victime : échecs de mot de passe depuis l'attaquant" width="700"><br>
  <i>Les traces de l'attaque dans le journal de la victime</i>
</p>

---

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q                    # 1137 tests
python -m pytest -q -m "not network"   # 1129, sans réseau
```

Sur un clone neuf, quelques tests sont ignorés (*skipped*) tant que les feeds
n'ont pas été téléchargés avec `scripts/bootstrap.py`.

<p align="center">
  <img src="docs/images/tests.png" alt="Résultat pytest : 1137 tests réussis" width="650">
</p>

---

## Limites

- Prototype validé en laboratoire sur **un seul poste**, pas en production.
- **Pas de TLS** entre Wazuh et OCTUPUS dans le laboratoire.
- Aucun pare-feu, SOAR ou TheHive réel n'a été branché.
- Score et seuils **auditables mais non calibrés** sur des alertes réelles.
- Temps gagné **non mesuré**.
- **Défaut connu** : juger une alerte « Bénin » ou « Faux positif » la ferme mais
  laisse son blocage proposé approuvable.

---

## Documentation

| Document | Contenu |
|---|---|
| [docs/TECHNIQUE.md](docs/TECHNIQUE.md) | Détail complet : sources, formule, TLP, sécurité, performance |
| [docs/SOC_INTEGRATION.md](docs/SOC_INTEGRATION.md) | Intégration SIEM, API, politique de triage, modèle de menace |
| [docs/DEMO_SCREENSHOTS.md](docs/DEMO_SCREENSHOTS.md) | Dérouler la démonstration pas à pas |

## Usage et attributions

Outil **strictement défensif** : aucun scan actif, aucune action sur un système
tiers. L'attaque du laboratoire vise uniquement un conteneur local. Les sources
interrogées gardent leurs propres conditions d'utilisation, listées dans
[la documentation technique](docs/TECHNIQUE.md#sources-et-attributions).
