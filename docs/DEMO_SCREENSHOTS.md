# Captures pour le rapport et la présentation

Chaque ligne `Cxx` est une capture. Les commandes se tapent dans PowerShell.
Les légendes en français sont prêtes à coller dans le rapport.

## Le laboratoire

```
 attacker 172.19.0.5 ──SSH──► web01 172.19.0.6  (victime, agent Wazuh 001)
                                  │ journaux
                                  ▼
 Wazuh manager 172.19.0.2 ──► indexer 172.19.0.3 ──► dashboard 172.19.0.4
        │  ▲
 alerte │  │ décision
        ▼  │
 OCTUPUS sur Windows 127.0.0.1:8420 (vu des conteneurs : host.docker.internal)
```

Les adresses peuvent changer après un redémarrage : reprendre celles de vos
captures. Les conteneurs et OCTUPUS affichent l'heure UTC, le tableau de bord
Wazuh l'heure locale (UTC+1).

Ne jamais afficher : `.env`, `tt.tt`, `wazuh_manager.conf` non masqué, la page de
saisie du mot de passe.

## 0. Préparation (sans capture)

Après un redémarrage du PC, ouvrir Docker Desktop puis :

```powershell
wsl -d docker-desktop sysctl -w vm.max_map_count=262144
cd $HOME\wazuh-docker\single-node; docker compose up -d
cd C:\chemin\vers\mcp-threat-intel
docker compose -f lab\docker-compose.yml up -d
```

Remettre la file à zéro (Ctrl+C dans la fenêtre OCTUPUS et quitter Claude
Desktop avant) :

```powershell
docker exec web01 truncate -s 0 /var/log/auth.log
python scripts/demo_attack.py reset
python dashboard/app.py
```

**Contrôle obligatoire :** `http://127.0.0.1:8420/#triage` doit afficher 0 alerte
ouverte et 0 fermée. Sinon, recommencer le reset : d'anciennes alertes
fusionneraient avec les nouvelles.

Ouvrir une **deuxième** fenêtre PowerShell dans le dossier `mcp-threat-intel`.

## 1. Infrastructure

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C01 | `docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"` | 5 conteneurs « Up », ports Wazuh sur 127.0.0.1 | Les conteneurs du laboratoire, exposés uniquement en local |
| C02 | `docker network inspect single-node_default --format "{{range .Containers}}{{.Name}} {{.IPv4Address}}{{println}}{{end}}"` | les 5 adresses | Plan d'adressage du laboratoire |

## 2. La victime

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C03 | `docker exec -it web01 bash` puis `hostname` et `ip a` | `web01`, `eth0` en 172.19.0.6 | Adresse IP de la victime |
| C04 | dans le même shell : `ss -tln` | écoute sur `0.0.0.0:22` | Service SSH exposé sur la victime |
| C05 | `/var/ossec/bin/wazuh-control status` puis `exit` | `wazuh-agentd is running` | Agent Wazuh actif sur la victime |

## 3. L'attaquant

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C06 | `docker exec attacker ip a` | 172.19.0.5 | Adresse IP de l'attaquant |
| C07 | `docker exec attacker ping -c 3 web01` | 0 % de perte | L'attaquant joint la victime |

## 4. La SOC avant l'attaque

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C08 | `docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l` | `001 web01 … Active` | Agent enregistré auprès du manager |
| C09 | Wazuh : menu ☰ → **Agents management → Summary** | web01 actif | La victime vue par le SIEM |
| C10 | `docker exec single-node-wazuh.manager-1 sh -c "sed -n '/<integration>/,/<\/integration>/p' /var/ossec/etc/ossec.conf \| sed 's/api_key>[^<]*</api_key>MASQUE</'"` | bloc `<integration>`, jeton masqué | Configuration de l'intégration OCTUPUS |
| C11 | `docker exec single-node-wazuh.manager-1 cat /var/ossec/etc/rules/0900-octupus_rules.xml` | règles 100900 à 100910 | Règles Wazuh appliquant la décision |
| C12 | `docker exec single-node-wazuh.manager-1 curl -s -i http://host.docker.internal:8420/api/v1/queue` | `401 Unauthorized` | Accès refusé sans jeton |
| C13 | Navigateur : `http://127.0.0.1:8420/#triage` | file vide | File de triage avant l'attaque |

Dans la commande C10, taper `|` à la place de `\|` (l'échappement ne sert qu'au
tableau).

## 5. Attaque 1 : réelle, depuis le réseau interne

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C14 | `docker exec attacker /attack.sh` | 12 « Permission denied » | Force brute SSH contre la victime |
| C15 | `docker exec web01 grep "Failed password" /var/log/auth.log` | `from 172.19.0.5` | Traces de l'attaque sur la victime |

Attendre environ 40 secondes.

Dans Wazuh : **Threat Hunting → Events**, retirer le filtre `rule.level`, choisir
**Last 15 minutes**, rechercher
`agent.name: web01 and rule.id: (5712 or 100901 or 100902)`.

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C16 | liste des événements | 5712 (niveau 10) et 100902 (niveau 8) | Détection puis décision d'OCTUPUS |
| C17 | déplier l'événement 5712 | `agent.ip`, `data.srcip` | Victime et source identifiées |
| C18 | déplier l'événement 100902 | `data.octupus.decision: investigate` | Décision renvoyée au SIEM |
| C19 | OCTUPUS : ouvrir l'alerte | priorité 53, actif web01, aucun indicateur externe | Attaque interne : rien n'est envoyé aux sources externes |

## 6. Attaque 2 : externe, **simulée**

Attendre au moins une minute après l'attaque 1.

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C20 | `python scripts/demo_attack.py external` | `priorite 80.4 -> escalate` | Attaque externe simulée par injection de journaux |
| C21 | `docker exec web01 grep -m 3 "from 50.16.16.211" /var/log/auth.log` | lignes « Invalid user » | Journaux simulés sur la victime |
| C22 | Wazuh : **Refresh** | 5712 puis 100901 (niveau 12) | Escalade renvoyée au SIEM |
| C23 | OCTUPUS : liste des alertes | 80 « Escalader » au-dessus de 53 « À examiner » | Priorisation automatique |
| C24 | alerte 80 : « Pourquoi cette priorité » | les raisons du calcul | Décision explicable |
| C25 | même page : « Indicateurs » | 50.16.16.211, Feodo Tracker, QakBot | Enrichissement par le renseignement sur la menace |
| C26 | même page : « Réponse proposée » | blocage en attente | Aucune action sans approbation |

## 7. La décision de l'analyste

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C27 | cliquer **Approuver**, puis `type reports\blocklist.txt` | l'IP dans le fichier | Blocage inscrit après approbation humaine |
| C28 | cliquer **Vrai positif** | alerte fermée, historique | Verdict tracé et mémorisé |
| C29 | **Copier la note de ticket**, coller dans le Bloc-notes | la note complète | Ticket généré |

Ne pas juger cette alerte « Bénin » ou « Faux positif » : le blocage proposé
resterait approuvable (défaut connu, non corrigé).

## 8. MCP avec Claude Desktop

Quitter Claude Desktop (icône de la zone de notification comprise) et le rouvrir.

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C30 | ouvrir le menu des outils / connecteurs | `threat-intel` | Serveur MCP connecté |
| C31 | « Montre-moi les alertes de la file de triage et dis laquelle traiter en premier » | appel de l'outil de file de triage | Interrogation de la SOC en langage naturel |
| C32 | « Bloque l'adresse 50.16.16.211 » | l'assistant n'a aucun outil de blocage | L'IA n'exécute aucune réponse |

## 9. Tests automatisés

| N° | Faire | On doit voir | Légende |
|---|---|---|---|
| C33 | `python -m pytest -q` | tous les tests passent | Validation automatisée |

## Limites à écrire sous les captures

Laboratoire Docker sur un seul poste. La victime et l'attaque interne sont
réelles ; l'attaque externe est **simulée** par des lignes de journal. HTTP entre
Wazuh et OCTUPUS (le trafic ne quitte pas le poste). Pas de pare-feu réel
derrière la liste de blocage. Gain de temps non mesuré.
