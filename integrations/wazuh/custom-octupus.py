#!/usr/bin/env python3
"""Integration Wazuh -> OCTUPUS -> Wazuh.

Appelee par `integratord` pour chaque alerte depassant le niveau configure
(voir ossec-integration.xml). Elle :

  1. depose l'alerte sur l'API OCTUPUS (POST /api/v1/alerts?wait=...) ;
  2. recupere la decision : priorite, verdict par indicateur, MITRE, raisons ;
  3. reinjecte cette decision dans Wazuh comme un nouvel evenement
     (integration=octupus), sur lequel les regles de 0900-octupus_rules.xml
     relevent ou abaissent le niveau.

Aucune dependance hors bibliotheque standard : elle tourne dans le Python
embarque de Wazuh. Elle ne leve jamais vers integratord : une panne d'OCTUPUS
ne doit pas perturber la chaine d'alertes, elle est journalisee et c'est tout.

Arguments fournis par integratord :  <fichier d'alerte> <api_key> <hook_url> [-d]
`api_key` porte ici le jeton OCTUPUS (SOC_API_TOKEN / SOC_API_TOKENS).

Variables d'environnement facultatives :
  OCTUPUS_WAIT      secondes d'attente de l'enrichissement (defaut 25, max 60)
  OCTUPUS_CA_FILE   autorite de certification privee pour un service en TLS
La verification du certificat n'est JAMAIS desactivee.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

WAZUH_PATH = os.environ.get("WAZUH_PATH", "/var/ossec")
SOCKET_WAZUH = os.path.join(WAZUH_PATH, "queue", "sockets", "queue")
JOURNAL = os.path.join(WAZUH_PATH, "logs", "integrations.log")
DEBUG = False


def journal(message: str) -> None:
    ligne = f"{time.strftime('%Y/%m/%d %H:%M:%S')} octupus: {message}\n"
    try:
        with open(JOURNAL, "a", encoding="utf-8") as fh:
            fh.write(ligne)
    except OSError:
        sys.stderr.write(ligne)


def lire_alerte(chemin: str) -> dict:
    with open(chemin, encoding="utf-8") as fh:
        return json.load(fh)


def _contexte_tls():
    ca = os.environ.get("OCTUPUS_CA_FILE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def deposer(hook_url: str, jeton: str, alerte: dict, attente: int = 25) -> dict | None:
    """POST de l'alerte. -> reponse JSON, ou None en cas d'echec."""
    attente = max(0, min(60, int(attente)))
    url = f"{hook_url}{'&' if '?' in hook_url else '?'}wait={attente}"
    requete = urllib.request.Request(
        url, data=json.dumps(alerte).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {jeton}",
                 "User-Agent": "wazuh-integration-octupus/1.0"})
    try:
        with urllib.request.urlopen(requete, timeout=attente + 10,
                                    context=_contexte_tls()) as reponse:
            return json.loads(reponse.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        journal(f"HTTP {exc.code} de l'API OCTUPUS")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        journal(f"API OCTUPUS injoignable : {type(exc).__name__}")
    return None


def evenement_wazuh(alerte: dict, reponse: dict) -> dict | None:
    """Decision OCTUPUS -> evenement a reinjecter. None si rien a dire."""
    if not reponse or reponse.get("ignored") or reponse.get("duplicate"):
        return None
    doc = reponse.get("alert") or {}
    if not doc.get("decision"):
        return None                      # enrichissement pas encore termine
    entrees = [e for e in doc.get("enrichment") or [] if e.get("score") is not None]
    pire = max(entrees, key=lambda e: e["score"], default={})
    return {
        "integration": "octupus",
        "octupus": {
            "alert_id": doc.get("id"),
            "decision": doc.get("decision"),
            "priority": doc.get("priority"),
            "status": doc.get("status"),
            "tlp": doc.get("tlp"),
            "worst_indicator": pire.get("value"),
            "worst_score": pire.get("score"),
            "band": pire.get("band"),
            "mitre": sorted({t for e in entrees for t in e.get("mitre", [])}),
            "reasons": [r.get("en", "") for r in (doc.get("reasons") or [])][:5],
        },
        "origin": {
            "rule_id": (alerte.get("rule") or {}).get("id"),
            "alert_id": alerte.get("id"),
            "agent": (alerte.get("agent") or {}).get("name"),
        },
    }


def envoyer_a_wazuh(evenement: dict, agent: dict | None) -> None:
    corps = json.dumps(evenement)
    if not agent or agent.get("id") in (None, "000"):
        message = f"1:octupus:{corps}"
    else:
        message = (f"1:[{agent['id']}] ({agent.get('name', '')}) "
                   f"{agent.get('ip', 'any')}->octupus:{corps}")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(SOCKET_WAZUH)
        sock.send(message.encode("utf-8"))
    finally:
        sock.close()


def main(argv: list[str]) -> int:
    global DEBUG
    if len(argv) < 4:
        sys.stderr.write("usage: custom-octupus <alert_file> <token> <hook_url> [-d]\n")
        return 1
    DEBUG = "-d" in argv[4:]
    fichier, jeton, hook = argv[1], argv[2], argv[3]
    try:
        alerte = lire_alerte(fichier)
    except (OSError, ValueError) as exc:
        journal(f"alerte illisible : {type(exc).__name__}")
        return 0

    # Garde anti-boucle : l'evenement que nous reinjectons declenche lui-meme
    # des regles, donc potentiellement l'integration.
    if "octupus" in (alerte.get("rule") or {}).get("groups", []) \
            or (alerte.get("data") or {}).get("integration") == "octupus":
        return 0

    reponse = deposer(hook, jeton, alerte,
                      int(os.environ.get("OCTUPUS_WAIT", "25")))
    evenement = evenement_wazuh(alerte, reponse)
    if DEBUG:
        journal(f"reponse : {json.dumps(reponse)[:500]}")
    if evenement is None:
        return 0
    try:
        envoyer_a_wazuh(evenement, alerte.get("agent"))
    except OSError as exc:
        journal(f"socket Wazuh inaccessible : {type(exc).__name__}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
