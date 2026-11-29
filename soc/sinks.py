"""Retour d'information vers le SOC — et execution des reponses approuvees.

Un enrichissement qui reste dans l'outil qui l'a produit oblige l'analyste a
venir le chercher. Ici il part la ou l'analyste travaille deja :

  ndjson   un fichier JSON Lines qu'un agent Wazuh/Filebeat lit tel quel ;
  syslog   CEF sur UDP ou TCP (Wazuh, Splunk, QRadar, ArcSight, Graylog) ;
  webhook  JSON signe (HMAC-SHA256) vers un SOAR : Shuffle, n8n, XSOAR... ;
  thehive  creation d'une alerte TheHive, observables et score compris.

Chaque canal est OPTIONNEL : un canal non configure n'existe pas. Aucun ne
peut faire echouer ni retarder un triage — l'emission se fait en tache de
fond, et une panne est journalisee, jamais propagee.

Cloisonnement : les canaux sont ceux de l'exploitant (son SIEM, son SOAR),
pas des sources tierces ; le TLP des sources (core/tlp.py) ne s'y applique
donc pas. Un autre plafond s'y applique, lui, SOC_SINK_MAX_TLP (AMBER par
defaut) : une alerte plus classifiee reste dans la base locale. Un evenement
RED ne sort jamais.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from config import SourceLevel
from core import validators
from core.http_client import client
from core.tlp import TLPGate, TLPLevel
from soc import settings

log = logging.getLogger("threat_intel.soc.sinks")

_VERROU_FICHIER = threading.Lock()
_en_cours: set[asyncio.Task] = set()
# Les canaux sont ceux de l'exploitant : on ne leur applique pas le
# cloisonnement des SOURCES, mais la garde SSRF et le quota restent actifs.
_PORTE = TLPGate(TLPLevel.CLEAR)


# ---------------------------------------------------------------------
# Evenement
# ---------------------------------------------------------------------
def construire_evenement(kind: str, doc: dict) -> dict:
    entrees = doc.get("enrichment") or []
    techniques = sorted({t for e in entrees for t in e.get("mitre", [])}
                        | set((doc.get("rule") or {}).get("mitre", [])))
    return {
        "integration": "octupus",
        "schema": "octupus-alert/1.0",
        "event": kind,
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "alert_id": doc["id"],
        "external_id": doc.get("external_id"),
        "source": doc.get("source"),
        "title": doc.get("title"),
        "asset": doc.get("asset"),
        "status": doc.get("status"),
        "priority": doc.get("priority"),
        "decision": doc.get("decision"),
        "tlp": doc.get("tlp"),
        "analyst_verdict": doc.get("analyst_verdict"),
        "owner": doc.get("owner"),
        "mitre": techniques,
        "reasons": [r.get("en", "") for r in (doc.get("reasons") or [])][:8],
        "indicators": [
            {k: e.get(k) for k in ("value", "type", "role", "score", "band",
                                   "confidence", "verdict", "allowlisted",
                                   "watch", "mitre", "families")}
            for e in entrees
        ],
    }


def _autorise(doc: dict) -> bool:
    niveau = TLPLevel.parse_prudent(doc.get("tlp"))
    plafond = TLPLevel.parse_prudent(settings.sink_max_tlp())
    return niveau.rank <= plafond.rank


# ---------------------------------------------------------------------
# Emission
# ---------------------------------------------------------------------
async def emettre(kind: str, doc: dict) -> None:
    """Planifie l'envoi de l'evenement a tous les canaux configures."""
    if not any((settings.sink_ndjson(), settings.sink_syslog(),
                settings.sink_webhook(), settings.thehive()[0])):
        return
    if not _autorise(doc):
        log.info("Evenement %s de l'alerte %s retenu : TLP %s au-dessus du "
                 "plafond de diffusion.", kind, doc.get("id"), doc.get("tlp"))
        return
    evenement = construire_evenement(kind, doc)
    tache = asyncio.create_task(_diffuser(evenement, doc))
    _en_cours.add(tache)
    tache.add_done_callback(_en_cours.discard)


async def _diffuser(evenement: dict, doc: dict) -> None:
    canaux = []
    if settings.sink_ndjson():
        canaux.append(("ndjson", _vers_ndjson(evenement)))
    if settings.sink_syslog():
        canaux.append(("syslog", _vers_syslog(evenement)))
    if settings.sink_webhook():
        canaux.append(("webhook", _vers_webhook(evenement)))
    if settings.thehive()[0] and evenement["event"] == "enriched" \
            and evenement["decision"] in ("escalate", "investigate"):
        canaux.append(("thehive", _vers_thehive(evenement, doc)))
    sorties = await asyncio.gather(*(c for _, c in canaux), return_exceptions=True)
    for (nom, _), sortie in zip(canaux, sorties):
        if isinstance(sortie, BaseException):
            log.warning("Canal %s en echec : %s", nom, type(sortie).__name__)


async def vider() -> None:
    """Attend la fin des envois en cours (tests, arret propre)."""
    if _en_cours:
        await asyncio.gather(*list(_en_cours), return_exceptions=True)


async def fermer() -> None:
    await vider()


# -- ndjson --------------------------------------------------------------
async def _vers_ndjson(evenement: dict) -> None:
    chemin = Path(settings.sink_ndjson())

    def ecrire() -> None:
        chemin.parent.mkdir(parents=True, exist_ok=True)
        with _VERROU_FICHIER, open(chemin, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(evenement, ensure_ascii=False, default=str) + "\n")

    await asyncio.to_thread(ecrire)


# -- syslog / CEF --------------------------------------------------------
def _cef_entete(texte: str) -> str:
    return str(texte).replace("\\", "\\\\").replace("|", "\\|")


def _cef_valeur(texte: object) -> str:
    return (str(texte).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\n", " ").replace("\r", " "))


def vers_cef(evenement: dict) -> str:
    """CEF:0|OCTUPUS|MCP|1.0|<evenement>|<titre>|<gravite 0-10>|<extension>"""
    priorite = float(evenement.get("priority") or 0)
    gravite = max(0, min(10, round(priorite / 10)))
    pire = max(evenement.get("indicators") or [{}],
               key=lambda i: float(i.get("score") or 0))
    ext = {
        "externalId": evenement.get("alert_id"),
        "cs1Label": "decision", "cs1": evenement.get("decision"),
        "cs2Label": "tlp", "cs2": evenement.get("tlp"),
        "cs3Label": "mitre", "cs3": ",".join(evenement.get("mitre") or []),
        "cn1Label": "priority", "cn1": round(priorite),
        "cs4Label": "worstIndicator", "cs4": pire.get("value") or "",
        "cn2Label": "worstScore", "cn2": round(float(pire.get("score") or 0)),
        "outcome": evenement.get("analyst_verdict") or evenement.get("status"),
        "dvchost": (evenement.get("asset") or {}).get("name") or "",
    }
    corps = " ".join(f"{k}={_cef_valeur(v)}" for k, v in ext.items()
                     if v not in (None, ""))
    return (f"CEF:0|OCTUPUS|MCP|1.0|{_cef_entete(evenement['event'])}|"
            f"{_cef_entete(evenement.get('title') or '')}|{gravite}|{corps}")


def _cible_syslog() -> tuple[str, int, str]:
    brut = settings.sink_syslog()
    protocole = "udp"
    if "/" in brut:
        brut, _, protocole = brut.partition("/")
    hote, _, port = brut.rpartition(":")
    return hote or brut, int(port) if port.isdigit() else 514, protocole.lower()


async def _vers_syslog(evenement: dict) -> None:
    hote, port, protocole = _cible_syslog()
    horodatage = datetime.now().strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1)
    message = (f"<134>{horodatage} {socket.gethostname()} octupus: "
               f"{vers_cef(evenement)}").encode("utf-8")[:8000]

    def envoyer() -> None:
        if protocole == "tcp":
            with socket.create_connection((hote, port), timeout=3) as s:
                s.sendall(message + b"\n")
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(message, (hote, port))

    await asyncio.to_thread(envoyer)


# -- webhook signe -------------------------------------------------------
def signer(corps: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), corps,
                                hashlib.sha256).hexdigest()


async def _poster(url: str, charge: dict, source: str, extra: dict | None = None):
    corps = json.dumps(charge, ensure_ascii=False, default=str).encode("utf-8")
    entetes = {"Content-Type": "application/json", **(extra or {})}
    secret = settings.sink_webhook_secret()
    if secret and source == "soc_webhook":
        entetes["X-Octupus-Signature"] = signer(corps, secret)
    # L'adresse est celle de l'exploitant (SIEM, SOAR interne) : une adresse
    # privee y est legitime, d'ou trusted_endpoint. Les redirections restent
    # revalidees une a une par le client.
    return await client.post(
        url, source=source, level=SourceLevel.QUOTA_API, gate=_PORTE,
        data=corps, headers=entetes, expect_json=False, trusted_endpoint=True)


async def _vers_webhook(evenement: dict) -> None:
    res = await _poster(settings.sink_webhook(), evenement, "soc_webhook")
    if not res.ok:
        raise RuntimeError(res.error or "echec")


# -- TheHive 5 -----------------------------------------------------------
def _gravite_thehive(priorite: float) -> int:
    return 1 if priorite < 40 else 2 if priorite < 60 else 3 if priorite < 75 else 4


_TYPE_THEHIVE = {"ip": "ip", "domain": "domain", "url": "url",
                 "md5": "hash", "sha1": "hash", "sha256": "hash"}


def corps_thehive(evenement: dict, doc: dict) -> dict:
    from soc import notes
    niveau = TLPLevel.parse_prudent(evenement.get("tlp")).rank
    return {
        "type": "octupus", "source": "octupus-mcp",
        "sourceRef": evenement["alert_id"],
        "title": f"[{evenement['decision'].upper()}] {evenement.get('title') or 'Alert'}"[:200],
        "description": notes.rediger(doc, "en", "markdown"),
        "severity": _gravite_thehive(float(evenement.get("priority") or 0)),
        "date": int(time.time() * 1000),
        "tags": ["octupus", f"decision:{evenement['decision']}",
                 *[f"mitre:{t}" for t in evenement.get("mitre", [])[:10]]],
        "tlp": min(3, niveau), "pap": min(3, niveau),
        "observables": [
            {"dataType": _TYPE_THEHIVE.get(i["type"], "other"), "data": i["value"],
             "tlp": min(3, niveau), "ioc": float(i.get("score") or 0) >= 60,
             "message": f"OCTUPUS score {i.get('score')} ({i.get('band')})",
             "tags": [f"band:{i.get('band')}"]}
            for i in evenement.get("indicators", []) if i.get("value")
        ],
    }


async def _vers_thehive(evenement: dict, doc: dict) -> None:
    url, cle = settings.thehive()
    res = await _poster(f"{url}/api/v1/alert", corps_thehive(evenement, doc),
                        "soc_thehive", {"Authorization": f"Bearer {cle}"})
    # TheHive refuse un sourceRef deja connu : l'alerte y est deja, c'est
    # le resultat voulu (idempotence).
    if not res.ok and res.status not in (400, 409):
        raise RuntimeError(res.error or "echec")


# ---------------------------------------------------------------------
# Reponses approuvees
# ---------------------------------------------------------------------
def _valider_cible(action: dict) -> str | None:
    """Dernier controle AVANT d'agir : motif de refus, ou None."""
    cible, kind = action.get("target", ""), action.get("kind", "")
    if kind == "block_ip":
        if validators.is_allowlisted_ip(cible):
            return "adresse de liste blanche"
        try:
            validators.assert_public_ip(cible)
        except validators.ValidationError:
            return "adresse non routable publiquement"
    elif kind == "block_domain":
        if validators.is_allowlisted_domain(cible):
            return "domaine de liste blanche"
    elif kind != "block_url":
        return "type d'action inconnu"
    if not cible or any(c in cible for c in "\r\n"):
        return "cible illisible"
    return None


async def executer_action(action: dict, acteur: str = "") -> dict:
    """Execute une action DEJA approuvee. -> {ok, canaux, ...}."""
    refus = _valider_cible(action)
    if refus:
        return {"ok": False, "error": refus}

    resultat: dict = {"ok": False, "channels": {}}
    chemin = settings.blocklist_path()

    def inscrire() -> bool:
        chemin.parent.mkdir(parents=True, exist_ok=True)
        with _VERROU_FICHIER:
            existantes = set(chemin.read_text(encoding="utf-8").split()) \
                if chemin.exists() else set()
            if action["target"] in existantes:
                return False
            with open(chemin, "a", encoding="utf-8") as fh:
                fh.write(action["target"] + "\n")
            return True

    try:
        nouveau = await asyncio.to_thread(inscrire)
        resultat["channels"]["blocklist"] = {
            "ok": True, "path": str(chemin), "added": nouveau}
        resultat["ok"] = True
    except OSError as exc:
        resultat["channels"]["blocklist"] = {"ok": False, "error": type(exc).__name__}

    url = settings.responder_webhook()
    if url:
        res = await _poster(url, {
            "integration": "octupus", "event": "response",
            "action": action["kind"], "target": action["target"],
            "alert_id": action["alert_id"], "approved_by": acteur,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }, "soc_webhook")
        resultat["channels"]["webhook"] = {"ok": bool(res.ok), "error": res.error}
        resultat["ok"] = resultat["ok"] and bool(res.ok)
    return resultat
