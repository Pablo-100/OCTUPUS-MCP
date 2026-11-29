"""Entree des alertes — du format du SIEM au format du projet.

Un SOC ne tape pas ses indicateurs : ils arrivent dans des alertes. Ce module
lit une alerte (Wazuh nativement, tout autre outil via un format simple, ou un
texte colle) et en sort deux choses : un document d'alerte normalise, et les
indicateurs qui valent d'etre enrichis.

Trois regles de prudence, toutes motivees par une alerte reelle :

  * un champ de journal est ECRIT PAR L'ATTAQUANT (User-Agent, URL, nom de
    fichier). Il ne sert jamais a ouvrir un fichier local : le type d'un
    indicateur se decide par validation de forme, pas en testant si la valeur
    « existe » sur le disque (ce que fait ioc_detector.detect_type) ;
  * un indicateur INTERNE (adresse privee, domaine du SI) n'est jamais envoye
    a une source : il est conserve comme contexte, pas comme cible ;
  * une alerte produite par OCTUPUS lui-meme est ecartee, sans quoi le retour
    d'information vers le SIEM rebouclerait indefiniment sur l'integration.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from config import IOCType
from core import validators
from soc import settings
from soc.store import empreinte_alerte
from tools import ioc_detector

# Champs Wazuh d'ou l'on tire des indicateurs : (chemin, role).
_CHAMPS_IP = [
    ("data.srcip", "src"), ("data.src_ip", "src"), ("data.dstip", "dst"),
    ("data.dest_ip", "dst"), ("data.win.eventdata.sourceIp", "src"),
    ("data.win.eventdata.destinationIp", "dst"),
    ("data.aws.sourceIPAddress", "src"), ("data.office365.ClientIP", "src"),
]
_CHAMPS_DOMAINE = [
    ("data.http.hostname", "host"), ("data.dns.rrname", "dns"),
    ("data.win.eventdata.queryName", "dns"),
    ("data.win.eventdata.destinationHostname", "dst"),
    ("data.tls.sni", "host"),
]
_CHAMPS_URL = [("data.url", "url"), ("data.win.eventdata.url", "url")]
_CHAMPS_HASH = [
    ("syscheck.sha256_after", "file"), ("syscheck.sha1_after", "file"),
    ("syscheck.md5_after", "file"), ("data.sha256", "file"),
    ("data.md5", "file"), ("data.sha1", "file"),
    ("data.virustotal.sha1", "file"),
]
_RE_HASHES_SYSMON = re.compile(r"(?i)\b(?:SHA256|SHA1|MD5)=([A-F0-9]{32,64})\b")

# Ordre de preference quand une alerte porte plus d'indicateurs que le budget.
_ORDRE_ROLE = {"src": 0, "dst": 1, "file": 2, "url": 3, "host": 4, "dns": 4,
               "log": 9}

_NIVEAUX_TEXTE = {"info": 2, "informational": 2, "low": 3, "medium": 7,
                  "moderate": 7, "high": 10, "critical": 13, "severe": 13}


class AlerteIgnoree(Exception):
    """L'alerte ne doit pas etre traitee (boucle d'integration, vide)."""


def _lire(doc: Any, chemin: str) -> Any:
    """doc['a']['b'] pour « a.b », ou la cle litterale « a.b » (alertes aplaties)."""
    if not isinstance(doc, dict):
        return None
    if chemin in doc:
        return doc[chemin]
    courant: Any = doc
    for part in chemin.split("."):
        if not isinstance(courant, dict) or part not in courant:
            return None
        courant = courant[part]
    return courant


# ---------------------------------------------------------------------
# Typage et interne / externe
# ---------------------------------------------------------------------
def typer(valeur: str) -> tuple[str, IOCType] | None:
    """(valeur normalisee, type) ou None. Aucun acces au disque."""
    try:
        brut = validators.normalize(valeur)
    except validators.ValidationError:
        return None
    try:
        if "://" in brut:
            return validators.validate_url_ioc(brut, local_only=True).url, IOCType.URL
        try:
            return validators.validate_hash(brut)
        except validators.ValidationError:
            pass
        try:
            return validators.validate_ip(brut), IOCType.IP
        except validators.ValidationError:
            pass
        return validators.validate_domain(brut), IOCType.DOMAIN
    except validators.ValidationError:
        return None


def est_interne_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        validators.assert_public_ip(str(addr))
    except ValueError:
        return True          # illisible, ou refuse par la garde : interne
    return any(addr.version == r.version and addr in r
               for r in settings.internal_networks())


def est_interne_hote(hote: str) -> bool:
    hote = (hote or "").lower().rstrip(".")
    if not hote:
        return True
    try:
        ipaddress.ip_address(hote)
    except ValueError:
        return "." not in hote or hote.endswith(settings.suffixes_internes())
    return est_interne_ip(hote)


def est_interne(valeur: str, kind: IOCType) -> bool:
    if kind == IOCType.IP:
        return est_interne_ip(valeur)
    if kind == IOCType.DOMAIN:
        return est_interne_hote(valeur)
    if kind == IOCType.URL:
        return est_interne_hote(validators.hote_de(valeur))
    return False             # une empreinte n'est ni interne ni externe


# ---------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------
class _Collecte:
    def __init__(self) -> None:
        self.vus: dict[tuple[str, str], dict] = {}

    def ajouter(self, valeur: Any, role: str | None) -> None:
        if not isinstance(valeur, str) or not valeur.strip():
            return
        typee = typer(valeur)
        if typee is None:
            return
        val, kind = typee
        cle = (kind.value, val.lower())
        if cle in self.vus:
            return
        self.vus[cle] = {"value": val, "type": kind.value,
                         "role": role or "log",
                         "internal": est_interne(val, kind)}

    def liste(self) -> list[dict]:
        return sorted(self.vus.values(),
                      key=lambda i: (i["internal"], _ORDRE_ROLE.get(i["role"], 5)))


def _depuis_wazuh(alerte: dict, c: _Collecte) -> None:
    for chemin, role in _CHAMPS_IP + _CHAMPS_DOMAINE + _CHAMPS_URL + _CHAMPS_HASH:
        c.ajouter(_lire(alerte, chemin), role)

    hote = _lire(alerte, "data.http.hostname")
    chemin_http = _lire(alerte, "data.http.url")
    if isinstance(hote, str) and isinstance(chemin_http, str) \
            and chemin_http.startswith("/"):
        c.ajouter(f"http://{hote}{chemin_http}", "url")

    empreintes = _lire(alerte, "data.win.eventdata.hashes")
    if isinstance(empreintes, str):
        for h in _RE_HASHES_SYSMON.findall(empreintes):
            c.ajouter(h, "file")


def _depuis_texte(texte: str, c: _Collecte) -> None:
    """Repli : indicateurs dans un texte libre. extract_from_text ecarte deja
    les adresses non routables et les domaines de bruit."""
    trouves = ioc_detector.extract_from_text(texte)
    for cle in ("ips", "domains", "urls", "hashes"):
        for v in trouves.get(cle, []):
            c.ajouter(v, "log")


def _niveau(valeur: Any) -> int:
    """Gravite normalisee 0-15 (echelle des regles Wazuh)."""
    if isinstance(valeur, str) and valeur.strip().lower() in _NIVEAUX_TEXTE:
        return _NIVEAUX_TEXTE[valeur.strip().lower()]
    try:
        n = float(valeur)
    except (TypeError, ValueError):
        return 0
    if n > 15:                         # echelle 0-100
        n = n * 15 / 100
    return max(0, min(15, int(round(n))))


def _iso(valeur: Any) -> str:
    if isinstance(valeur, str) and valeur.strip():
        return valeur.strip()[:40]
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _texte(valeur: Any, n: int) -> str:
    return " ".join(str(valeur or "").split())[:n]


# ---------------------------------------------------------------------
def normaliser(payload: Any) -> dict:
    """Alerte brute -> document normalise (pret pour store.create_alert).

    Leve AlerteIgnoree si elle ne doit pas etre traitee, ValueError si elle
    est inexploitable.
    """
    if isinstance(payload, str):
        payload = {"text": payload}
    if not isinstance(payload, dict):
        raise ValueError("Alerte attendue sous forme d'objet JSON ou de texte.")

    wazuh = isinstance(payload.get("rule"), dict) and (
        "agent" in payload or "manager" in payload or "full_log" in payload)

    groupes = [str(g).lower() for g in (_lire(payload, "rule.groups") or [])] \
        if wazuh else [str(g).lower() for g in (payload.get("groups") or [])]

    # Garde anti-boucle : le retour vers le SIEM (integration=octupus) ne doit
    # jamais redevenir une alerte a enrichir.
    if _lire(payload, "data.integration") == "octupus" \
            or payload.get("integration") == "octupus" or "octupus" in groupes:
        raise AlerteIgnoree("alerte produite par OCTUPUS")

    c = _Collecte()
    if wazuh:
        titre = _texte(_lire(payload, "rule.description"), 200)
        niveau = _niveau(_lire(payload, "rule.level"))
        regle = {"id": str(_lire(payload, "rule.id") or ""), "level": niveau,
                 "groups": groupes[:12],
                 "mitre": [str(t) for t in (_lire(payload, "rule.mitre.id") or [])][:12]}
        agent = payload.get("agent") if isinstance(payload.get("agent"), dict) else {}
        actif = {"name": _texte(agent.get("name"), 80),
                 "ip": _texte(agent.get("ip"), 60), "id": _texte(agent.get("id"), 20)}
        externe = _texte(payload.get("id"), 80) or None
        _depuis_wazuh(payload, c)
        extrait = _texte(payload.get("full_log"), 300)
        _depuis_texte(str(payload.get("full_log") or "")[:20000], c)
        source, horodatage = "wazuh", _iso(payload.get("timestamp"))
    else:
        titre = _texte(payload.get("title") or payload.get("message")
                       or payload.get("name"), 200)
        niveau = _niveau(payload.get("severity", payload.get("level")))
        regle = {"id": _texte(payload.get("rule_id"), 40), "level": niveau,
                 "groups": groupes[:12],
                 "mitre": [str(t) for t in (payload.get("mitre") or [])][:12]}
        brut_actif = payload.get("asset") or payload.get("host") or {}
        if isinstance(brut_actif, str):
            brut_actif = {"name": brut_actif}
        actif = {"name": _texte(brut_actif.get("name"), 80),
                 "ip": _texte(brut_actif.get("ip"), 60), "id": ""}
        externe = _texte(payload.get("alert_id") or payload.get("id"), 80) or None
        for item in payload.get("indicators") or []:
            if isinstance(item, dict):
                c.ajouter(item.get("value"), item.get("role"))
            else:
                c.ajouter(item, None)
        texte = str(payload.get("text") or "")[:20000]
        _depuis_texte(texte, c)
        extrait = _texte(texte, 300)
        source = _texte(payload.get("source"), 40).lower() or "api"
        horodatage = _iso(payload.get("timestamp") or payload.get("time"))

    indicateurs = c.liste()
    externes = [i for i in indicateurs if not i["internal"]]
    internes = [i for i in indicateurs if i["internal"]]
    if not titre:
        titre = "Alerte sans titre"
    if not externes and not internes and not niveau and not payload.get("text") \
            and not wazuh:
        raise ValueError("Alerte vide : aucun indicateur, aucune gravite, aucun texte.")

    budget = settings.max_iocs_per_alert()
    gardes = externes[:budget]

    tlp = "TLP:CLEAR"
    brut_tlp = payload.get("tlp")
    if brut_tlp:
        from core.tlp import TLPLevel
        tlp = TLPLevel.parse_prudent(brut_tlp).value

    doc = {
        "source": source,
        "external_id": externe,
        "title": titre,
        "rule": regle,
        "asset": actif,
        "event_time": horodatage,
        "indicators": gardes,
        "indicators_dropped": max(0, len(externes) - len(gardes)),
        "internal_context": [
            {"value": i["value"], "type": i["type"], "role": i["role"]}
            for i in internes[:10]],
        "log_excerpt": extrait,
        "tlp": tlp,
        "status": "new",
        "occurrences": 1,
        "notes": [],
        "events": [],
    }
    if settings.store_raw():
        import json
        doc["raw"] = json.dumps(payload, ensure_ascii=False, default=str)[:16000]

    doc["fingerprint"] = empreinte_alerte(
        source, regle["id"], actif["name"] or actif["ip"],
        *sorted(f"{i['type']}:{i['value']}" for i in gardes))
    return doc
