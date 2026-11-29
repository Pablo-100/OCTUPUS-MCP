"""Outils MCP du poste d'analyste — le SOC vu depuis Claude Desktop.

Trois outils, volontairement LIMITES :

  threat_intel_triage_alert   depose une alerte, rend son triage
  threat_intel_triage_queue   la file, du plus urgent au moins urgent
  threat_intel_alert_note     la note de ticket d'une alerte

Ce que Claude ne peut PAS faire, par construction : approuver une action de
reponse, rendre un verdict, inscrire un indicateur en liste blanche. Ces
gestes engagent l'organisation, ils restent a l'analyste (interface ou API
authentifiee). Un modele manipule par une injection de prompt peut donc, au
pire, demander un triage de plus.

Tout ce qui est rendu au modele repasse par la neutralisation du texte tiers
(REQ-S-04) : titres, journaux et preuves d'une alerte sont ecrits par des
inconnus. Les scores et la priorite, eux, sont calcules avant et ne dependent
d'aucun modele.
"""
from __future__ import annotations

import json
from typing import Any

from core import validators
from core.sanitizer import sanitize_value
from soc import notes
from soc.store import get_store
from soc.triage import runtime

DESCRIPTIONS = {
    "threat_intel_triage_alert": (
        "Depose une alerte de securite (JSON d'un SIEM comme Wazuh, ou texte "
        "libre : extrait de journal, rapport d'incident, liste d'indicateurs) "
        "et rend son triage : indicateurs enrichis, priorite 0-100, decision "
        "(escalate, investigate, review, likely_false_positive) et raisons. "
        "Les adresses internes ne sont jamais envoyees a une source. Aucune "
        "action de reponse n'est executee : elles sont seulement proposees a "
        "l'analyste."),
    "threat_intel_triage_queue": (
        "Liste la file de triage du SOC, de la priorite la plus haute a la plus "
        "basse : titre, decision, indicateur le plus menacant, proprietaire, "
        "actions en attente d'approbation. Lecture seule."),
    "threat_intel_alert_note": (
        "Redige la note de ticket d'une alerte deja triee (constats, "
        "indicateurs, raisons de la priorite, etape suivante), en francais ou "
        "en anglais. Gabarit deterministe, pas de redaction par un modele."),
}


def _synthese(doc: dict) -> dict:
    """L'alerte sous la forme qu'un modele peut lire sans risque."""
    entrees = doc.get("enrichment") or []
    actions = get_store().list_actions(alert_id=doc["id"])
    return sanitize_value({
        "alert_id": doc["id"], "title": doc.get("title"),
        "status": doc.get("status"), "priority": doc.get("priority"),
        "decision": doc.get("decision"), "tlp": doc.get("tlp"),
        "owner": doc.get("owner") or None,
        "asset": doc.get("asset"),
        "occurrences": doc.get("occurrences", 1),
        "reasons": [r.get("en", "") for r in doc.get("reasons") or []],
        "indicators": [
            {k: e.get(k) for k in ("value", "type", "score", "band", "confidence",
                                   "mitre", "families", "evidence", "verdict",
                                   "allowlisted", "watch", "other_alerts", "error")
             if e.get(k) not in (None, [], "")}
            for e in entrees],
        "internal_context_count": len(doc.get("internal_context") or []),
        "proposed_actions": [
            {"id": a["id"], "kind": a["kind"], "target": a.get("target"),
             "status": a["status"]} for a in actions],
        "note": ("Ces actions ne sont executees qu'apres approbation d'un "
                 "analyste, hors de cet outil." if actions else None),
    })


async def _triage_alert(args: dict) -> dict:
    brut = args["alert"]
    try:
        payload: Any = json.loads(brut)
        if not isinstance(payload, dict):
            payload = {"text": brut}
    except (TypeError, ValueError):
        payload = {"text": str(brut)}
    tlp = args.get("tlp")
    if tlp and tlp != "CLEAR":
        payload["tlp"] = tlp
    if "source" not in payload and not payload.get("rule"):
        payload["source"] = "mcp"

    try:
        sortie = await runtime.soumettre(
            payload, acteur="mcp", attendre=float(args.get("wait_seconds", 40)))
    except ValueError as exc:
        raise validators.ValidationError(str(exc)) from None
    if sortie.get("ignored"):
        return {"ignored": True, "reason": sortie["reason"]}
    doc = get_store().get_alert(sortie["id"])
    resultat = _synthese(doc)
    resultat["duplicate"] = bool(sortie.get("duplicate"))
    resultat["merged_into_existing"] = bool(sortie.get("merged"))
    if doc["status"] in ("new", "enriching"):
        resultat["pending"] = ("Triage encore en cours : rappeler "
                               "threat_intel_triage_queue dans un instant.")
    return resultat


async def _triage_queue(args: dict) -> dict:
    vues = {"open": ("new", "enriching", "triaged", "in_progress"),
            "noise": ("suppressed",), "closed": ("closed",), "all": None}
    vue = args.get("view", "open")
    if vue not in vues:
        raise validators.ValidationError(f"Vue inconnue : {vue!r}.")
    limite = max(1, min(50, int(args.get("limit", 10))))
    docs = get_store().list_alerts(statuses=vues[vue], limit=limite)
    return sanitize_value({
        "view": vue, "count": len(docs),
        "items": [{
            "alert_id": d["id"], "title": d.get("title"),
            "priority": d.get("priority"), "decision": d.get("decision"),
            "status": d["status"], "owner": d.get("owner") or None,
            "worst_indicator": next(
                ({"value": e["value"], "score": e.get("score")}
                 for e in sorted(d.get("enrichment") or [],
                                 key=lambda x: -float(x.get("score") or 0))
                 if e.get("score") is not None), None),
        } for d in docs]})


async def _alert_note(args: dict) -> dict:
    doc = get_store().get_alert(str(args["alert_id"]))
    if doc is None:
        raise validators.ValidationError("Alerte introuvable.")
    lang = "fr" if args.get("lang") == "fr" else "en"
    return {"alert_id": doc["id"], "lang": lang,
            "note": sanitize_value(notes.rediger(doc, lang, "text"))}


HANDLERS = {
    "threat_intel_triage_alert": _triage_alert,
    "threat_intel_triage_queue": _triage_queue,
    "threat_intel_alert_note": _alert_note,
}
