"""API SOC — /api/v1/*

Une seule API pour trois usagers : l'interface (vue Triage), les scripts
d'integration (Wazuh, SOAR) et l'analyste en ligne de commande. Elle
s'appuie sur le meme garde-fou que le reste du tableau de bord (middleware
`securite` de dashboard/app.py : hote, origine, type de contenu) et y ajoute
l'identification de l'appelant (soc/auth.py).

Reponses : JSON, erreurs au format {"error": code, "detail": texte}.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from aiohttp import web

from core import pipeline, validators
from core.tlp import TLPLevel
from soc import auth, fim, ingest, notes, policy, settings, triage
from soc.store import STATUTS_OUVERTS, get_store
from soc.triage import GesteRefuse, runtime

log = logging.getLogger("threat_intel.soc.api")

LOT_MAX = 200
VUES = {
    "open": STATUTS_OUVERTS,
    "noise": ("suppressed",),
    "closed": ("closed",),
    "all": None,
}
_CODES_REFUS = {"not_found": 404, "closed": 409, "empty_note": 400,
                "tlp_downgrade_refused": 409, "unknown_verdict": 400,
                "unknown_list": 400}


def _json(payload: Any, status: int = 200) -> web.Response:
    return web.json_response(
        payload, status=status,
        dumps=lambda o: json.dumps(o, ensure_ascii=False, default=str))


def _erreur(code: str, detail: str = "", status: int = 400) -> web.Response:
    return _json({"error": code, "detail": detail}, status)


async def _corps(request: web.Request) -> Any:
    try:
        return await request.json()
    except Exception:
        return None


def _acteur(request: web.Request) -> str:
    return request.get(auth.CLE_ACTEUR) or "local"


def _refus(exc: GesteRefuse) -> web.Response:
    code = str(exc).split(":")[0]
    return _erreur(code, str(exc), _CODES_REFUS.get(code, 409))


# ---------------------------------------------------------------------
# Presentation
# ---------------------------------------------------------------------
def _ligne(doc: dict) -> dict:
    """Une alerte, pour la file : assez pour decider quoi ouvrir."""
    entrees = doc.get("enrichment") or []
    pire = max(entrees, key=lambda e: float(e.get("score") or 0), default=None)
    return {
        "id": doc["id"], "title": doc.get("title", ""),
        "source": doc.get("source"), "status": doc["status"],
        "priority": doc.get("priority", 0), "decision": doc.get("decision", ""),
        "owner": doc.get("owner", ""), "tlp": doc.get("tlp"),
        "asset": doc.get("asset"), "received_at": doc.get("received_at"),
        "occurrences": int(doc.get("occurrences") or 1),
        "indicator_count": len(doc.get("indicators") or []),
        "worst": ({"value": pire["value"], "type": pire["type"],
                   "score": pire.get("score"), "band": pire.get("band")}
                  if pire and pire.get("score") is not None else None),
        "mitre": sorted({t for e in entrees for t in e.get("mitre", [])})[:6],
        "rescored": bool(doc.get("rescored")),
        "pending_actions": 0,
    }


def _detail(doc: dict) -> dict:
    s = get_store()
    out = dict(doc)
    out["actions"] = s.list_actions(alert_id=doc["id"])
    return out


# ---------------------------------------------------------------------
# Alertes
# ---------------------------------------------------------------------
async def api_deposer(request: web.Request) -> web.Response:
    """POST /api/v1/alerts — une alerte, ou {"alerts": [...]} (200 max).

    ?wait=<s> : patiente (60 s au plus) pour rendre l'alerte deja enrichie.
    """
    corps = await _corps(request)
    if corps is None:
        return _erreur("invalid_json", "Corps JSON attendu.")
    try:
        attente = max(0.0, min(60.0, float(request.query.get("wait", 0))))
    except ValueError:
        attente = 0.0

    lot = corps.get("alerts") if isinstance(corps, dict) else None
    if isinstance(lot, list):
        if len(lot) > LOT_MAX:
            return _erreur("batch_too_large", f"{LOT_MAX} alertes au plus.")
        sorties = []
        for item in lot:
            try:
                sorties.append(await runtime.soumettre(item, acteur=_acteur(request)))
            except ValueError as exc:
                sorties.append({"error": "invalid_alert", "detail": str(exc)})
        return _json({"results": sorties}, 202)

    try:
        sortie = await runtime.soumettre(corps, acteur=_acteur(request),
                                         attendre=attente)
    except ValueError as exc:
        return _erreur("invalid_alert", str(exc))
    if attente > 0 and "id" in sortie:
        doc = get_store().get_alert(sortie["id"])
        if doc:
            sortie["alert"] = _detail(doc)
    nouveau = not (sortie.get("duplicate") or sortie.get("merged")
                   or sortie.get("ignored"))
    return _json(sortie, 202 if nouveau else 200)


async def api_file(request: web.Request) -> web.Response:
    """GET /api/v1/queue?view=open|noise|closed|all&min_priority=&limit="""
    vue = request.query.get("view", "open")
    if vue not in VUES:
        return _erreur("unknown_view", f"Vues : {', '.join(VUES)}.")
    try:
        minimum = float(request.query.get("min_priority", 0))
        limite = max(1, min(500, int(request.query.get("limit", 100))))
    except ValueError:
        return _erreur("invalid_parameter")
    s = get_store()
    docs = s.list_alerts(statuses=VUES[vue], min_priority=minimum, limit=limite)
    en_attente = {}
    for a in s.list_actions(status="proposed"):
        en_attente[a["alert_id"]] = en_attente.get(a["alert_id"], 0) + 1
    lignes = []
    for d in docs:
        ligne = _ligne(d)
        ligne["pending_actions"] = en_attente.get(d["id"], 0)
        lignes.append(ligne)
    return _json({"view": vue, "count": len(lignes), "items": lignes,
                  "counts": _comptes()})


def _comptes() -> dict:
    s = get_store()
    c = {"open": 0, "noise": 0, "closed": 0}
    for d in s.list_alerts(limit=5000):
        if d["status"] in STATUTS_OUVERTS:
            c["open"] += 1
        elif d["status"] == "suppressed":
            c["noise"] += 1
        elif d["status"] == "closed":
            c["closed"] += 1
    c["pending_actions"] = len(s.list_actions(status="proposed"))
    return c


async def api_alerte(request: web.Request) -> web.Response:
    doc = get_store().get_alert(request.match_info["id"])
    if doc is None:
        return _erreur("not_found", status=404)
    return _json(_detail(doc))


async def api_prendre(request: web.Request) -> web.Response:
    try:
        return _json(_detail(triage.prendre_en_charge(
            request.match_info["id"], _acteur(request))))
    except GesteRefuse as exc:
        return _refus(exc)


async def api_note_analyste(request: web.Request) -> web.Response:
    corps = await _corps(request) or {}
    try:
        return _json(_detail(triage.ajouter_note(
            request.match_info["id"], _acteur(request), corps.get("text", ""))))
    except GesteRefuse as exc:
        return _refus(exc)


async def api_verdict(request: web.Request) -> web.Response:
    corps = await _corps(request) or {}
    try:
        sortie = await triage.rendre_verdict(
            request.match_info["id"], _acteur(request),
            str(corps.get("verdict", "")), note=str(corps.get("note", "")),
            liste=str(corps.get("list", "")))
    except GesteRefuse as exc:
        return _refus(exc)
    return _json({"alert": _detail(sortie["alert"]),
                  "reprioritized": sortie["reprioritized"]})


async def api_tlp(request: web.Request) -> web.Response:
    corps = await _corps(request) or {}
    try:
        return _json(_detail(triage.reclasser(
            request.match_info["id"], _acteur(request), str(corps.get("tlp", "")))))
    except GesteRefuse as exc:
        return _refus(exc)
    except ValueError as exc:
        return _erreur("invalid_tlp", str(exc))


async def api_note_ticket(request: web.Request) -> web.Response:
    """GET /api/v1/alerts/{id}/note?lang=en|fr&format=text|markdown|json"""
    doc = get_store().get_alert(request.match_info["id"])
    if doc is None:
        return _erreur("not_found", status=404)
    lang = "fr" if request.query.get("lang") == "fr" else "en"
    fmt = request.query.get("format", "text")
    texte = notes.rediger(doc, lang, "markdown" if fmt == "markdown" else "text")
    if fmt == "json":
        return _json({"lang": lang, "text": texte})
    return web.Response(text=texte, content_type="text/plain", charset="utf-8")


# ---------------------------------------------------------------------
# Actions de reponse
# ---------------------------------------------------------------------
async def api_actions(request: web.Request) -> web.Response:
    statut = request.query.get("status") or None
    return _json({"items": get_store().list_actions(status=statut)})


async def _decider(request: web.Request, approuver: bool) -> web.Response:
    try:
        action = await triage.decider_action(
            request.match_info["aid"], _acteur(request), approuver)
    except GesteRefuse as exc:
        return _refus(exc)
    return _json(action)


async def api_approuver(request: web.Request) -> web.Response:
    return await _decider(request, True)


async def api_refuser(request: web.Request) -> web.Response:
    return await _decider(request, False)


# ---------------------------------------------------------------------
# Releve de poste, statistiques, sante
# ---------------------------------------------------------------------
async def api_releve(request: web.Request) -> web.Response:
    try:
        heures = max(1.0, min(24 * 14.0, float(request.query.get("hours", 12))))
    except ValueError:
        return _erreur("invalid_parameter")
    lang = "fr" if request.query.get("lang") == "fr" else "en"
    fmt = request.query.get("format", "json")
    s = get_store()
    depuis = time.time() - heures * 3600
    r = notes.releve(s.list_alerts(since=depuis, limit=5000),
                     s.list_actions(), depuis=depuis)
    if fmt in ("text", "markdown"):
        return web.Response(text=notes.releve_texte(r, lang, fmt),
                            content_type="text/plain", charset="utf-8")
    r["text"] = notes.releve_texte(r, lang, "markdown")
    return _json(r)


async def api_stats(request: web.Request) -> web.Response:
    s = get_store()
    depuis = time.time() - 24 * 3600
    jour = s.list_alerts(since=depuis, limit=5000)
    ouvertes = [d for d in s.list_alerts(statuses=STATUTS_OUVERTS, limit=5000)]
    plus_vieille = min((d["received_at"] for d in ouvertes), default=None)
    return _json({
        "counts": _comptes(),
        "last_24h": {
            "received": len(jour),
            "suppressed": sum(1 for d in jour if d["status"] == "suppressed"),
            "closed": sum(1 for d in jour if d["status"] == "closed"),
            "merged_repeats": sum(max(0, int(d.get("occurrences") or 1) - 1)
                                  for d in jour),
            "estimated_minutes_saved": sum(
                len(d.get("enrichment") or []) for d in jour
            ) * notes.MINUTES_MANUELLES_PAR_INDICATEUR,
        },
        "open_by_decision": {
            k: sum(1 for d in ouvertes if d.get("decision") == k)
            for k in policy.DECISIONS},
        "oldest_open_age_s": (round(time.time() - plus_vieille)
                              if plus_vieille else None),
        "audit": s.audit_tail(15),
    })


async def api_fim_etat(request: web.Request) -> web.Response:
    """Etat de la surveillance des fichiers : racines, reference, dernier passage."""
    return _json(fim.moniteur.etat())


async def api_fim_scan(request: web.Request) -> web.Response:
    """Demande un passage immediat (il se poursuit apres la reponse)."""
    if not settings.fim_paths():
        return _erreur("fim_disabled", "Aucune racine : definir SOC_FIM_PATHS.", 409)
    if not fim.moniteur.lancer_en_fond():
        return _erreur("scan_already_running", "Un passage est deja en cours.", 409)
    get_store().audit(_acteur(request), "fim.scan.request", "-")
    return _json({"started": True}, 202)


async def api_sante(request: web.Request) -> web.Response:
    """Sans donnee sensible : sert aux sondes et aux scripts d'integration."""
    return _json({
        "ok": True, "service": "octupus-soc", "version": "1.0",
        "workers": settings.workers() if runtime.demarre else 0,
        "sinks": {
            "ndjson": bool(settings.sink_ndjson()),
            "syslog": bool(settings.sink_syslog()),
            "webhook": bool(settings.sink_webhook()),
            "thehive": bool(settings.thehive()[0]),
            "responder_webhook": bool(settings.responder_webhook()),
        },
        "auth": {"tokens_configured": len(settings.api_tokens())},
        "fim": {"enabled": bool(settings.fim_paths())},
        "max_sink_tlp": settings.sink_max_tlp(),
    })


# ---------------------------------------------------------------------
# Listes de l'organisation
# ---------------------------------------------------------------------
def _liste_ok(request: web.Request) -> str | None:
    kind = request.match_info["kind"]
    return kind if kind in ("allow", "watch") else None


async def api_listes(request: web.Request) -> web.Response:
    kind = _liste_ok(request)
    if kind is None:
        return _erreur("unknown_list", status=404)
    items = get_store().list_listing(kind)
    return _json({"list": kind, "items": [
        {"value": d.get("value"), "type": d["type"], "reason": d.get("reason", ""),
         "by": d.get("listing_by", ""), "at": d.get("listing_at")}
        for d in items]})


async def api_liste_ajouter(request: web.Request) -> web.Response:
    kind = _liste_ok(request)
    if kind is None:
        return _erreur("unknown_list", status=404)
    corps = await _corps(request) or {}
    typee = ingest.typer(str(corps.get("value", "")))
    if typee is None:
        return _erreur("invalid_indicator", "IP, domaine, URL ou empreinte attendus.")
    valeur, ioc_type = typee
    if ingest.est_interne(valeur, ioc_type):
        return _erreur("internal_indicator",
                       "Un indicateur interne n'est jamais enrichi : inutile de l'inscrire.")
    get_store().set_listing(valeur, ioc_type.value, "TLP:GREEN", kind,
                            _acteur(request), str(corps.get("reason", ""))[:300])
    get_store().audit(_acteur(request), f"list.{kind}.add", "-", ioc_type.value)
    return _json({"ok": True, "value": valeur, "list": kind}, 201)


async def api_liste_retirer(request: web.Request) -> web.Response:
    kind = _liste_ok(request)
    if kind is None:
        return _erreur("unknown_list", status=404)
    typee = ingest.typer(request.query.get("value", ""))
    if typee is None:
        return _erreur("invalid_indicator")
    valeur, ioc_type = typee
    memoire = get_store().get_ioc(valeur)
    if not memoire or memoire.get("listing") != kind:
        return _erreur("not_found", status=404)
    get_store().set_listing(valeur, ioc_type.value, memoire.get("tlp", "TLP:GREEN"),
                            "", _acteur(request))
    get_store().audit(_acteur(request), f"list.{kind}.remove", "-", ioc_type.value)
    return _json({"ok": True})


# ---------------------------------------------------------------------
# Enrichissement sans alerte
# ---------------------------------------------------------------------
async def api_enrichir(request: web.Request) -> web.Response:
    """POST /api/v1/enrich {"indicators": [...], "tlp": "GREEN"} (20 au plus).

    Sans alerte ni memoire : pour un script, une extension de navigateur ou un
    ChatOps. Memes gardes que partout (pipeline.analyze_ioc).
    """
    corps = await _corps(request) or {}
    valeurs = corps.get("indicators")
    if not isinstance(valeurs, list) or not valeurs:
        return _erreur("invalid_request", "Liste « indicators » attendue.")
    if len(valeurs) > 20:
        return _erreur("batch_too_large", "20 indicateurs au plus.")
    niveau = TLPLevel.parse_prudent(corps.get("tlp") or settings.default_tlp())
    s = get_store()

    async def un(valeur: Any) -> dict:
        typee = ingest.typer(str(valeur))
        if typee is None:
            return {"value": str(valeur)[:120], "error": "invalid_indicator"}
        val, kind = typee
        if ingest.est_interne(val, kind):
            return {"value": val, "type": kind.value, "internal": True,
                    "error": "internal_indicator_not_enriched"}
        memoire = s.get_ioc(val) or {}
        entree = triage._entree({"value": val, "type": kind.value, "role": ""},
                                niveau, memoire)
        if entree["allowlisted"]:
            entree.update(score=0.0, band="benin", confidence=1.0)
            return entree
        try:
            analyse = await pipeline.analyze_ioc(val, tlp=niveau)
        except validators.ValidationError as exc:
            return {"value": val, "error": f"invalid: {str(exc)[:120]}"}
        entree.update(triage._resume(analyse, niveau))
        s.remember_ioc(val, kind.value, niveau.value,
                       score=entree["score"], band=entree["band"], summary=None)
        return entree

    return _json({"results": await asyncio.gather(*(un(v) for v in valeurs))})


# ---------------------------------------------------------------------
async def _au_demarrage(app: web.Application) -> None:
    try:
        purgees = get_store().purge()
        if purgees:
            log.info("Base SOC : %d ligne(s) au-dela de la retention purgee(s).",
                     purgees)
    except Exception as exc:
        log.warning("Purge de la base SOC impossible : %s", type(exc).__name__)
    await runtime.demarrer()
    await fim.moniteur.demarrer()


async def _a_l_arret(app: web.Application) -> None:
    await fim.moniteur.arreter()
    await runtime.arreter()


def enregistrer(app: web.Application) -> None:
    r = app.router
    r.add_get("/api/v1/health", api_sante)
    r.add_get("/api/v1/stats", api_stats)
    r.add_get("/api/v1/fim/status", api_fim_etat)
    r.add_post("/api/v1/fim/scan", api_fim_scan)
    r.add_post("/api/v1/alerts", api_deposer)
    r.add_get("/api/v1/queue", api_file)
    r.add_get("/api/v1/alerts/{id}", api_alerte)
    r.add_post("/api/v1/alerts/{id}/claim", api_prendre)
    r.add_post("/api/v1/alerts/{id}/notes", api_note_analyste)
    r.add_post("/api/v1/alerts/{id}/verdict", api_verdict)
    r.add_post("/api/v1/alerts/{id}/tlp", api_tlp)
    r.add_get("/api/v1/alerts/{id}/note", api_note_ticket)
    r.add_get("/api/v1/actions", api_actions)
    r.add_post("/api/v1/actions/{aid}/approve", api_approuver)
    r.add_post("/api/v1/actions/{aid}/reject", api_refuser)
    r.add_get("/api/v1/handoff", api_releve)
    r.add_get("/api/v1/lists/{kind}", api_listes)
    r.add_post("/api/v1/lists/{kind}", api_liste_ajouter)
    r.add_delete("/api/v1/lists/{kind}", api_liste_retirer)
    r.add_post("/api/v1/enrich", api_enrichir)
    app.on_startup.append(_au_demarrage)
    app.on_cleanup.append(_a_l_arret)
