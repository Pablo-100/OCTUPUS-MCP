"""OCTUPUS MCP — tableau de bord local.

Pourquoi un serveur local et non une page hebergee : envoyer des
indicateurs vers une page distante serait exactement la divulgation que le
cloisonnement TLP interdit. Le tableau de bord est donc servi par le
projet lui-meme, ecoute uniquement sur 127.0.0.1, et ne fait sortir
aucune donnee du poste — au-dela de ce que les outils font deja, sous
leurs propres garde-fous.

Le cahier des charges classait l'interface web en perimetre exclu. Elle
est ajoutee ici a la demande, en lecture seule sur le moteur : chaque
action passe par server.dispatch(), le meme point d'entree que le client
MCP. Il n'existe donc qu'UN chemin de code, et le tableau de bord ne peut
pas contourner une garde.
"""
from __future__ import annotations

import hashlib
import re

import asyncio
import json
import logging
import sys
import webbrowser
from pathlib import Path

from aiohttp import web

RACINE = Path(__file__).resolve().parent.parent
if str(RACINE) not in sys.path:
    sys.path.insert(0, str(RACINE))

import config  # noqa: E402
import server as mcp_server  # noqa: E402
from core import http_client, narrator, source_manager  # noqa: E402
from core.rate_limiter import limiter  # noqa: E402
from tools import feeds, mitre  # noqa: E402

log = logging.getLogger("octupus.dashboard")

STATIQUE = Path(__file__).resolve().parent / "static"
HOTE = "127.0.0.1"          # jamais 0.0.0.0 : le tableau de bord reste local
PORT = 8420


# ---------------------------------------------------------------------
# Aides
# ---------------------------------------------------------------------
def _json(payload, status: int = 200) -> web.Response:
    return web.json_response(
        payload, status=status,
        dumps=lambda o: json.dumps(o, ensure_ascii=False, default=str),
    )


async def _corps(request: web.Request) -> dict:
    try:
        return await request.json()
    except Exception:
        return {}


# ---------------------------------------------------------------------
# Etat du systeme
# ---------------------------------------------------------------------
async def api_status(request: web.Request) -> web.Response:
    """Inventaire des sources, feeds, quotas et cles — sans revealer de cle."""
    inventaire = source_manager.source_inventory()
    etat_feeds = feeds.feed_status()
    etat_mitre = mitre.status()

    par_niveau: dict[str, list] = {}
    for s in inventaire:
        par_niveau.setdefault(s["level"], []).append(s)

    return _json({
        "server": {
            "name": mcp_server.SERVER_NAME,
            "version": mcp_server.SERVER_VERSION,
            "tools": len(mcp_server._HANDLERS),
        },
        "sources": {
            "total": len(inventaire),
            "configured": sum(1 for s in inventaire if s["configured"]),
            "by_level": par_niveau,
            "list": inventaire,
        },
        "keys": config.API_KEYS.available(),
        "feeds": etat_feeds,
        "mitre": etat_mitre,
        "quotas": limiter.snapshot(),
        "narrator": narrator.status(),
        "session_count": len(mcp_server._SESSION),
    })


async def api_selftest(request: web.Request) -> web.Response:
    """Rejoue les garanties du projet et rend un verdict par controle."""
    from dashboard import selftest
    return _json(await selftest.run())


async def api_quotas(request: web.Request) -> web.Response:
    return _json({"quotas": limiter.snapshot()})


# ---------------------------------------------------------------------
# Analyses — toutes passent par server.dispatch()
# ---------------------------------------------------------------------
_OUTILS = {
    "ip": ("threat_intel_check_ip", "ip"),
    "domain": ("threat_intel_check_domain", "domain"),
    "url": ("threat_intel_check_url", "url"),
    "hash": ("threat_intel_check_hash", "hash"),
}


async def api_analyze(request: web.Request) -> web.Response:
    """Analyse un indicateur. Le type est detecte si non precise."""
    corps = await _corps(request)
    valeur = str(corps.get("ioc", "")).strip()
    tlp = corps.get("tlp", "CLEAR")
    if not valeur:
        return _json({"error": "Indicateur absent."}, 400)

    from tools import ioc_detector
    from config import IOCType

    kind = corps.get("type") or ""
    if not kind:
        detecte = ioc_detector.detect_type(valeur)
        if detecte == IOCType.IP:
            kind = "ip"
        elif detecte == IOCType.DOMAIN:
            kind = "domain"
        elif detecte == IOCType.URL:
            kind = "url"
        elif detecte.is_hash:
            kind = "hash"
        elif detecte == IOCType.FILE:
            return await _fichier(valeur, tlp)
        else:
            return _json({
                "error": "Type d'indicateur non reconnu.",
                "detail": ("Attendu : adresse IP, domaine, URL, empreinte "
                           "MD5/SHA-1/SHA-256, ou chemin de fichier existant."),
            }, 400)

    outil, champ = _OUTILS[kind]
    resultat = await mcp_server.dispatch(outil, {
        champ: valeur, "tlp": tlp, "verbose": True,
    })
    return _json(resultat, 400 if "error" in resultat else 200)


async def _fichier(chemin: str, tlp: str) -> web.Response:
    resultat = await mcp_server.dispatch("threat_intel_analyze_file", {
        "path": chemin, "tlp": tlp, "static_analysis": True,
    })
    return _json(resultat, 400 if "error" in resultat else 200)


async def api_file(request: web.Request) -> web.Response:
    corps = await _corps(request)
    chemin = str(corps.get("path", "")).strip()
    if not chemin:
        return _json({"error": "Chemin de fichier absent."}, 400)
    return await _fichier(chemin, corps.get("tlp", "CLEAR"))


async def api_pcap(request: web.Request) -> web.Response:
    corps = await _corps(request)
    chemin = str(corps.get("path", "")).strip()
    if not chemin:
        return _json({"error": "Chemin de capture absent."}, 400)
    resultat = await mcp_server.dispatch("threat_intel_analyze_pcap", {
        "path": chemin,
        "tlp": corps.get("tlp", "CLEAR"),
        "max_iocs": int(corps.get("max_iocs", 25)),
    })
    return _json(resultat, 400 if "error" in resultat else 200)


async def api_static(request: web.Request) -> web.Response:
    corps = await _corps(request)
    chemin = str(corps.get("path", "")).strip()
    if not chemin:
        return _json({"error": "Chemin de binaire absent."}, 400)
    resultat = await mcp_server.dispatch("threat_intel_static_analysis", {
        "path": chemin,
        "tlp": corps.get("tlp", "CLEAR"),
        "analyze_extracted": bool(corps.get("analyze_extracted", True)),
    })
    return _json(resultat, 400 if "error" in resultat else 200)


async def api_bulk(request: web.Request) -> web.Response:
    corps = await _corps(request)
    chemin = str(corps.get("path", "")).strip()
    if not chemin:
        return _json({"error": "Chemin du CSV absent."}, 400)
    resultat = await mcp_server.dispatch("threat_intel_bulk_analyze", {
        "path": chemin,
        "tlp": corps.get("tlp", "CLEAR"),
        "export_csv": bool(corps.get("export_csv", False)),
    })
    return _json(resultat, 400 if "error" in resultat else 200)


# ---------------------------------------------------------------------
# Session et rapport
# ---------------------------------------------------------------------
async def api_session(request: web.Request) -> web.Response:
    """Analyses accumulees, les plus menacantes en tete."""
    analyses = sorted(mcp_server._SESSION, key=lambda a: -a.score)
    return _json({
        "count": len(analyses),
        "items": [
            {
                "ioc": a.ioc.value,
                "type": a.ioc.type.value,
                "tlp": a.ioc.tlp.value,
                "score": round(a.score, 1),
                "band": a.band,
                "confidence": round(a.confidence, 3),
                "sources_responding": len(a.responding),
                "sources_total": len(a.results),
                "degraded": a.degraded,
                "at": a.started_at.isoformat(timespec="seconds"),
            }
            for a in analyses[:200]
        ],
        "distribution": _repartition(analyses),
    })


def _repartition(analyses) -> dict:
    out: dict[str, int] = {}
    for a in analyses:
        out[a.band] = out.get(a.band, 0) + 1
    return out


async def api_session_clear(request: web.Request) -> web.Response:
    n = len(mcp_server._SESSION)
    mcp_server._SESSION.clear()
    return _json({"cleared": n})


async def api_report(request: web.Request) -> web.Response:
    corps = await _corps(request)
    resultat = await mcp_server.dispatch("threat_intel_generate_report", {
        "title": corps.get("title") or "Rapport d'investigation Threat Intelligence",
        "analyst": corps.get("analyst", ""),
        "output_path": corps.get("output_path") or None,
    })
    return _json(resultat, 400 if "error" in resultat else 200)


async def api_report_download(request: web.Request) -> web.StreamResponse:
    """Sert un PDF deja genere, en restant confine au dossier reports/."""
    nom = request.match_info.get("name", "")
    cible = (config.REPORTS_DIR / nom).resolve()
    try:
        cible.relative_to(config.REPORTS_DIR.resolve())
    except ValueError:
        raise web.HTTPForbidden(text="Chemin hors du dossier des rapports.")
    if not cible.is_file():
        raise web.HTTPNotFound(text="Rapport introuvable.")
    return web.FileResponse(cible)


# ---------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------
_EMPREINTES: dict[str, str] = {}


def _empreinte(nom: str) -> str:
    """Empreinte courte d'un asset, recalculee a chaque modification.

    Elle sert de version dans l'URL. On relit le fichier a chaque appel
    plutot que de memoriser : le tableau de bord tourne en local pendant
    qu'on edite ses feuilles, et une empreinte figee ramenerait
    exactement le probleme qu'elle est censee resoudre.
    """
    chemin = STATIQUE / nom
    try:
        brut = chemin.read_bytes()
    except OSError:
        return "0"
    return hashlib.sha256(brut).hexdigest()[:10]


def _page_index() -> str:
    """index.html avec une version accrochee a chaque asset local."""
    page = (STATIQUE / "index.html").read_text(encoding="utf-8")

    def _versionner(m: re.Match) -> str:
        nom = m.group(2)
        return f'{m.group(1)}"/static/{nom}?v={_empreinte(nom)}"'

    # Seuls les assets servis par nous sont versionnes ; une URL externe
    # (les polices Google) n'est pas la notre a reecrire.
    return re.sub(r'((?:href|src)=)"/static/([^"?]+)"', _versionner, page)


async def _sans_cache(request: web.Request, response: web.StreamResponse) -> None:
    """Interdit la mise en cache des assets locaux.

    Les rapports PDF sont exclus : ce sont des fichiers a telecharger, pas
    des ressources d'interface, et ils ne changent jamais apres coup.
    """
    if request.path.startswith("/static"):
        response.headers["Cache-Control"] = "no-store, must-revalidate"


async def _fermeture(app: web.Application) -> None:
    await http_client.client.close()
    log.info("Session HTTP fermee.")


def build_app() -> web.Application:
    # Le depot local doit accepter un binaire de taille reelle.
    from dashboard.routes_pro import TAILLE_MAX_RECUE
    app = web.Application(client_max_size=TAILLE_MAX_RECUE + 4 * 1024 * 1024)

    app.router.add_get("/api/status", api_status)
    app.router.add_get("/api/quotas", api_quotas)
    app.router.add_get("/api/selftest", api_selftest)
    app.router.add_post("/api/analyze", api_analyze)
    app.router.add_post("/api/file", api_file)
    app.router.add_post("/api/pcap", api_pcap)
    app.router.add_post("/api/static", api_static)
    app.router.add_post("/api/bulk", api_bulk)
    app.router.add_get("/api/session", api_session)
    app.router.add_post("/api/session/clear", api_session_clear)
    app.router.add_post("/api/report", api_report)
    app.router.add_get("/reports/{name}", api_report_download)

    async def index(_):
        return web.Response(text=_page_index(), content_type="text/html",
                            charset="utf-8",
                            headers={"Cache-Control": "no-store"})

    app.router.add_get("/", index)
    app.router.add_static("/static", STATIQUE, show_index=False)
    app.on_response_prepare.append(_sans_cache)

    # Depot de fichier, liste collee et exports STIX/JSON/CSV
    from dashboard import routes_pro
    routes_pro.enregistrer(app)

    app.on_cleanup.append(_fermeture)
    return app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s — %(message)s",
    )
    mcp_server._startup_maintenance()

    inventaire = source_manager.source_inventory()
    url = f"http://{HOTE}:{PORT}"
    print(f"""
   ___   ____ _____ _   _ ____  _   _ ____
  / _ \\ / ___|_   _| | | |  _ \\| | | / ___|    M C P
 | | | | |     | | | | | | |_) | | | \\___ \\
 | |_| | |___  | | | |_| |  __/| |_| |___) |
  \\___/ \\____| |_|  \\___/|_|    \\___/|____/

  Tableau de bord local  ·  {len(inventaire)} sources
  {url}

  Ecoute sur 127.0.0.1 uniquement — rien ne sort du poste.
  Ctrl+C pour arreter.
""")
    try:
        webbrowser.open(url)
    except Exception:
        pass

    web.run_app(build_app(), host=HOTE, port=PORT, print=lambda *a: None)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
