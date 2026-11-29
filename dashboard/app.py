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
from core import http_client, narrator, source_manager, validators  # noqa: E402
from core.rate_limiter import limiter  # noqa: E402
from soc import auth as soc_auth  # noqa: E402
from soc import settings as soc_settings  # noqa: E402
from tools import feeds, mitre  # noqa: E402

log = logging.getLogger("octupus.dashboard")

STATIQUE = Path(__file__).resolve().parent / "static"
HOTE = "127.0.0.1"          # jamais 0.0.0.0 : le tableau de bord reste local
PORT = 8420


# ---------------------------------------------------------------------
# Securite — « ecoute sur 127.0.0.1 » ne protege pas d'une page web
# ---------------------------------------------------------------------
# Ecouter sur le bouclage empeche un AUTRE POSTE de joindre le tableau de
# bord ; cela n'empeche pas une page web ouverte dans le navigateur de
# l'analyste de le faire — le navigateur est sur la machine. Deux attaques
# classiques l'exploitent, et le tableau de bord, qui lit des fichiers du
# poste et en ecrit, y etait expose :
#
#   * le DNS REBINDING : un site hostile fait pointer son nom vers 127.0.0.1,
#     puis lit les reponses comme si elles etaient les siennes ;
#   * le CSRF : une page envoie une requete « simple » (corps JSON declare
#     text/plain, donc sans demande de permission prealable) qui declenche
#     une action — ecrire un rapport sur un fichier existant, lancer des
#     requetes consommant les cles d'API.
#
# Trois controles les ferment, chacun sans etat et sans jeton a distribuer.
HOTES_AUTORISES = {"127.0.0.1", "localhost", "::1"}
_METHODES_A_EFFET = {"POST", "PUT", "PATCH", "DELETE"}
_TYPES_ACCEPTES = {"application/json", "multipart/form-data"}


_PUBLIC_SANS_JETON = ("/static",)


def _est_page_publique(chemin: str) -> bool:
    """L'interface elle-meme (page et ressources) se charge sans jeton : le
    navigateur ne peut pas en poser un sur une navigation. Elle ne contient
    aucune donnee ; chaque appel d'API, lui, est controle."""
    return chemin == "/" or chemin.startswith(_PUBLIC_SANS_JETON)


@web.middleware
async def securite(request: web.Request, handler):
    nom = validators.hote_de(request.headers.get("Host", ""))
    acteur = soc_auth.acteur_du_jeton(request)

    # 1. Le nom sous lequel on nous joint. Un site hostile rebinde SON nom :
    #    l'en-tete Host porte alors ce nom, jamais 127.0.0.1 ni localhost.
    #
    #    Un deploiement SOC joint le service par un autre nom (SOC_ALLOWED_HOSTS).
    #    Ces noms-la n'ouvrent QUE sur presentation d'un jeton valide : une page
    #    hostile ne peut pas le connaitre, donc le rebinding ne gagne rien.
    if nom not in HOTES_AUTORISES:
        if nom not in soc_settings.allowed_hosts():
            return _json({"error": "Hote non autorise : le tableau de bord n'est "
                                   "joignable que par 127.0.0.1 ou localhost."}, 403)
        if acteur is None and not _est_page_publique(request.path):
            return _json({"error": "Jeton d'acces requis.",
                          "detail": "Authorization: Bearer <jeton>"}, 401)
    request[soc_auth.CLE_ACTEUR] = acteur or soc_auth.acteur_local(request)

    # 2. L'origine de la page qui emet la requete, quand le navigateur la
    #    declare (toujours, sur une requete a effet venue d'une page).
    origine = request.headers.get("Origin")
    if origine is not None and origine != f"{request.scheme}://{request.host}":
        return _json({"error": "Origine non autorisee."}, 403)

    # Les navigateurs modernes declarent aussi la relation entre la page et
    # la cible. Une requete vers l'API qui n'est pas du meme site est refusee,
    # meme en lecture : une requete GET peut consommer du quota.
    relation = request.headers.get("Sec-Fetch-Site")
    if (relation not in (None, "same-origin", "none")
            and request.path.startswith(("/api/", "/reports/"))):
        return _json({"error": "Requete inter-sites refusee."}, 403)

    # 3. Un corps declare text/plain est precisement ce qui evite la demande
    #    de permission du navigateur. On n'accepte que ce que NOTRE page
    #    envoie : du JSON, ou un formulaire de depot de fichier.
    if request.method in _METHODES_A_EFFET:
        if request.content_type not in _TYPES_ACCEPTES:
            return _json({"error": "Type de contenu refuse : application/json "
                                   "ou multipart/form-data attendu."}, 415)

    return await handler(request)


_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'")


async def _entetes_securite(request: web.Request,
                            response: web.StreamResponse) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    # La politique de contenu ne s'applique pas aux PDF : elle empecherait le
    # lecteur integre du navigateur de les afficher.
    if (response.content_type or "").startswith(("text/html", "application/json")):
        response.headers.setdefault("Content-Security-Policy", _CSP)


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


async def api_analyze_stream(request: web.Request) -> web.StreamResponse:
    """Analyse un indicateur en rendant compte source par source.

    Un spinner generique pendant vingt-cinq secondes ne dit rien :
    l'analyste ignore si l'outil travaille, sur quoi, et pourquoi c'est
    long. Ici chaque source se signale des qu'elle repond, avec son
    statut, son verdict et le temps qu'elle a pris.

    GET et non POST : EventSource ne sait faire que des GET. L'indicateur
    passe donc en parametre d'URL, ce qui a un merite secondaire — le
    lien est partageable, comme le reste du tableau de bord.

    Tout passe par server.dispatch_stream() : memes gardes, meme ordre
    d'interrogation, meme calcul de score. Seule l'observation change.
    """
    valeur = (request.query.get("ioc") or "").strip()
    tlp = request.query.get("tlp", "CLEAR")
    if not valeur:
        return _json({"error": "Indicateur absent."}, 400)

    outil, cle = _outil_pour(valeur, request.query.get("type") or "")
    if outil is None:
        return _json({"error": "Type d'indicateur non reconnu."}, 400)

    reponse = web.StreamResponse(headers={
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        # Sans cela, un proxy inverse tamponne le flux et l'interet
        # disparait : tout arrive d'un coup, a la fin.
        "X-Accel-Buffering": "no",
    })
    await reponse.prepare(request)

    file: asyncio.Queue = asyncio.Queue()

    async def emettre(nom: str, charge: dict) -> None:
        bloc = (f"event: {nom}\n"
                f"data: {json.dumps(charge, ensure_ascii=False, default=str)}\n\n")
        await reponse.write(bloc.encode("utf-8"))

    # Le rappel est synchrone (il est appele depuis la collecte) : il
    # depose dans une file que la boucle ci-dessous vide au fil de l'eau.
    def au_fil(evenement: dict) -> None:
        file.put_nowait(evenement)

    tache = asyncio.create_task(
        mcp_server.dispatch_stream(outil, {cle: valeur, "tlp": tlp}, au_fil))

    try:
        while True:
            vidage = asyncio.create_task(file.get())
            fini, _ = await asyncio.wait(
                {vidage, tache}, return_when=asyncio.FIRST_COMPLETED)

            if vidage in fini:
                await emettre("progress", vidage.result())
                continue

            vidage.cancel()
            # La tache est finie : on purge ce qui reste en file avant de
            # conclure, sinon les dernieres sources n'arriveraient jamais.
            while not file.empty():
                await emettre("progress", file.get_nowait())
            break

        resultat = await tache
        await emettre("done", resultat)

    except asyncio.CancelledError:
        # Onglet ferme en cours d'analyse : on arrete proprement plutot
        # que de laisser une analyse orpheline consommer du quota.
        tache.cancel()
        raise
    except Exception as exc:
        log.warning("Flux d'analyse interrompu : %s", type(exc).__name__)
        try:
            await emettre("failed", {"error": "Analyse interrompue.",
                                     "detail": f"{type(exc).__name__}: {exc}"})
        except Exception:
            pass
    finally:
        if not tache.done():
            tache.cancel()

    await reponse.write_eof()
    return reponse


def _outil_pour(valeur: str, kind: str) -> tuple[str | None, str]:
    """Outil MCP et nom d'argument correspondant a un indicateur."""
    from config import IOCType
    from tools import ioc_detector

    detecte = kind or (ioc_detector.detect_type(valeur) or IOCType.UNKNOWN)
    if hasattr(detecte, "value"):
        detecte = detecte.value
    table = {
        "ip": ("threat_intel_check_ip", "ip"),
        "domain": ("threat_intel_check_domain", "domain"),
        "url": ("threat_intel_check_url", "url"),
        "md5": ("threat_intel_check_hash", "hash"),
        "sha1": ("threat_intel_check_hash", "hash"),
        "sha256": ("threat_intel_check_hash", "hash"),
    }
    return table.get(str(detecte), (None, ""))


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
    try:
        cible = validators.confine_to(config.REPORTS_DIR,
                                      request.match_info.get("name", ""))
    except validators.ValidationError:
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
    app = web.Application(client_max_size=TAILLE_MAX_RECUE + 4 * 1024 * 1024,
                          middlewares=[securite])

    app.router.add_get("/api/status", api_status)
    app.router.add_get("/api/quotas", api_quotas)
    app.router.add_get("/api/selftest", api_selftest)
    app.router.add_post("/api/analyze", api_analyze)
    app.router.add_get("/api/analyze-stream", api_analyze_stream)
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
    app.on_response_prepare.append(_entetes_securite)

    # Depot de fichier, liste collee et exports STIX/JSON/CSV
    from dashboard import routes_pro
    routes_pro.enregistrer(app)

    # Couche SOC : file de triage, memoire, retour vers le SIEM
    from soc import api as soc_api
    soc_api.enregistrer(app)

    app.on_cleanup.append(_fermeture)
    return app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s — %(message)s",
    )
    mcp_server._startup_maintenance()

    # Un fichier depose ne survit pas a l'analyse qui l'a fait venir. Le
    # cas normal est traite a la fin de chaque depot ; ce balayage
    # rattrape les arrets brutaux, ou le `finally` n'a pas eu lieu.
    from dashboard.routes_pro import purger_recus
    purger_recus()

    hote, port = soc_settings.bind_host(), soc_settings.bind_port()
    tls = soc_settings.tls_files()
    local = soc_settings.est_bouclage(hote)

    # Sortir du bouclage change le modele de menace : le service n'est plus
    # protege par la machine, il l'est par son jeton. Pas de jeton solide,
    # pas de demarrage — mieux vaut un refus net qu'une API ouverte au reseau.
    if not local:
        faibles = [a for t, a in soc_settings.api_tokens().items()
                   if len(t) < soc_settings.JETON_LONGUEUR_MIN]
        if not soc_settings.api_tokens() or faibles:
            raise SystemExit(
                f"Refus de demarrer sur {hote} : un jeton d'au moins "
                f"{soc_settings.JETON_LONGUEUR_MIN} caracteres est exige "
                "(SOC_API_TOKEN ou SOC_API_TOKENS) des que le service quitte "
                "127.0.0.1. Generer : python -c \"import secrets; "
                "print(secrets.token_urlsafe(32))\"")
        if tls is None:
            print("  AVERTISSEMENT : service expose sans TLS (SOC_TLS_CERT / "
                  "SOC_TLS_KEY). Le jeton transite en clair ; a n'utiliser que "
                  "derriere un proxy TLS ou sur un reseau d'administration.")

    ssl_context = None
    if tls is not None:
        import ssl
        ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_context.load_cert_chain(*tls)

    inventaire = source_manager.source_inventory()
    url = f"{'https' if ssl_context else 'http'}://{hote}:{port}"
    portee = ("Ecoute sur 127.0.0.1 uniquement — rien ne sort du poste." if local
              else f"Ecoute sur {hote} — acces par jeton, journal d'audit actif.")
    print(f"""
   ___   ____ _____ _   _ ____  _   _ ____
  / _ \ / ___|_   _| | | |  _ \| | | / ___|    M C P
 | | | | |     | | | | | | |_) | | | \___ \
 | |_| | |___  | | | |_| |  __/| |_| |___) |
  \___/ \____| |_|  \___/|_|    \___/|____/

  Tableau de bord + API SOC  ·  {len(inventaire)} sources
  {url}

  {portee}
  Ctrl+C pour arreter.
""")
    if local:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    web.run_app(build_app(), host=hote, port=port, ssl_context=ssl_context,
                print=lambda *a: None)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
