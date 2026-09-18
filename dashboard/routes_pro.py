"""Routes d'usage professionnel : dépôt de fichier, liste collée, exports.

Ces trois manques rendaient l'outil pénible à utiliser réellement :

  * il fallait taper un chemin absolu au clavier pour analyser un
    fichier — la première source d'erreur ;
  * il fallait fabriquer un CSV sur disque pour analyser cinq
    indicateurs, alors qu'un analyste travaille par copier-coller ;
  * les conclusions restaient prisonnières de l'interface, sans aucun
    format d'échange.
"""
from __future__ import annotations

import asyncio
import datetime
import json
import logging
import re
from pathlib import Path

from aiohttp import web

import config
import server as mcp_server

log = logging.getLogger("octupus.pro")

TEMPORAIRE = config.CACHE_DIR / "recus"
TAILLE_MAX_RECUE = 512 * 1024 * 1024        # 512 Mo


def _json(payload, status: int = 200) -> web.Response:
    return web.json_response(
        payload, status=status,
        dumps=lambda o: json.dumps(o, ensure_ascii=False, default=str),
    )


# ---------------------------------------------------------------------
# Dépôt de fichier
# ---------------------------------------------------------------------
_OUTILS = {
    "/api/file": "threat_intel_analyze_file",
    "/api/pcap": "threat_intel_analyze_pcap",
    "/api/static": "threat_intel_static_analysis",
    "/api/bulk": "threat_intel_bulk_analyze",
}


async def api_upload(request: web.Request) -> web.Response:
    """Reçoit un fichier déposé dans le navigateur, l'analyse, l'efface.

    Ce n'est PAS une violation de REQ-S-01. Cette exigence interdit de
    transmettre le contenu d'un fichier à un TIERS. Ici le navigateur et
    le serveur tournent sur la même machine, l'écoute est sur 127.0.0.1,
    et le fichier est supprimé dès l'analyse terminée — y compris en cas
    d'erreur. Rien ne quitte le poste.

    Au-delà de 512 Mo le dépôt est refusé au profit du champ « chemin » :
    recopier trois gigaoctets pour les relire ensuite n'a aucun sens quand
    le fichier est déjà sur le disque.
    """
    TEMPORAIRE.mkdir(parents=True, exist_ok=True)
    cible: Path | None = None
    try:
        lecteur = await request.multipart()
        nom_reel = None
        route, tlp, max_iocs = "/api/file", "CLEAR", 25

        while True:
            champ = await lecteur.next()
            if champ is None:
                break
            if champ.name == "route":
                route = (await champ.text()).strip() or route
            elif champ.name == "tlp":
                tlp = (await champ.text()).strip() or tlp
            elif champ.name == "max_iocs":
                try:
                    max_iocs = int(await champ.text())
                except ValueError:
                    pass
            elif champ.name == "file":
                nom_reel = Path(champ.filename or "recu.bin").name
                marque = datetime.datetime.now().strftime("%H%M%S%f")
                cible = TEMPORAIRE / f"{marque}_{nom_reel}"
                total = 0
                with open(cible, "wb") as sortie:
                    while True:
                        bloc = await champ.read_chunk(256 * 1024)
                        if not bloc:
                            break
                        total += len(bloc)
                        if total > TAILLE_MAX_RECUE:
                            sortie.close()
                            cible.unlink(missing_ok=True)
                            cible = None
                            return _json({
                                "error": "File too large to upload.",
                                "detail": (
                                    "Above 512 MB, type the file path in the "
                                    "text field instead: the file is then read "
                                    "in place, with no copy."),
                            }, 413)
                        sortie.write(bloc)

        if cible is None:
            return _json({"error": "No file received."}, 400)

        outil = _OUTILS.get(route, "threat_intel_analyze_file")
        args: dict = {"path": str(cible), "tlp": tlp}
        if outil == "threat_intel_analyze_pcap":
            args["max_iocs"] = max_iocs
        elif outil == "threat_intel_analyze_file":
            args["static_analysis"] = True
        elif outil == "threat_intel_static_analysis":
            args["analyze_extracted"] = True

        resultat = await mcp_server.dispatch(outil, args)

        # Restituer le nom d'origine : le nom temporaire n'intéresse personne.
        if nom_reel and isinstance(resultat.get("fingerprint"), dict):
            resultat["fingerprint"]["file"] = nom_reel
            resultat["fingerprint"]["path"] = f"(uploaded: {nom_reel})"
        if nom_reel and isinstance(resultat.get("static_analysis"), dict):
            resultat["static_analysis"]["file"] = nom_reel
        if nom_reel and isinstance(resultat.get("extraction"), dict):
            resultat["extraction"]["file"] = nom_reel
        if nom_reel and "source_file" in resultat:
            resultat["source_file"] = nom_reel

        return _json(resultat, 400 if "error" in resultat else 200)

    except Exception as exc:
        log.warning("Depot en echec : %s", type(exc).__name__)
        return _json({"error": "Upload failed.",
                      "detail": f"{type(exc).__name__}: {exc}"}, 500)
    finally:
        if cible is not None:
            try:
                cible.unlink(missing_ok=True)
            except OSError:
                pass


# ---------------------------------------------------------------------
# Liste collée
# ---------------------------------------------------------------------
_SEPARATEURS = re.compile(r"[\s,;|]+")
_BORDURES = "\"'<>()[]{}`"
MAX_LISTE = 500


async def api_analyze_list(request: web.Request) -> web.Response:
    """Analyse une liste collée, sans passer par un fichier sur disque.

    Un analyste reçoit ses indicateurs dans un courriel, un ticket ou un
    rapport. Lui demander de fabriquer un CSV avant d'en vérifier cinq
    est une friction que rien ne justifie.
    """
    try:
        corps = await request.json()
    except Exception:
        corps = {}

    brut = str(corps.get("text", ""))
    tlp = corps.get("tlp", "CLEAR")
    if not brut.strip():
        return _json({"error": "Empty list."}, 400)

    from core import pipeline

    # Le collage est hétérogène par nature : lignes, virgules, espaces,
    # points-virgules, valeurs entre guillemets. On accepte tout.
    jetons, vus = [], set()
    for jeton in _SEPARATEURS.split(brut):
        jeton = jeton.strip().strip(_BORDURES)
        if jeton and not jeton.startswith("#") and jeton not in vus:
            vus.add(jeton)
            jetons.append(jeton)

    tronque = len(jetons) > MAX_LISTE
    jetons = jetons[:MAX_LISTE]
    if not jetons:
        return _json({"error": "No indicator found in the pasted text."}, 400)

    debut = asyncio.get_event_loop().time()
    rejetes: list[dict] = []
    semaphore = asyncio.Semaphore(6)

    async def une(valeur: str):
        async with semaphore:
            try:
                return await pipeline.analyze_ioc(valeur, tlp=tlp)
            except Exception as exc:
                rejetes.append({"line": None, "value": valeur[:120],
                                "reason": str(exc)})
                return None

    analyses = [a for a in await asyncio.gather(*(une(j) for j in jetons))
                if a is not None]
    mcp_server._remember(analyses)

    ordonnes = sorted(analyses, key=lambda a: (-a.score, -a.confidence))
    repartition: dict = {}
    for a in ordonnes:
        repartition[a.band] = repartition.get(a.band, 0) + 1

    return _json({
        "source_file": "(pasted list)",
        "rows_read": len(jetons),
        "analyzed": len(ordonnes),
        "rejected": rejetes[:50],
        "rejected_count": len(rejetes),
        "duration_s": round(asyncio.get_event_loop().time() - debut, 1),
        "distribution": repartition,
        "format_warning": (
            f"List truncated to {MAX_LISTE} indicators." if tronque else None
        ),
        "results": [
            {
                "ioc": a.ioc.value,
                "type": a.ioc.type.value,
                "score": round(a.score, 1),
                "band": a.band,
                "confidence": round(a.confidence, 3),
                "sources_responding": len(a.responding),
                "tlp": a.ioc.tlp.value,
                "degraded": a.degraded,
                "mitre": [t["id"] for t in a.mitre_techniques][:8],
                "sources": [
                    {"source": r.source, "score": round(r.score, 3),
                     "weight": r.weight, "status": r.status,
                     "evidence": r.evidence[:1]}
                    for r in sorted(a.responding, key=lambda x: -x.score)
                ],
                "top_evidence": next(
                    (r.evidence[0] for r in sorted(a.responding,
                                                   key=lambda x: -x.score)
                     if r.evidence), ""),
            }
            for a in ordonnes
        ],
        "truncated": False,
    })


# ---------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------
async def api_export(request: web.Request) -> web.StreamResponse:
    """Exporte la session : JSON fidèle, CSV tableur ou bundle STIX 2.1."""
    from dashboard import exports

    fmt = request.match_info.get("format", "json").lower()
    if fmt not in exports.FORMATS:
        return _json({
            "error": f"Unknown format: {fmt}.",
            "detail": "Available: " + ", ".join(exports.FORMATS),
        }, 400)
    if not mcp_server._SESSION:
        return _json({"error": "No analysis in session."}, 400)

    rendu, mime, extension = exports.FORMATS[fmt]
    try:
        contenu = rendu(list(mcp_server._SESSION))
    except Exception as exc:
        log.warning("Export %s en echec : %s", fmt, type(exc).__name__)
        return _json({"error": "Export failed.",
                      "detail": f"{type(exc).__name__}: {exc}"}, 500)

    horodatage = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    nom = f"octupus_session_{horodatage}.{extension}"
    return web.Response(
        body=contenu.encode("utf-8"),
        content_type=mime.split(";")[0],
        charset="utf-8",
        headers={"Content-Disposition": f'attachment; filename="{nom}"'},
    )


def enregistrer(app: web.Application) -> None:
    """Branche les routes sur l'application."""
    app.router.add_post("/api/upload", api_upload)
    app.router.add_post("/api/analyze-list", api_analyze_list)
    app.router.add_get("/api/export/{format}", api_export)
