"""Serveur MCP de Threat Intelligence — point d'entree.

Expose neuf outils d'analyse a un client d'intelligence artificielle (Claude
Desktop), plus trois outils de triage SOC (soc/mcp_tools.py) : deposer une
alerte, lire la file, obtenir la note de ticket. Aucun ne peut approuver une
reponse ni rendre un verdict — ces gestes restent a l'analyste.
Le serveur tourne en local, sans machine virtuelle ni conteneur, et
communique par entree/sortie standard.

Repartition des roles, qui est aussi la principale contre-mesure de
securite du projet : le SERVEUR calcule le verdict, de maniere
deterministe ; le CLIENT le met en francais. Une injection de prompt
glissee dans un commentaire de source ne peut donc alterer que la
formulation d'un resume, jamais le score chiffre (REQ-S-04).

Un chemin optionnel existe — core/narrator.py peut faire rediger ce resume
par un modele distant — mais il est desactive par defaut, bloque sur
TLP:AMBER et RED, et sans aucun effet sur le score.

Note d'implementation : ce module cible le SDK mcp 2.x. La version 1.x
exposait un Server bas niveau avec les decorateurs @server.list_tools et
@server.call_tool ; la 2.x les remplace par MCPServer, qui derive le
schema JSON de la signature de chaque fonction. Ecrire du code 1.x contre
un SDK 2.x produit un AttributeError au demarrage, avant meme la poignee
de main — d'ou tests/test_mcp_protocol.py, qui lance reellement ce fichier
en sous-processus et lui parle en JSON-RPC.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import config
from cache.database import get_cache
from core.tlp import TLPGate, TLPLevel, TLPParseError
from core import http_client, narrator, pipeline, source_manager, validators
from core.models import Analysis
from tools import bulk, correlator, mitre
from tools.file_analyzer import FileAnalysisError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-7s %(name)s — %(message)s",
    stream=sys.stderr,  # stdout est reserve au protocole MCP
)
log = logging.getLogger("threat_intel.server")

SERVER_NAME = "threat-intel"
SERVER_VERSION = "1.0.0"

# Analyses de la session, reutilisees par threat_intel_generate_report
_SESSION: list[Analysis] = []
_SESSION_MAX = 500


def _remember(items: list[Analysis]) -> None:
    _SESSION.extend(items)
    if len(_SESSION) > _SESSION_MAX:
        del _SESSION[: len(_SESSION) - _SESSION_MAX]
    # La session vit en memoire et disparait au redemarrage. Le journal
    # quotidien, lui, survit — c'est ce qui rend possible un rapport de
    # fin de journee. Il n'echoue jamais : un registre indisponible ne
    # doit pas faire perdre une analyse.
    from core import journal
    journal.enregistrer(items)


_TLP_SCHEMA = {
    "type": "string",
    "enum": ["CLEAR", "GREEN", "AMBER", "RED"],
    "default": "CLEAR",
    "description": (
        "Classification TLP. AMBER bloque les sources externes (cache et "
        "feeds locaux uniquement). RED bloque toute sortie reseau. "
        "A utiliser pour tout indicateur provenant du systeme d'information "
        "interne, qui ne doit pas etre divulgue a une plateforme publique."
    ),
}


def _tool_definitions() -> list[dict]:
    """Les neuf outils. Noms conformes a ^[a-zA-Z0-9_-]{1,128}$."""
    return [
        {
            "name": "threat_intel_check_ip",
            "description": (
                "Analyse une adresse IPv4 ou IPv6 : reputation, pays, ASN, ports "
                "ouverts, signalements d'abus. Retourne un score de menace 0-100 "
                "calcule de maniere deterministe, le detail de chaque source "
                "contributive et le rattachement MITRE ATT&CK."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "Adresse IPv4 ou IPv6."},
                    "tlp": _TLP_SCHEMA,
                    "verbose": {
                        "type": "boolean", "default": True,
                        "description": "Inclure la decomposition complete du calcul.",
                    },
                },
                "required": ["ip"],
            },
        },
        {
            "name": "threat_intel_check_domain",
            "description": (
                "Analyse un nom de domaine : reputation, listes noires, "
                "publications communautaires. Score 0-100 et rattachement MITRE."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Nom de domaine."},
                    "tlp": _TLP_SCHEMA,
                    "verbose": {"type": "boolean", "default": True},
                },
                "required": ["domain"],
            },
        },
        {
            "name": "threat_intel_check_url",
            "description": (
                "Analyse une URL complete. Une garde SSRF est appliquee avant "
                "toute requete : les plages internes, de bouclage et de "
                "metadonnees cloud sont refusees, et chaque redirection est "
                "revalidee."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL http ou https."},
                    "tlp": _TLP_SCHEMA,
                    "verbose": {"type": "boolean", "default": True},
                },
                "required": ["url"],
            },
        },
        {
            "name": "threat_intel_check_hash",
            "description": (
                "Recherche une empreinte MD5 (32), SHA-1 (40) ou SHA-256 (64) "
                "dans les bases de malwares. SHA-256 est le pivot ; MD5 et SHA-1 "
                "ne servent que de cles de recherche historiques, leur "
                "resistance aux collisions etant cassee."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hash": {"type": "string", "description": "Empreinte hexadecimale."},
                    "tlp": _TLP_SCHEMA,
                    "verbose": {"type": "boolean", "default": True},
                },
                "required": ["hash"],
            },
        },
        {
            "name": "threat_intel_analyze_file",
            "description": (
                "Analyse un fichier local. Les empreintes MD5, SHA-1 et SHA-256 "
                "sont calculees LOCALEMENT par blocs de 64 Ko, puis seules ces "
                "empreintes sont soumises aux sources. Le contenu du fichier ne "
                "quitte jamais le poste : aucune fonction de televersement "
                "n'existe dans ce serveur. Detecte aussi le vrai type du fichier, "
                "independamment de son extension."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Chemin du fichier local."},
                    "tlp": _TLP_SCHEMA,
                    "static_analysis": {
                        "type": "boolean", "default": True,
                        "description": "Ajouter l'analyse statique si le fichier est un PE.",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "threat_intel_analyze_pcap",
            "description": (
                "Analyse une capture reseau .pcap ou .pcapng. Extrait localement "
                "les adresses contactees, les requetes DNS, les URLs HTTP, les "
                "noms TLS et les ports inhabituels, puis analyse chaque "
                "indicateur extrait. La capture ne quitte pas le poste."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Chemin de la capture."},
                    "tlp": _TLP_SCHEMA,
                    "max_iocs": {
                        "type": "integer", "default": 25, "minimum": 1, "maximum": 200,
                        "description": "Nombre maximal d'indicateurs analyses.",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "threat_intel_static_analysis",
            "description": (
                "Analyse statique d'un executable PE, DLL ou script, SANS AUCUNE "
                "EXECUTION. Extrait les adresses et domaines codes en dur, les "
                "cles de registre de persistance, les imports sensibles et "
                "l'entropie par section (indice d'empaquetage). Les indices "
                "comportementaux sont presentes comme hypotheses, pas comme preuves."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Chemin du binaire."},
                    "tlp": _TLP_SCHEMA,
                    "analyze_extracted": {
                        "type": "boolean", "default": True,
                        "description": "Analyser aussi les IOC extraits du binaire.",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "threat_intel_bulk_analyze",
            "description": (
                "Traite un fichier CSV d'indicateurs (colonnes type,valeur ou "
                "une seule colonne de valeurs). Applique la strategie "
                "hierarchisee cache -> feeds -> APIs libres -> APIs a quota, de "
                "sorte que les sources couteuses ne traitent que le residu. "
                "Retourne un bilan trie par menace decroissante."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Chemin du fichier CSV."},
                    "tlp": _TLP_SCHEMA,
                    "export_csv": {
                        "type": "boolean", "default": False,
                        "description": "Exporter aussi le bilan en CSV.",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "threat_intel_generate_report",
            "description": (
                "Genere un rapport PDF des analyses de la session. Chaque page "
                "porte la mention TLP en en-tete et en pied. Contient le resume "
                "executif, le tableau des indicateurs, la decomposition complete "
                "de chaque score et le rattachement MITRE avec sa justification."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {
                        "type": "string",
                        "default": "Rapport d'investigation Threat Intelligence",
                    },
                    "analyst": {"type": "string", "default": ""},
                    "output_path": {
                        "type": "string",
                        "description": "Chemin de sortie. Par defaut : reports/.",
                    },
                },
            },
        },
    ]


# ---------------------------------------------------------------------
# Implementation des outils
# ---------------------------------------------------------------------
# Rappel de progression de la tache courante. Une ContextVar plutot
# qu'un parametre : les quatre outils IOC passent tous par
# _analyze_simple, et une ContextVar est isolee par tache — deux analyses
# simultanees ne peuvent pas se melanger.
_PROGRES: contextvars.ContextVar = contextvars.ContextVar("progres", default=None)


async def _analyze_simple(raw: str, tlp: str | None, verbose: bool) -> dict:
    analysis = await pipeline.analyze_ioc(raw, tlp=tlp,
                                          on_progress=_PROGRES.get())
    _remember([analysis])
    return pipeline.render(analysis, verbose=verbose)


async def _tool_check_ip(args: dict) -> dict:
    validators.validate_ip(args["ip"])
    return await _analyze_simple(args["ip"], args.get("tlp"),
                                 args.get("verbose", True))


async def _tool_check_domain(args: dict) -> dict:
    validators.validate_domain(args["domain"])
    return await _analyze_simple(args["domain"], args.get("tlp"),
                                 args.get("verbose", True))


async def _tool_check_url(args: dict) -> dict:
    # Garde obligatoire avant toute requete : schema, forme, et refus d'une
    # cible interne tant que l'indicateur peut partir vers une source
    # publique. Aucune resolution DNS : l'URL n'est jamais ouverte, et la
    # resoudre divulguerait l'hote — meme sous TLP:RED.
    niveau = TLPLevel.parse(args.get("tlp"))
    validators.validate_url_ioc(
        args["url"], local_only=niveau.restricted)
    return await _analyze_simple(args["url"], args.get("tlp"),
                                 args.get("verbose", True))


async def _tool_check_hash(args: dict) -> dict:
    validators.validate_hash(args["hash"])
    return await _analyze_simple(args["hash"], args.get("tlp"),
                                 args.get("verbose", True))


async def _raconter(kind: str, out: dict, args: dict) -> None:
    """Ajoute une narration au rapport, si elle est disponible.

    Placee ici plutot que dans chaque outil : quatre implementations
    separees finiraient par diverger sur le cloisonnement TLP, qui est
    justement ce qu'il ne faut jamais rater.

    N'echoue jamais : une narration absente n'est pas une erreur, et le
    rapport chiffre se suffit a lui-meme.
    """
    if not narrator.is_enabled():
        return
    # parse() et non TLPLevel(...) : la couche MCP transmet « AMBER » ou
    # « RED », pas « TLP:AMBER ». Le constructeur de l'enum refusait ces
    # formes, et le repli silencieux sur CLEAR laissait partir vers un tiers
    # un rapport que le cloisonnement devait retenir. Un niveau illisible
    # se traite desormais comme le plus restrictif, jamais comme le plus
    # permissif.
    niveau = TLPLevel.parse_prudent(args.get("tlp"))
    try:
        texte = await narrator.narrate_report(
            kind, out, tlp=niveau, gate=TLPGate(niveau))
    except Exception as exc:          # une panne de tiers n'est pas la notre
        log.info("Narration indisponible : %s", type(exc).__name__)
        return
    if texte:
        # Meme forme que l'analyse d'un indicateur : le tableau de bord
        # n'a ainsi qu'un seul contrat a connaitre.
        out["narrative"] = {
            "text": texte,
            "note": (
                "Redaction par un modele de langage externe. Aucun score "
                "n'en depend : ils sont calcules par tools/correlator.py "
                "avant que le modele ne recoive quoi que ce soit."
            ),
        }


async def _tool_analyze_file(args: dict) -> dict:
    from tools import file_analyzer, static_analyzer

    # Hachage hors de la boucle d'evenements.
    #
    # Une image ISO de 3 Go demande plusieurs dizaines de secondes de calcul
    # pur. Execute directement dans le gestionnaire asynchrone, ce calcul
    # gelerait TOUT le serveur pendant ce temps : aucune autre analyse, aucune
    # reponse au client MCP. asyncio.to_thread le deporte sur un fil.
    fp = await asyncio.to_thread(file_analyzer.fingerprint, args["path"])
    tlp = TLPLevel.parse(args.get("tlp"))

    out: dict[str, Any] = {
        "fingerprint": fp.to_dict(),
        "hash_lookups": {},
    }

    # Seul le pivot SHA-256 (REQ-S-06) interroge TOUS les niveaux. MD5 et SHA-1
    # servent a recouper (detecter une divergence, signe possible d'une
    # collision) : ils s'arretent avant les API a quota. Les trois passaient
    # chacun par VirusTotal, soit trois requetes par fichier contre un forfait
    # de quatre par minute — le deuxieme fichier analyse dans la minute
    # trouvait la source epuisee. Les trois recherches sont independantes :
    # elles partent ensemble.
    portees = {"sha256": config.SourceLevel.QUOTA_API,
               "md5": config.SourceLevel.KEYED_API,
               "sha1": config.SourceLevel.KEYED_API}
    empreintes = {"sha256": fp.sha256, "md5": fp.md5, "sha1": fp.sha1}
    reponses = await asyncio.gather(
        *(pipeline.analyze_ioc(empreintes[label], tlp=tlp, max_level=portee)
          for label, portee in portees.items()),
        return_exceptions=True)
    analyses: dict[str, Analysis] = {}
    for label, reponse in zip(portees, reponses):
        if isinstance(reponse, validators.ValidationError):
            continue
        if isinstance(reponse, BaseException):
            raise reponse
        analyses[label] = reponse
    _remember(list(analyses.values()))

    verdicts = {label: a.score / 100.0 for label, a in analyses.items()}
    for label, analysis in analyses.items():
        out["hash_lookups"][label] = pipeline.render(analysis, verbose=False)["verdict"]

    # La divergence (REQ-S-06) compare des verdicts qui doivent reposer sur les
    # MEMES sources. SHA-256 a interroge tous les niveaux, MD5 et SHA-1
    # seulement jusqu'aux API a cle : comparer le premier au second declenchait
    # une fausse alerte de collision pour tout fichier que seul VirusTotal
    # connait. On recalcule donc le verdict du SHA-256 sur les seules sources
    # de la meme portee — le correlateur est pur, aucune requete n'est emise.
    pour_divergence = dict(verdicts)
    if "sha256" in analyses and len(analyses) > 1:
        pivot = analyses["sha256"]
        pour_divergence["sha256"] = correlator.correlate(
            pivot.ioc,
            [r for r in pivot.results if r.level <= config.SourceLevel.KEYED_API],
        ).score / 100.0
    divergence = file_analyzer.check_hash_divergence(
        fp.md5, fp.sha1, fp.sha256, pour_divergence)
    if divergence:
        out["collision_warning"] = divergence
    if verdicts:
        worst = max(verdicts.values()) * 100
        out["final_verdict"] = {
            "score": round(worst, 1),
            "band": config.band_for_score(worst)[0],
            "basis": "verdict le plus defavorable parmi les trois empreintes",
            "pivot": "sha256",
        }
        if verdicts.get("md5", 0) > verdicts.get("sha256", 0):
            out["reliability_notice"] = file_analyzer.HASH_RELIABILITY_NOTICE

    if args.get("static_analysis", True) and fp.detected_mime == "application/x-dosexec":
        try:
            report = await asyncio.to_thread(static_analyzer.analyze, args["path"])
            out["static_analysis"] = report.to_dict()
            out["static_summary"] = static_analyzer.behavioural_summary(report)
        except FileAnalysisError as exc:
            # Le fichier est hache, mais trop gros pour etre disseque.
            out["static_analysis_skipped"] = str(exc)

    await _raconter("file", out, args)
    return out


async def _tool_analyze_pcap(args: dict) -> dict:
    from tools import pcap_analyzer

    # Meme raison : une capture volumineuse se lit paquet par paquet, mais
    # le parcours est du calcul pur.
    extraction = await asyncio.to_thread(pcap_analyzer.extract, args["path"])
    tlp = TLPLevel.parse(args.get("tlp"))
    budget = int(args.get("max_iocs", 25))

    iocs = extraction.all_iocs()
    # Le budget est reparti entre adresses, domaines et URL : « tout le
    # premier type, puis le suivant » laissait les domaines et les URL sans
    # representant des qu'une capture contactait plus de `budget` adresses.
    candidates = pcap_analyzer.entrelacer(
        iocs.get("ips", []), iocs.get("domains", []), iocs.get("urls", []))
    candidates = candidates[:budget]

    analyses: list[Analysis] = []
    for value in candidates:
        try:
            analyses.append(await pipeline.analyze_ioc(value, tlp=tlp))
        except validators.ValidationError:
            continue
    _remember(analyses)

    ranked = sorted(analyses, key=lambda a: -a.score)
    worst = ranked[0] if ranked else None

    sortie: dict[str, Any] = {
        "extraction": extraction.to_dict(),
        "iocs_analyzed": len(analyses),
        "iocs_available": sum(len(v) for v in iocs.values()),
        "global_verdict": {
            "max_score": round(worst.score, 1) if worst else 0.0,
            "band": worst.band if worst else "indetermine",
            "malicious_count": sum(1 for a in analyses if a.score >= 60),
            "suspicious_count": sum(1 for a in analyses if 40 <= a.score < 60),
        },
        "findings": [
            {
                "ioc": a.ioc.value, "type": a.ioc.type.value,
                "score": round(a.score, 1), "band": a.band,
                "evidence": next((r.evidence[0] for r in sorted(
                    a.responding, key=lambda x: -x.score) if r.evidence), ""),
            }
            for a in ranked
        ],
        "mitre_observed": mitre.enrich([
            t for a in analyses for t in a.mitre_techniques
        ][:40]) if analyses else [],
    }
    await _raconter("pcap", sortie, args)
    return sortie


async def _tool_static_analysis(args: dict) -> dict:
    from tools import static_analyzer

    report = await asyncio.to_thread(static_analyzer.analyze, args["path"])
    out: dict[str, Any] = {
        "static_analysis": report.to_dict(),
        "summary": static_analyzer.behavioural_summary(report),
    }

    if args.get("analyze_extracted", True):
        tlp = TLPLevel.parse(args.get("tlp"))
        targets = (report.extracted_iocs.get("ips", [])[:10]
                   + report.extracted_iocs.get("domains", [])[:10])
        analyses: list[Analysis] = []
        for value in targets:
            try:
                analyses.append(await pipeline.analyze_ioc(value, tlp=tlp))
            except validators.ValidationError:
                continue
        _remember(analyses)
        out["hardcoded_ioc_verdicts"] = [
            {"ioc": a.ioc.value, "score": round(a.score, 1), "band": a.band}
            for a in sorted(analyses, key=lambda x: -x.score)
        ]

    out["mitre_hypotheses"] = mitre.enrich([
        {"id": t, "sources": ["static_analysis"]}
        for t in sorted(set(report.mitre))
    ])
    await _raconter("static", out, args)
    return out


async def _tool_bulk_analyze(args: dict) -> dict:
    result = await bulk.process(args["path"], tlp=args.get("tlp"))
    _remember(result.analyses)
    out = result.to_dict()
    if args.get("export_csv"):
        out["csv_export"] = str(bulk.to_csv(result))
    await _raconter("bulk", out, args)
    return out


def _confiner_aux_rapports(chemin: str | None) -> Path | None:
    """Un rapport s'ecrit dans reports/, et nulle part ailleurs.

    Le chemin de sortie venait tel quel du client : un modele manipule par une
    injection de prompt pouvait ecraser n'importe quel fichier accessible a
    l'utilisateur (un document, un fichier de configuration) par un PDF. Le
    nom est accepte s'il designe un .pdf situe SOUS reports/ ; un nom nu est
    range dans reports/.
    """
    if not chemin:
        return None
    try:
        cible = validators.confine_to(config.REPORTS_DIR, chemin)
    except validators.ValidationError:
        raise validators.ValidationError(
            "Chemin de sortie refuse : un rapport s'ecrit uniquement dans "
            f"{config.REPORTS_DIR.resolve()}. Indiquer un nom de fichier, ou "
            "un chemin sous ce dossier."
        ) from None
    if cible.suffix.lower() != ".pdf":
        raise validators.ValidationError(
            "Chemin de sortie refuse : l'extension doit etre .pdf.")
    return cible


async def _tool_generate_report(args: dict) -> dict:
    from tools import report as report_tool

    if not _SESSION:
        return {
            "error": "Aucune analyse en session. Analyser au moins un "
                     "indicateur avant de generer un rapport.",
        }
    path = report_tool.generate(
        list(_SESSION),
        out_path=_confiner_aux_rapports(args.get("output_path")),
        title=args.get("title", "Rapport d'investigation Threat Intelligence"),
        analyst=args.get("analyst", ""),
    )
    tlp = TLPLevel.strictest(*(a.ioc.tlp for a in _SESSION))
    return {
        "report_path": str(path),
        "analyses_included": len(_SESSION),
        "tlp_marking": tlp.value,
        "exportable": tlp.exportable,
        "note": (
            "Chaque page porte la mention TLP en en-tete et en pied."
            + ("" if tlp.exportable
               else " Ce rapport ne doit pas etre rediffuse hors de l'organisation.")
        ),
    }


from soc import mcp_tools as _soc_tools  # noqa: E402  (apres les gardes)

_HANDLERS = {
    "threat_intel_check_ip": _tool_check_ip,
    "threat_intel_check_domain": _tool_check_domain,
    "threat_intel_check_url": _tool_check_url,
    "threat_intel_check_hash": _tool_check_hash,
    "threat_intel_analyze_file": _tool_analyze_file,
    "threat_intel_analyze_pcap": _tool_analyze_pcap,
    "threat_intel_static_analysis": _tool_static_analysis,
    "threat_intel_bulk_analyze": _tool_bulk_analyze,
    "threat_intel_generate_report": _tool_generate_report,
    **_soc_tools.HANDLERS,
}


async def dispatch_stream(name: str, arguments: dict | None,
                          on_progress) -> dict:
    """Comme dispatch(), en rendant compte de l'avancement.

    Meme point d'entree, memes gardes, meme ordre d'interrogation : seule
    l'observation change. Un outil qui ne sait pas rendre compte
    fonctionne normalement et n'emet rien.
    """
    jeton = _PROGRES.set(on_progress)
    try:
        return await dispatch(name, arguments)
    finally:
        _PROGRES.reset(jeton)


async def dispatch(name: str, arguments: dict | None) -> dict:
    """Route un appel d'outil. Toute erreur devient une reponse, pas un crash."""
    handler = _HANDLERS.get(name)
    if handler is None:
        return {"error": f"Outil inconnu : {name}."}

    try:
        return await handler(arguments or {})
    except validators.SSRFBlocked as exc:
        return {"error": "Requete refusee par la garde SSRF.",
                "detail": str(exc), "requirement": "REQ-S-05"}
    except validators.ValidationError as exc:
        return {"error": "Entree invalide.", "detail": str(exc)}
    except TLPParseError as exc:
        return {"error": "Niveau TLP invalide.", "detail": str(exc)}
    except FileAnalysisError as exc:
        # Message explicite plutot qu'un nom de classe : l'utilisateur doit
        # savoir ce qui cloche avec SON fichier.
        return {"error": "Fichier inexploitable.", "detail": str(exc)}
    except FileNotFoundError as exc:
        return {"error": "Fichier introuvable.", "detail": str(exc)}
    except ImportError as exc:
        return {"error": "Dependance manquante.", "detail": str(exc)}
    except Exception as exc:
        log.exception("Echec de l'outil %s", name)
        return {"error": f"{type(exc).__name__}",
                "detail": config.redact(str(exc))}


# ---------------------------------------------------------------------
# Couche MCP
#
# Le SDK mcp 2.x remplace l'ancien Server bas niveau — decorateurs
# @server.list_tools / @server.call_tool de la 1.x — par MCPServer, qui
# derive le schema JSON de la SIGNATURE de chaque fonction.
#
# Les entrees de _tool_definitions() restent la reference documentaire et
# fournissent les descriptions ; les schemas, eux, sont desormais extraits
# du code, donc garantis coherents avec lui.
# ---------------------------------------------------------------------
_TLP_DOC = (
    "Classification TLP : CLEAR, GREEN, AMBER ou RED. AMBER bloque les "
    "sources externes (cache et feeds locaux uniquement). RED bloque toute "
    "sortie reseau. A utiliser pour tout indicateur provenant du systeme "
    "d'information interne, qui ne doit pas etre divulgue a une plateforme "
    "publique."
)

# Les alias de types doivent vivre au niveau MODULE.
#
# `from __future__ import annotations` transforme toutes les annotations en
# chaines de caracteres ; le SDK les resout ensuite avec get_type_hints(),
# qui ne consulte que les globales du module. Un alias defini dans le corps
# de build_server() serait invisible a ce moment-la, et l'enregistrement de
# l'outil echouerait avec InvalidSignature.
try:
    from typing import Annotated, Literal

    from pydantic import Field

    Tlp = Annotated[
        Literal["CLEAR", "GREEN", "AMBER", "RED"], Field(description=_TLP_DOC)
    ]
    Verbose = Annotated[
        bool, Field(description="Inclure la decomposition complete du calcul.")
    ]
    IocPath = Annotated[str, Field(description="Chemin du fichier local.")]
except ImportError:  # pydantic absent : build_server() le signalera
    Tlp = Verbose = IocPath = str  # type: ignore[assignment,misc]


def _describe(name: str) -> str:
    for d in _tool_definitions():
        if d["name"] == name:
            return d["description"]
    return _soc_tools.DESCRIPTIONS.get(name, "")


def _render(payload: dict) -> str:
    """Serialise une reponse d'outil pour le transport MCP."""
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


@asynccontextmanager
async def _lifespan(_srv):
    """Cycle de vie du serveur : entretien au demarrage, fermeture propre.

    Sans ce bloc, la session aiohttp partagee n'est jamais refermee et
    aiohttp signale « Unclosed client session » a l'arret. Sur un serveur
    qui tourne aussi longtemps que la session Claude Desktop, c'est une
    fuite de connexions, pas un simple avertissement.
    """
    _startup_maintenance()

    inventaire = source_manager.source_inventory()
    configurees = sum(1 for s in inventaire if s["configured"])
    log.info("Serveur %s v%s — %d sources (%d configurees), %d outils.",
             SERVER_NAME, SERVER_VERSION, len(inventaire), configurees,
             len(_HANDLERS))
    log.info("Cles API presentes : %s", config.API_KEYS.available())
    if narrator.is_enabled():
        log.warning(
            "Redaction externe ACTIVEE : les indicateurs TLP:CLEAR et "
            "TLP:GREEN seront transmis a %s.",
            narrator.status().get("endpoint"),
        )

    try:
        yield {}
    finally:
        try:
            await http_client.client.close()
            log.info("Session HTTP fermee.")
        except Exception as exc:
            log.warning("Fermeture de la session HTTP : %s", type(exc).__name__)
        for restricted in (False, True):
            try:
                get_cache(restricted=restricted).close()
            except Exception:
                pass


def build_server():
    """Construit le serveur MCP et enregistre les outils (9 d'analyse, 3 de triage)."""
    from mcp.server.mcpserver import MCPServer

    srv = MCPServer(name=SERVER_NAME, version=SERVER_VERSION,
                    lifespan=_lifespan)

    @srv.tool(name="threat_intel_check_ip",
              description=_describe("threat_intel_check_ip"))
    async def check_ip(
        ip: Annotated[str, Field(description="Adresse IPv4 ou IPv6.")],
        tlp: Tlp = "CLEAR",
        verbose: Verbose = True,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_check_ip",
            {"ip": ip, "tlp": tlp, "verbose": verbose}))

    @srv.tool(name="threat_intel_check_domain",
              description=_describe("threat_intel_check_domain"))
    async def check_domain(
        domain: Annotated[str, Field(description="Nom de domaine.")],
        tlp: Tlp = "CLEAR",
        verbose: Verbose = True,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_check_domain",
            {"domain": domain, "tlp": tlp, "verbose": verbose}))

    @srv.tool(name="threat_intel_check_url",
              description=_describe("threat_intel_check_url"))
    async def check_url(
        url: Annotated[str, Field(description="URL http ou https.")],
        tlp: Tlp = "CLEAR",
        verbose: Verbose = True,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_check_url",
            {"url": url, "tlp": tlp, "verbose": verbose}))

    @srv.tool(name="threat_intel_check_hash",
              description=_describe("threat_intel_check_hash"))
    async def check_hash(
        hash: Annotated[str, Field(
            description="Empreinte hexadecimale MD5, SHA-1 ou SHA-256.")],
        tlp: Tlp = "CLEAR",
        verbose: Verbose = True,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_check_hash",
            {"hash": hash, "tlp": tlp, "verbose": verbose}))

    @srv.tool(name="threat_intel_analyze_file",
              description=_describe("threat_intel_analyze_file"))
    async def analyze_file(
        path: Annotated[str, Field(description="Chemin du fichier local.")],
        tlp: Tlp = "CLEAR",
        static_analysis: Annotated[bool, Field(
            description="Ajouter l'analyse statique si le fichier est un PE."
        )] = True,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_analyze_file",
            {"path": path, "tlp": tlp, "static_analysis": static_analysis}))

    @srv.tool(name="threat_intel_analyze_pcap",
              description=_describe("threat_intel_analyze_pcap"))
    async def analyze_pcap(
        path: Annotated[str, Field(
            description="Chemin de la capture .pcap ou .pcapng.")],
        tlp: Tlp = "CLEAR",
        max_iocs: Annotated[int, Field(
            ge=1, le=200,
            description="Nombre maximal d'indicateurs analyses.")] = 25,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_analyze_pcap",
            {"path": path, "tlp": tlp, "max_iocs": max_iocs}))

    @srv.tool(name="threat_intel_static_analysis",
              description=_describe("threat_intel_static_analysis"))
    async def static_analysis_tool(
        path: Annotated[str, Field(
            description="Chemin du binaire PE, DLL ou script.")],
        tlp: Tlp = "CLEAR",
        analyze_extracted: Annotated[bool, Field(
            description="Analyser aussi les IOC extraits du binaire.")] = True,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_static_analysis",
            {"path": path, "tlp": tlp, "analyze_extracted": analyze_extracted}))

    @srv.tool(name="threat_intel_bulk_analyze",
              description=_describe("threat_intel_bulk_analyze"))
    async def bulk_analyze(
        path: Annotated[str, Field(description="Chemin du fichier CSV.")],
        tlp: Tlp = "CLEAR",
        export_csv: Annotated[bool, Field(
            description="Exporter aussi le bilan en CSV.")] = False,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_bulk_analyze",
            {"path": path, "tlp": tlp, "export_csv": export_csv}))

    @srv.tool(name="threat_intel_generate_report",
              description=_describe("threat_intel_generate_report"))
    async def generate_report(
        title: Annotated[str, Field(description="Titre du rapport.")] =
            "Rapport d'investigation Threat Intelligence",
        analyst: Annotated[str, Field(description="Nom de l'analyste.")] = "",
        output_path: Annotated[str, Field(
            description="Chemin de sortie. Par defaut : reports/.")] = "",
    ) -> str:
        return _render(await dispatch("threat_intel_generate_report", {
            "title": title,
            "analyst": analyst,
            "output_path": output_path or None,
        }))

    # -- poste d'analyste SOC : file de triage ------------------------------
    @srv.tool(name="threat_intel_triage_alert",
              description=_describe("threat_intel_triage_alert"))
    async def triage_alert(
        alert: Annotated[str, Field(
            description="Alerte : JSON d'un SIEM (Wazuh...) ou texte libre "
                        "(extrait de journal, rapport, liste d'indicateurs).")],
        tlp: Tlp = "CLEAR",
        wait_seconds: Annotated[int, Field(
            ge=0, le=60,
            description="Secondes d'attente de l'enrichissement.")] = 40,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_triage_alert",
            {"alert": alert, "tlp": tlp, "wait_seconds": wait_seconds}))

    @srv.tool(name="threat_intel_triage_queue",
              description=_describe("threat_intel_triage_queue"))
    async def triage_queue(
        view: Annotated[Literal["open", "noise", "closed", "all"], Field(
            description="Vue : open (a traiter), noise (ecartees), closed, all.")
            ] = "open",
        limit: Annotated[int, Field(
            ge=1, le=50, description="Nombre d'alertes rendues.")] = 10,
    ) -> str:
        return _render(await dispatch(
            "threat_intel_triage_queue", {"view": view, "limit": limit}))

    @srv.tool(name="threat_intel_alert_note",
              description=_describe("threat_intel_alert_note"))
    async def alert_note(
        alert_id: Annotated[str, Field(
            description="Identifiant d'une alerte de la file.")],
        lang: Annotated[Literal["en", "fr"], Field(
            description="Langue de la note.")] = "en",
    ) -> str:
        return _render(await dispatch(
            "threat_intel_alert_note", {"alert_id": alert_id, "lang": lang}))

    return srv


def _startup_maintenance() -> None:
    """Purge de retention au demarrage — REQ-S-07."""
    try:
        from cache.database import get_cache
        for restricted in (False, True):
            cache = get_cache(restricted=restricted)
            expirees = cache.purge_expired()
            anciennes = cache.purge_retention()
            if expirees or anciennes:
                log.info(
                    "Purge du cache%s : %d expiree(s), %d au-dela de %d jours.",
                    " cloisonne" if restricted else "",
                    expirees, anciennes, config.CACHE_RETENTION_DAYS,
                )
    except Exception as exc:
        log.warning("Purge du cache impossible : %s", type(exc).__name__)

    # Le journal quotidien contient des indicateurs en clair : il suit la
    # MEME retention que le cache, et pour la meme raison — une adresse IP
    # est une donnee a caractere personnel au sens du RGPD.
    try:
        from core import journal
        efface = journal.purger()
        if efface:
            log.info("Purge du journal : %d fichier(s) au-dela de %d jours.",
                     efface, config.CACHE_RETENTION_DAYS)
    except Exception as exc:
        log.warning("Purge du journal impossible : %s", type(exc).__name__)


def main() -> None:
    try:
        srv = build_server()
    except ImportError as exc:
        print(
            f"SDK MCP indisponible ({exc}).\n"
            "  pip install -r requirements.txt\n\n"
            "Le serveur reste testable hors MCP :\n"
            "  python scripts/demo.py 8.8.8.8",
            file=sys.stderr,
        )
        raise SystemExit(1)

    # L'entretien au demarrage et la fermeture propre sont portes par
    # _lifespan, que le SDK appelle autour de la boucle.
    srv.run("stdio")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
