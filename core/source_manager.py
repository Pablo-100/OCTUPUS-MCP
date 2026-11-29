"""Orchestration des sources — contrainte absolue n.9.

ORDRE D'INTERROGATION, jamais contourne :

    Cache -> Feeds locaux -> Scraping -> API sans cle -> API avec cle
          -> API a quota strict

On descend d'un niveau seulement si le precedent n'a pas suffi. Le gain
n'est pas seulement de quota : chaque requete evitee est une divulgation
evitee. A verdict equivalent, une reponse obtenue localement vaut mieux
qu'une reponse obtenue par interrogation d'une plateforme publique.

Au sein d'un meme niveau, les sources sont interrogees en parallele. Le
rate limiter serialise ce qui doit l'etre — notamment les scrapers, pour
lesquels deux requetes simultanees sur un meme domaine sont interdites
(regle de scraping n.4).
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

import config
from config import SourceLevel
from core.models import IOC, SourceResult
from core.tlp import TLPGate

log = logging.getLogger("threat_intel.sources")


def _build_registry() -> list:
    """Instancie tous les connecteurs disponibles.

    Un connecteur dont la dependance manque est simplement absent du
    registre : l'absence de beautifulsoup4 ne doit pas empecher le serveur
    de demarrer avec les APIs.
    """
    registry: list = []

    def _add(path: str, cls_name: str) -> None:
        try:
            module = __import__(path, fromlist=[cls_name])
            connecteur = getattr(module, cls_name)()
            if not getattr(connecteur, "enabled", True):
                log.info("Connecteur %s ignore : desactive.", connecteur.name)
                return
            registry.append(connecteur)
        except Exception as exc:
            log.warning("Connecteur %s.%s indisponible : %s",
                        path, cls_name, type(exc).__name__)

    # Niveau 1 — feeds locaux
    _add("tools.feeds", "FeodoFeedConnector")
    _add("tools.feeds", "SpamhausFeedConnector")
    _add("tools.feeds", "URLhausFeedConnector")
    _add("tools.feeds", "MalwareBazaarFeedConnector")

    # Niveau 2 — scraping
    _add("tools.scrapers.talos", "TalosConnector")
    _add("tools.scrapers.ipvoid", "IPVoidConnector")
    _add("tools.scrapers.urlvoid", "URLVoidConnector")
    _add("tools.scrapers.mxtoolbox", "MXToolboxConnector")
    _add("tools.scrapers.cybercrimetracker", "CyberCrimeTrackerConnector")
    _add("tools.scrapers.hybrid_analysis", "HybridAnalysisConnector")
    _add("tools.scrapers.malpedia", "MalpediaConnector")
    _add("tools.scrapers.anyrun", "AnyRunConnector")
    _add("tools.scrapers.joesandbox", "JoeSandboxConnector")

    # Niveau 3 — APIs gratuites sans cle
    _add("tools.apis.shodan_client", "InternetDBConnector")
    _add("tools.apis.threatfox", "ThreatFoxConnector")
    _add("tools.apis.urlhaus", "URLhausConnector")
    _add("tools.apis.malwarebazaar", "MalwareBazaarConnector")
    _add("tools.apis.phishtank", "PhishTankConnector")
    _add("tools.apis.dnsbl", "DNSBLConnector")
    _add("tools.apis.rdap", "RDAPConnector")
    _add("tools.apis.passivedns", "PassiveDNSConnector")
    _add("tools.apis.openphish", "OpenPhishConnector")
    _add("tools.apis.malshare", "MalshareConnector")
    _add("tools.apis.cape_sandbox", "CAPESandboxConnector")

    # Niveau 4 — APIs gratuites avec cle
    _add("tools.apis.otx", "OTXConnector")
    _add("tools.apis.greynoise", "GreyNoiseConnector")

    # Niveau 5 — APIs a quota strict
    _add("tools.apis.virustotal", "VirusTotalConnector")
    _add("tools.apis.abuseipdb", "AbuseIPDBConnector")
    _add("tools.apis.shodan_client", "ShodanConnector")

    return registry


_REGISTRY: list | None = None


def registry() -> list:
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = _build_registry()
    return _REGISTRY


@dataclass
class CollectionReport:
    """Ce qui a ete interroge, et jusqu'ou on est descendu."""
    results: list[SourceResult]
    levels_used: list[str]
    stopped_early: bool
    quota_saved: int


def _coverage(results: list[SourceResult], candidates: list) -> float:
    """Part du poids total effectivement couverte par les reponses."""
    answered = sum(r.weight for r in results if r.responded)
    total = sum(
        config.SOURCE_WEIGHTS.get(c.name, config.DEFAULT_SOURCE_WEIGHT)
        for c in candidates
    )
    return answered / total if total else 0.0


def _should_stop(results: list[SourceResult], candidates: list) -> bool:
    """Decide si l'on peut s'arreter avant d'atteindre les sources couteuses.

    Deux conditions cumulatives : assez de sources ont repondu, et la
    couverture ponderee est suffisante. Une seule source, meme lourde, ne
    suffit jamais a arreter la descente — la convergence de plusieurs
    sources est ce qui fait la valeur du verdict.
    """
    responding = [r for r in results if r.responded]
    if len(responding) < config.EARLY_STOP_MIN_SOURCES:
        return False
    if _coverage(results, candidates) < config.EARLY_STOP_COVERAGE:
        return False

    # Un signal fort et concordant justifie de ne pas depenser du quota.
    # « Concordant » suppose au moins DEUX vrais verdicts : un « absent de ma
    # liste » (silence d'une source specialisee) n'en est pas un. Quatre
    # silences autour d'une seule source forte arretaient la descente avant
    # VirusTotal, et le score restait dilue a 41 au lieu de 76.
    strong = [r for r in responding if r.score >= 0.85]
    verdicts = [r for r in responding if not r.narrow_miss]
    if strong and len(verdicts) >= 2:
        return True
    # A l'inverse, un faisceau de sources concordantes et propres suffit
    # aussi : inutile de bruler du quota VirusTotal pour confirmer un
    # verdict de benignite deja etabli.
    #
    # Mais « propres » doit vouloir dire quelque chose. Cinq listes
    # specialisees qui ne connaissent pas une empreinte (MalwareBazaar,
    # ThreatFox, URLhaus, CAPE, Malpedia) ne disent pas qu'elle est saine :
    # elles disent qu'elle n'est pas dans LEUR liste. Comptees comme un
    # consensus, elles arretaient la descente AVANT VirusTotal et l'empreinte
    # de test EICAR, detectee par 66 moteurs sur 68, sortait « Benin 0/100 ».
    # Il faut donc qu'au moins une source GENERALISTE ait repondu propre.
    if (all(r.score == 0.0 for r in responding) and len(responding) >= 4
            and any(not r.narrow_miss for r in responding)):
        return True
    return False


async def collect(
    ioc: IOC,
    *,
    gate: TLPGate | None = None,
    max_level: SourceLevel = SourceLevel.QUOTA_API,
    allow_early_stop: bool = True,
    only: set[str] | None = None,
    on_progress: Callable[[dict], None] | None = None,
) -> CollectionReport:
    """Interroge les sources dans l'ordre impose et retourne leurs verdicts.

    `on_progress` est un rappel OPTIONNEL, appele a chaque evenement de
    collecte. Il sert a rendre compte de l'avancement a un utilisateur ;
    il ne peut rien decider. Le chemin MCP ne le passe pas et se comporte
    donc exactement comme avant.
    """
    gate = gate or TLPGate(level=ioc.tlp)

    def signaler(**evenement) -> None:
        """Un rappel qui leve ne doit jamais interrompre une analyse."""
        if on_progress is None:
            return
        try:
            on_progress(evenement)
        except Exception as exc:
            log.debug("Rappel de progression en echec : %s", type(exc).__name__)

    candidates = [c for c in registry() if c.handles(ioc)]
    if only:
        candidates = [c for c in candidates if c.name in only]

    results: list[SourceResult] = []
    levels_used: list[str] = []
    stopped_early = False
    quota_saved = 0

    # Le plan est annonce AVANT la premiere requete : l'utilisateur voit
    # ce qui va etre interroge, et dans quel ordre.
    signaler(phase="plan", total=len(candidates),
             sources=[{"source": c.name, "level": c.level.name,
                       "weight": config.SOURCE_WEIGHTS.get(
                           c.name, config.DEFAULT_SOURCE_WEIGHT)}
                      for c in candidates])

    for level in (SourceLevel.LOCAL_FEED, SourceLevel.SCRAPING,
                  SourceLevel.FREE_API, SourceLevel.KEYED_API,
                  SourceLevel.QUOTA_API):
        if level > max_level:
            break

        tier = [c for c in candidates if c.level == level]
        if not tier:
            continue

        if allow_early_stop and _should_stop(results, candidates):
            stopped_early = True
            quota_saved += sum(
                1 for c in candidates
                if c.level >= level and c.level >= SourceLevel.QUOTA_API
            )
            log.info(
                "Arret anticipe avant le niveau %s pour %s : verdict deja etabli.",
                level.name, ioc.type.value,
            )
            signaler(phase="early_stop", before=level.name, saved=quota_saved)
            break

        # Les connecteurs sans cle configuree sont ecartes sans bruit :
        # ils produiraient un statut no_key qui n'apporte rien.
        runnable = [c for c in tier if c.is_configured()]
        skipped = [c for c in tier if not c.is_configured()]
        for c in skipped:
            results.append(SourceResult.no_key(c.name, c.level))
            signaler(phase="source", source=c.name, level=c.level.name,
                     status="no_key", score=0.0, ms=0)

        if not runnable:
            continue

        levels_used.append(level.name)
        signaler(phase="level", level=level.name,
                 sources=[c.name for c in runnable])

        async def _observe(connector):
            """Signale la source des QU'ELLE repond, pas a la fin du niveau."""
            debut = time.monotonic()
            try:
                resultat = await connector.fetch(ioc, gate)
            except BaseException as exc:
                signaler(phase="source", source=connector.name,
                         level=connector.level.name, status="unavailable",
                         error=type(exc).__name__,
                         ms=int((time.monotonic() - debut) * 1000))
                raise
            signaler(phase="source", source=connector.name,
                     level=connector.level.name, status=resultat.status,
                     score=round(resultat.score, 3),
                     from_cache=bool(resultat.from_cache),
                     evidence=(resultat.evidence or [""])[0][:140],
                     ms=int((time.monotonic() - debut) * 1000))
            return resultat

        gathered = await asyncio.gather(
            *(_observe(c) for c in runnable), return_exceptions=True
        )
        for connector, outcome in zip(runnable, gathered):
            if isinstance(outcome, BaseException):
                log.warning("Connecteur %s a leve %s",
                            connector.name, type(outcome).__name__)
                results.append(SourceResult.unavailable(
                    connector.name, connector.level,
                    f"{type(outcome).__name__}"))
            else:
                results.append(outcome)

        # Une famille de malware decouverte a ce niveau enrichit les
        # niveaux suivants (Malpedia s'en sert).
        _propagate_family(ioc, results)

    return CollectionReport(
        results=results, levels_used=levels_used,
        stopped_early=stopped_early, quota_saved=quota_saved,
    )


def _propagate_family(ioc: IOC, results: list[SourceResult]) -> None:
    """Transmet la famille de malware identifiee aux connecteurs suivants."""
    if ioc.companions.get("malware_family"):
        return
    for r in results:
        if r.malware_family:
            ioc.companions["malware_family"] = r.malware_family
            return


def source_inventory() -> list[dict]:
    """Inventaire des sources : utile au diagnostic et a la soutenance."""
    out = []
    for c in registry():
        out.append({
            "name": c.name,
            "level": c.level.name,
            "level_index": int(c.level),
            "weight": config.SOURCE_WEIGHTS.get(c.name, config.DEFAULT_SOURCE_WEIGHT),
            "requires_key": c.requires_key,
            "configured": c.is_configured(),
            "supports": sorted(t.value for t in c.supports),
        })
    return sorted(out, key=lambda x: (x["level_index"], x["name"]))
