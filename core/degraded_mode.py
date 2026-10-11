"""Mode degrade — fonctionnement sans reseau, signale sans ambiguite.

Choix de conception : la solution n'utilise PAS de donnees simulees en
exploitation. Presenter des donnees fictives avec l'apparence de donnees
reelles ferait courir le risque qu'un analyste fonde une decision sur un
verdict fabrique — dans un outil de securite, c'est un incident.

Le mode degrade s'appuie donc exclusivement sur des donnees REELLES mais
potentiellement obsoletes :
  * le cache chiffre, meme au-dela de son TTL, avec l'age affiche ;
  * les feeds publics telecharges lors de la derniere synchronisation.

Les simulations restent cantonnees a la suite de tests.
"""
from __future__ import annotations

import asyncio
import logging
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone

from core.models import Analysis, SourceResult, Status

log = logging.getLogger("threat_intel.degraded")

_PROBE_HOSTS = [("1.1.1.1", 443), ("8.8.8.8", 443)]
_PROBE_TIMEOUT = 2.0

_BANNER = "MODE DEGRADE — DONNEES POTENTIELLEMENT OBSOLETES"


@dataclass
class ConnectivityState:
    online: bool
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


_last_state: ConnectivityState | None = None


async def check_connectivity(force: bool = False) -> bool:
    """Teste la sortie reseau sur deux resolveurs publics.

    Le resultat est memorise trente secondes : inutile de sonder le reseau
    a chaque source d'un lot de cinq cents indicateurs.
    """
    global _last_state
    now = datetime.now(timezone.utc)
    if (not force and _last_state is not None
            and (now - _last_state.checked_at).total_seconds() < 30):
        return _last_state.online

    async def _probe(host: str, port: int) -> bool:
        try:
            fut = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(fut, timeout=_PROBE_TIMEOUT)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except (OSError, asyncio.TimeoutError, socket.gaierror):
            return False

    outcomes = await asyncio.gather(*(_probe(h, p) for h, p in _PROBE_HOSTS))
    online = any(outcomes)
    _last_state = ConnectivityState(online=online, checked_at=now)
    if not online:
        log.warning("Aucune sortie reseau detectee — bascule en mode degrade.")
    return online


def is_degraded(results: list[SourceResult], *, online: bool | None = True) -> bool:
    """Vrai si l'analyse ne repose pas sur des donnees fiables et actuelles.

    Servir une entree de cache encore valide n'est PAS un mode degrade :
    c'est le fonctionnement nominal du niveau 0, et c'est meme la mesure
    qui evite de redivulguer un interet pour l'indicateur. Le mode degrade
    correspond a deux situations seulement :

      * aucune source n'a repondu — il n'y a pas de verdict ;
      * la sortie reseau est indisponible — les feeds locaux et le cache
        peuvent alors etre perimes sans qu'on puisse le verifier.
    """
    if online is False:          # None = non sonde (TLP restreint) : sans objet
        return True
    return not any(r.responded for r in results)


def build_notice(results: list[SourceResult], *, online: bool | None) -> str:
    """Bandeau non dissimulable accompagnant tout resultat degrade."""
    from tools.feeds import feed_status

    offline_sources = sorted({
        r.source for r in results
        if r.status in (Status.UNAVAILABLE, Status.NO_KEY)
    })

    lines = [_BANNER]
    if online is False:
        lines.append("  Aucune connectivite reseau detectee.")
    if offline_sources:
        lines.append("  Sources non consultees : " + ", ".join(offline_sources) + ".")

    cached = [r for r in results if r.from_cache]
    if cached:
        lines.append(f"  {len(cached)} verdict(s) proviennent du cache local.")

    for name, info in feed_status().items():
        if info["available"] and info["age_days"] is not None:
            state = " (perime)" if info["stale"] else ""
            lines.append(f"  Feed {name} : {info['age_days']:.1f} jour(s){state}.")
        elif not info["available"]:
            lines.append(f"  Feed {name} : absent — lancer scripts/bootstrap.py.")

    lines.append(
        "  Ce verdict NE DOIT PAS fonder une decision de blocage sans revalidation."
    )
    return "\n".join(lines)


def apply(analysis: Analysis, *, online: bool | None) -> Analysis:
    """Marque une analyse comme degradee et y attache son bandeau."""
    if not is_degraded(analysis.results, online=online):
        return analysis
    analysis.degraded = True
    analysis.degraded_notice = build_notice(analysis.results, online=online)

    # La confiance ne peut pas rester elevee sur des donnees obsoletes.
    analysis.confidence = round(analysis.confidence * 0.6, 4)
    return analysis
