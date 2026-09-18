"""OpenPhish — flux public d'URLs d'hameconnage. Niveau 3, sans cle.

Particularite : OpenPhish ne propose pas de point d'interrogation par
indicateur dans son offre gratuite. Il publie un flux complet, rafraichi
environ toutes les heures, a l'adresse openphish.com/feed.txt.

On telecharge donc le flux une fois, on le garde en memoire, et chaque
indicateur est teste par appartenance. Consequences, toutes bonnes :

  * une seule requete reseau pour un lot entier — c'est exactement la
    logique de l'entonnoir : eviter une requete, c'est eviter une
    divulgation ;
  * OpenPhish n'apprend jamais quelle URL nous interesse, puisqu'on ne
    lui demande rien de precis ;
  * hors ligne, le dernier flux telecharge reste exploitable.

Le flux est volontairement borne en taille : un fichier anormalement gros
serait un incident, pas une aubaine.

Source specialisee : elle ne connait que l'hameconnage. Son silence ne
vaut donc pas innocence — c'est le role de config.NARROW_COVERAGE_SOURCES
de reduire le poids de ce silence au denominateur du score.
"""
from __future__ import annotations

import config

import logging
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.tlp import TLPGate
from tools.apis.base import Connector

log = logging.getLogger("threat_intel.openphish")

FLUX = "https://openphish.com/feed.txt"

# Le flux gratuit tourne autour de quelques milliers de lignes. Au-dela
# de cette borne on refuse de charger : ce n'est plus le flux attendu.
MAX_LIGNES = 200_000
MAX_OCTETS = 12 * 1024 * 1024

# Duree de vie du flux en memoire. OpenPhish publie environ toutes les
# heures ; retelecharger plus souvent n'apporterait rien.
TTL_FLUX_S = 3600


class _FluxOpenPhish:
    """Flux telecharge une fois, partage par toutes les analyses."""

    def __init__(self) -> None:
        self.urls: set[str] = set()
        self.hotes: set[str] = set()
        self.charge_a: float = 0.0
        self.erreur: str | None = None

    @property
    def frais(self) -> bool:
        return bool(self.urls) and (time.time() - self.charge_a) < TTL_FLUX_S

    def _indexer(self, texte: str) -> None:
        urls: set[str] = set()
        hotes: set[str] = set()
        for i, ligne in enumerate(texte.splitlines()):
            if i >= MAX_LIGNES:
                log.warning("Flux OpenPhish tronque a %d lignes.", MAX_LIGNES)
                break
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            urls.add(ligne.rstrip("/"))
            hote = urlparse(ligne).hostname
            if hote:
                hotes.add(hote.lower().lstrip("."))
        self.urls, self.hotes = urls, hotes
        self.charge_a = time.time()
        self.erreur = None

    async def assurer(self, source: str, niveau: SourceLevel,
                      gate: TLPGate | None) -> str | None:
        """Telecharge le flux si besoin. Retourne un message d'erreur."""
        if self.frais:
            return None

        res = await client.get(FLUX, source=source, level=niveau, gate=gate,
                               expect_json=False, max_wait=20.0)
        if not res.ok:
            self.erreur = res.error or "OpenPhish injoignable."
            return self.erreur
        if not res.text:
            self.erreur = "OpenPhish : flux vide."
            return self.erreur
        if len(res.text) > MAX_OCTETS:
            self.erreur = "OpenPhish : flux anormalement volumineux, ignore."
            return self.erreur

        self._indexer(res.text)
        log.info("Flux OpenPhish charge : %d URLs, %d hotes.",
                 len(self.urls), len(self.hotes))
        return None


_FLUX = _FluxOpenPhish()


class OpenPhishConnector(Connector):
    """Appartenance au flux public OpenPhish."""

    name = "openphish"
    level = SourceLevel.FREE_API
    supports = {IOCType.URL, IOCType.DOMAIN}
    weight = 10
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=5.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        erreur = await _FLUX.assurer(self.name, self.level, gate)
        if erreur:
            return self.down(erreur)

        age_min = int((time.time() - _FLUX.charge_a) // 60)
        # Le flux etait deja date en interne, sans que cette date remonte
        # au moteur de score : une correspondance dans un flux vieux de
        # cinquante minutes etait traitee comme observee a l'instant.
        vu_le = datetime.fromtimestamp(_FLUX.charge_a, tz=timezone.utc)
        commun = {
            "feed_urls": len(_FLUX.urls),
            "feed_hosts": len(_FLUX.hotes),
            "feed_age_minutes": age_min,
        }

        if ioc.type == IOCType.URL:
            if ioc.value.rstrip("/") in _FLUX.urls:
                return self.ok(
                    observed_at=vu_le,
                    score=0.9,
                    data=dict(commun, listing="url"),
                    mitre=["T1566.002"],   # Phishing : Spearphishing Link
                    evidence=["OpenPhish : URL presente dans le flux "
                              "d'hameconnage actif."],
                )
            # Une URL absente dont l'hote est connu merite d'etre signalee,
            # sans etre traitee comme une confirmation : c'est un autre
            # chemin sur un domaine deja compromis.
            hote = (urlparse(ioc.value).hostname or "").lower()
            if hote and hote in _FLUX.hotes:
                return self.ok(
                    observed_at=vu_le,
                    score=0.5,
                    data=dict(commun, listing="host"),
                    mitre=["T1566.002"],
                    evidence=[f"OpenPhish : l'hote {hote} heberge d'autres "
                              f"pages d'hameconnage actives."],
                )
        elif ioc.value.lower() in _FLUX.hotes:
            return self.ok(
                observed_at=vu_le,
                score=0.75,
                data=dict(commun, listing="host"),
                mitre=["T1566.002"],
                evidence=["OpenPhish : domaine present dans le flux "
                          "d'hameconnage actif."],
            )

        return self.clean(
            observed_at=vu_le,
            data=commun,
            evidence=[f"OpenPhish : absent du flux ({len(_FLUX.urls)} URLs, "
                      f"rafraichi il y a {age_min} min)."],
        )
