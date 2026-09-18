"""Contrat commun a tous les connecteurs — API comme scrapers.

Ajouter une source revient a ecrire une classe qui herite de Connector et
implemente `_fetch`. Le coeur n'est pas modifie (exigence d'extensibilite).

Le cache de niveau 0 et le marquage de fraicheur sont geres ici, une fois
pour toutes : un connecteur ne s'en occupe pas et ne peut donc pas les
oublier.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone

from config import IOCType, SourceLevel
from cache.database import get_cache
from core.models import IOC, SourceResult, Status
from core.tlp import TLPGate, TLPLevel

log = logging.getLogger("threat_intel.connector")


def parse_date(raw: object) -> datetime | None:
    """Convertit les formats de date rencontres chez les sources."""
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    text = str(raw).strip()
    if not text:
        return None
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
        "%d/%m/%Y %H:%M", "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(text.replace("Z", "+0000"), fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class Connector(ABC):
    """Source de renseignement unique."""

    name: str = "unknown"
    level: SourceLevel = SourceLevel.FREE_API
    supports: set[IOCType] = set()
    requires_key: bool = False
    api_key: str | None = None
    # Un connecteur desactive n'est pas enregistre : une source toujours en
    # echec n'est pas une information, c'est du bruit dans le rapport.
    enabled: bool = True

    # -- disponibilite -------------------------------------------------
    def handles(self, ioc: IOC) -> bool:
        return ioc.type in self.supports

    def is_configured(self) -> bool:
        return not self.requires_key or bool(self.api_key)

    # -- point d'entree ------------------------------------------------
    async def fetch(self, ioc: IOC, gate: TLPGate | None = None) -> SourceResult:
        """Interroge la source, en passant d'abord par le cache.

        Ne leve jamais : une panne de source est une donnee, pas une
        erreur. Le moteur de correlation recalcule le score sur les
        sources qui ont repondu.
        """
        if not self.handles(ioc):
            return SourceResult(source=self.name, level=self.level,
                                status=Status.NOT_FOUND, score=0.0)

        if self.requires_key and not self.api_key:
            return SourceResult.no_key(self.name, self.level)

        restricted = ioc.tlp.rank >= TLPLevel.AMBER.rank
        cache = get_cache(restricted=restricted)

        # Niveau 0 : cache. Chaque requete evitee est aussi une
        # divulgation evitee.
        cached = cache.get(ioc.value, self.name)
        if cached is not None:
            payload, age = cached
            result = self._from_payload(payload)
            result.from_cache = True
            result.evidence.append(f"Cache local, age {int(age // 60)} min.")
            return result

        # Cloisonnement TLP avant toute sortie reseau (contrainte n.7)
        if gate is not None and not gate.permits(self.name, self.level):
            return SourceResult.blocked(
                self.name, self.level,
                f"Cloisonnement {gate.level.value} : source externe non consultee.",
            )

        try:
            result = await self._fetch(ioc, gate)
        except Exception as exc:  # un connecteur ne doit jamais tuer l'analyse
            log.warning("Connecteur %s en echec : %s", self.name, type(exc).__name__)
            return SourceResult.unavailable(
                self.name, self.level, f"{type(exc).__name__}: {exc}"
            )

        if result.responded:
            cache.set(ioc.value, self.name, self._to_payload(result),
                      ioc_type=ioc.type)
        cache.log_query(ioc.value, ioc.type, self.name,
                        ioc.tlp.value, result.status)
        return result

    @abstractmethod
    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        """Implementation propre a la source."""

    # -- serialisation pour le cache -----------------------------------
    def _to_payload(self, r: SourceResult) -> dict:
        return {
            "status": r.status,
            "score": r.score,
            "observed_at": r.observed_at.isoformat() if r.observed_at else None,
            "data": r.data,
            "mitre": r.mitre,
            "evidence": r.evidence,
        }

    def _from_payload(self, payload: dict) -> SourceResult:
        return SourceResult(
            source=self.name,
            level=self.level,
            status=payload.get("status", Status.NOT_FOUND),
            score=float(payload.get("score", 0.0)),
            observed_at=parse_date(payload.get("observed_at")),
            data=payload.get("data", {}) or {},
            mitre=list(payload.get("mitre", []) or []),
            evidence=list(payload.get("evidence", []) or []),
        )

    # -- aides ---------------------------------------------------------
    def ok(self, score: float, **kw) -> SourceResult:
        return SourceResult(source=self.name, level=self.level,
                            status=Status.OK, score=score, **kw)

    def clean(self, **kw) -> SourceResult:
        return SourceResult(source=self.name, level=self.level,
                            status=Status.NOT_FOUND, score=0.0, **kw)

    def down(self, error: str) -> SourceResult:
        return SourceResult.unavailable(self.name, self.level, error)
