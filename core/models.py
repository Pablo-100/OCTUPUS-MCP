"""Structures de donnees partagees par tout le projet.

Un seul contrat entre les connecteurs et le moteur de correlation :
tout connecteur, API ou scraper, retourne un SourceResult. C'est ce qui
permet d'ajouter une source sans toucher au coeur.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import config
from config import IOCType, SourceLevel
from core.tlp import TLPLevel


@dataclass(frozen=True)
class IOC:
    """Un indicateur valide, pret a etre investigue."""
    value: str
    type: IOCType
    tlp: TLPLevel = TLPLevel.CLEAR
    # Empreintes annexes quand l'IOC provient d'un fichier
    companions: dict[str, str] = field(default_factory=dict)

    @property
    def half_life_days(self) -> int:
        return config.FRESHNESS_HALF_LIFE_DAYS.get(
            self.type, config.DEFAULT_HALF_LIFE_DAYS
        )

    @property
    def cache_ttl(self) -> int:
        return config.CACHE_TTL_SECONDS.get(self.type, config.DEFAULT_CACHE_TTL)

    def __str__(self) -> str:
        return f"{self.value} ({self.type.value})"


class Status:
    OK = "ok"                  # la source a repondu et connait l'IOC
    NOT_FOUND = "not_found"    # la source a repondu, l'IOC lui est inconnu
    UNAVAILABLE = "unavailable"  # panne, delai, quota
    BLOCKED = "blocked"        # refuse par le cloisonnement TLP
    NO_KEY = "no_key"          # cle API absente


# Valeurs que les sources emploient pour dire « famille inconnue ».
_FAMILLES_VIDES = {"", "non attribuee", "inconnu", "inconnue", "unknown"}


@dataclass
class SourceResult:
    """Verdict d'une source unique.

    `score` est le s_i de la formule : un reel dans [0, 1] ou 0 signifie
    « aucun signalement » et 1 « malveillance confirmee ». Il ne doit
    jamais etre produit par un modele de langage.
    """
    source: str
    level: SourceLevel
    status: str = Status.UNAVAILABLE
    score: float = 0.0
    observed_at: datetime | None = None
    data: dict[str, Any] = field(default_factory=dict)
    mitre: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    error: str | None = None
    from_cache: bool = False

    def __post_init__(self) -> None:
        self.score = max(0.0, min(1.0, float(self.score)))
        if self.observed_at is not None and self.observed_at.tzinfo is None:
            self.observed_at = self.observed_at.replace(tzinfo=timezone.utc)

    @property
    def weight(self) -> int:
        return config.SOURCE_WEIGHTS.get(self.source, config.DEFAULT_SOURCE_WEIGHT)

    @property
    def responded(self) -> bool:
        """Vrai si la source a fourni une information exploitable.

        Un « inconnu de nos bases » EST une reponse : c'est un indice de
        benignite qui doit peser dans le denominateur. Seules les pannes,
        les quotas epuises et les refus TLP sont exclus du calcul.
        """
        return self.status in (Status.OK, Status.NOT_FOUND)

    @property
    def malicious(self) -> bool:
        return self.status == Status.OK and self.score >= 0.5

    @property
    def narrow_miss(self) -> bool:
        """Silence d'une source a couverture etroite (Feodo, Spamhaus...).

        « Absent de ma liste » ne prouve pas la benignite : cela veut dire
        que l'indicateur ne releve pas de la specialite de la source. Cette
        regle commande a la fois le poids du silence (score), la couverture
        et la concordance (confiance) — elle n'a qu'une definition.
        """
        return (self.status == Status.NOT_FOUND
                and self.source in config.NARROW_COVERAGE_SOURCES)

    @property
    def effective_weight(self) -> float:
        """Poids reellement applique, apres abattement du silence etroit."""
        return float(self.weight) * (
            config.NARROW_MISS_WEIGHT_FACTOR if self.narrow_miss else 1.0)

    @property
    def malware_family(self) -> str | None:
        """Famille de malware designee par la source, sans les valeurs vides."""
        brut = self.data.get("malware_family") or self.data.get("signature")
        texte = str(brut).strip() if brut else ""
        return texte if texte.lower() not in _FAMILLES_VIDES else None

    # -- fabriques ----------------------------------------------------
    @classmethod
    def unavailable(cls, source: str, level: SourceLevel, error: str) -> "SourceResult":
        return cls(source=source, level=level, status=Status.UNAVAILABLE,
                   error=config.redact(error))

    @classmethod
    def blocked(cls, source: str, level: SourceLevel, reason: str) -> "SourceResult":
        return cls(source=source, level=level, status=Status.BLOCKED, error=reason)

    @classmethod
    def no_key(cls, source: str, level: SourceLevel) -> "SourceResult":
        return cls(source=source, level=level, status=Status.NO_KEY,
                   error=f"Cle API absente pour {source} (voir .env.example).")

    @classmethod
    def clean(cls, source: str, level: SourceLevel, **kw) -> "SourceResult":
        return cls(source=source, level=level, status=Status.NOT_FOUND, score=0.0, **kw)

    def to_dict(self) -> dict:
        """Forme serialisable, utilisee dans les rapports (REQ-S-08)."""
        return {
            "source": self.source,
            "level": self.level.name,
            "status": self.status,
            "normalized": round(self.score, 4),
            "weight": self.weight,
            "observed_at": self.observed_at.isoformat() if self.observed_at else None,
            "from_cache": self.from_cache,
            "mitre": list(self.mitre),
            "evidence": list(self.evidence)[:5],
            "error": self.error,
            "data": self.data,
        }


@dataclass
class Analysis:
    """Resultat complet d'une analyse d'IOC."""
    ioc: IOC
    score: float = 0.0
    confidence: float = 0.0
    band: str = "inconnu"
    recommended_action: str = ""
    results: list[SourceResult] = field(default_factory=list)
    mitre_techniques: list[dict] = field(default_factory=list)
    adjustments: list[dict] = field(default_factory=list)
    tlp_summary: dict = field(default_factory=dict)
    # Part du poids repondant qui date reellement ses observations, et
    # liste de celles qui ne le font pas. Sans ces deux champs, la
    # baisse de confiance serait inexplicable pour le lecteur.
    temporal_coverage: float = 1.0
    undated_sources: list = field(default_factory=list)
    degraded: bool = False
    degraded_notice: str | None = None
    narrative: str | None = None
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    duration_s: float = 0.0
    # Decomposition du calcul (REQ-S-08) et trace de la collecte. Champs
    # declares plutot que glisses dans __dict__ : un attribut qui n'existe
    # pas dans la classe echappe a toute verification de type, et un
    # renommage casse sans bruit. Le nom commence par « _ » : ce sont des
    # donnees d'audit, pas des champs de l'API publique (to_dict() ne les
    # expose pas).
    _computation: dict = field(default_factory=dict, repr=False)
    _collection: dict = field(default_factory=dict, repr=False)

    @property
    def responding(self) -> list[SourceResult]:
        return [r for r in self.results if r.responded]

    def to_dict(self) -> dict:
        return {
            "ioc": self.ioc.value,
            "ioc_type": self.ioc.type.value,
            "tlp": self.ioc.tlp.value,
            "score": round(self.score, 1),
            "confidence": round(self.confidence, 3),
            "band": self.band,
            "recommended_action": self.recommended_action,
            "sources": [r.to_dict() for r in self.results],
            "sources_responding": len(self.responding),
            "sources_total": len(self.results),
            "mitre_techniques": self.mitre_techniques,
            "adjustments": self.adjustments,
            "tlp_summary": self.tlp_summary,
            "degraded": self.degraded,
            "degraded_notice": self.degraded_notice,
            "narrative": self.narrative,
            "analyzed_at": self.started_at.isoformat(timespec="seconds"),
            "duration_s": round(self.duration_s, 2),
        }
