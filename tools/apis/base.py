"""Contrat commun a tous les connecteurs — API comme scrapers.

Ajouter une source revient a ecrire une classe qui herite de Connector et
implemente `_fetch`. Le coeur n'est pas modifie (exigence d'extensibilite).

Le cache de niveau 0 et le marquage de fraicheur sont geres ici, une fois
pour toutes : un connecteur ne s'en occupe pas et ne peut donc pas les
oublier.
"""
from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from datetime import datetime, timezone

import config
from config import IOCType, SourceLevel
from cache.database import get_cache
from core.models import IOC, SourceResult, Status
from core.tlp import TLPGate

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
        # CyberCrime Tracker date ses lignes « 06-07-2019 » (jour-mois-annee).
        # Sans ce format la date etait perdue, et une ligne de 2019 etait
        # traitee comme une observation du jour.
        "%d-%m-%Y %H:%M", "%d-%m-%Y",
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


# Trois refus qui ne sont pas des pannes. Les bornes de mot evitent
# qu'un identifiant de requete ou un delai en millisecondes soit lu
# comme un code de reponse.
_REFUS_AUTORISATION = re.compile(r"\b(401|403)\b")
_QUOTA_EPUISE = re.compile(r"\b429\b")
# Refus emis par notre PROPRE ordonnanceur (core/rate_limiter.py)
# quand le creneau d'une source depasse le budget de l'analyse. Ce
# ne sont pas les mots du fournisseur mais les notres, donc les
# reconnaitre au texte n'est pas fragile — et un test verifie que
# les messages reellement produits sont bien reconnus.
_DEBIT_ORDONNANCE = re.compile(
    r"Quota journalier epuise|Debit sature|Intervalle minimal non tenable")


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

        cache = get_cache(restricted=ioc.tlp.restricted)

        # Un feed local se lit en memoire, sans reseau : le passer par le cache
        # SQL (chiffre) coutait une ecriture par indicateur pour gagner moins
        # que ce que la lecture elle-meme coute — tout en faisant survivre un
        # « absent du feed » jusqu'a 30 jours apres le telechargement d'un feed
        # qui, lui, contenait desormais l'indicateur. Pas de cache, et pas de
        # journal d'audit non plus : une lecture locale n'est pas une requete
        # sortante (REQ-NF-04).
        local = self.level == SourceLevel.LOCAL_FEED

        # Niveau 0 : cache. Chaque requete evitee est aussi une
        # divulgation evitee.
        if not local:
            cached = cache.get(ioc.value, self.name, level=self.level.name)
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

        if not local and result.responded:
            cache.set(ioc.value, self.name, self._to_payload(result),
                      ioc_type=ioc.type, level=self.level.name,
                      ttl=self.cache_ttl(ioc, result))
        if not local:
            cache.log_query(ioc.value, ioc.type, self.name,
                            ioc.tlp.value, result.status)
        return result

    def cache_ttl(self, ioc: IOC, result: SourceResult) -> int:
        """Duree de memorisation d'un verdict, en secondes.

        Un « inconnu de nos bases » expire bien avant une accusation : un
        echantillon frais est presque toujours inconnu pendant quelques
        heures, puis detecte. Voir config.NEGATIVE_CACHE_TTL_SECONDS.
        """
        if result.status == Status.NOT_FOUND:
            return config.NEGATIVE_CACHE_TTL_SECONDS.get(
                ioc.type, config.DEFAULT_NEGATIVE_CACHE_TTL)
        return ioc.cache_ttl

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

    def down(self, error: str, *, kind: str | None = None) -> SourceResult:
        """Declare la source indisponible, en nommant la nature de l'echec.

        Trois incidents tombaient jusqu'ici dans le meme mot :

          injoignable     — panne ou coupure reseau. Cela repassera seul.
          refus d'acces   — la plateforme exige desormais une cle. Rien ne
            repassera sans intervention de l'exploitant.
          quota epuise    — la cle est bonne, le forfait est consomme. Ce
            sera de nouveau disponible a la prochaine periode.

        Aucune de ces natures ne change un score : la source n'a pas de
        verdict, donc elle ne pese pas. Ce qui change, c'est qui doit agir
        et quand. Les connecteurs qui savent deja a quoi ils ont affaire
        le declarent par `kind` ; pour les autres, le code de reponse est
        relu dans le message.
        """
        resultat = SourceResult.unavailable(self.name, self.level, error)
        nature = kind
        if nature is None:
            texte = error or ""
            if _REFUS_AUTORISATION.search(texte):
                nature = "auth_required"
            elif _QUOTA_EPUISE.search(texte) or _DEBIT_ORDONNANCE.search(texte):
                nature = "quota_exceeded"
        if nature:
            resultat.data["failure_kind"] = nature
        return resultat


class AbuseChConnector(Connector):
    """Les trois API abuse.ch partagent une cle gratuite (auth.abuse.ch).

    Sans elle chaque appel repondait HTTP 401 : le connecteur se declare
    « sans cle » SANS emettre de requete, et l'inventaire cesse d'annoncer
    « pret » une source qui ne peut pas repondre.
    """

    requires_key = True

    def __init__(self) -> None:
        self.api_key = config.API_KEYS.abusech

    @property
    def auth_headers(self) -> dict[str, str]:
        return {"Auth-Key": self.api_key or ""}
