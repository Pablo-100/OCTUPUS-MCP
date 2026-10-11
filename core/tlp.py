"""Cloisonnement Traffic Light Protocol — REQ-S-03.

Le TLP, maintenu par le FIRST, est le standard international de
classification du partage de renseignement. Il est ici transforme en
mecanisme technique : le controle intervient AVANT l'emission, pas apres.

  CLEAR  toutes sources autorisees, rapport librement exportable
  GREEN  toutes sources autorisees, chaque requete journalisee
  AMBER  sources externes BLOQUEES — cache et feeds locaux seulement
  RED    bloque a l'entree du module reseau — zero fuite

Besoin operationnel : lorsqu'un analyste enquete sur une compromission
interne, les indicateurs extraits de son propre systeme d'information ne
doivent pas atteindre des plateformes publiques. Sans ce cloisonnement,
l'outil d'investigation devient le vecteur de fuite qu'il doit prevenir.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from config import SourceLevel

log = logging.getLogger("threat_intel.tlp")


class TLPParseError(ValueError):
    """Niveau TLP illisible. Distinct d'une ValueError quelconque pour que la
    couche d'exposition puisse repondre « niveau invalide » et non un nom de
    classe d'exception."""


class TLPLevel(str, Enum):
    CLEAR = "TLP:CLEAR"
    GREEN = "TLP:GREEN"
    AMBER = "TLP:AMBER"
    RED = "TLP:RED"

    @classmethod
    def parse(cls, raw: object) -> "TLPLevel":
        """Accepte 'amber', 'TLP:AMBER', 'tlp-amber'. Defaut : CLEAR."""
        if isinstance(raw, cls):
            return raw
        # « Non fourni » : None, ou une chaine vide. Une couche d'exposition
        # transmet parfois "" pour un champ laisse en blanc ; le traiter comme
        # un niveau inconnu supprimait en silence la narration d'une analyse
        # pourtant menee au niveau par defaut.
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            return cls.CLEAR
        token = str(raw).strip().upper().replace("TLP:", "").replace("TLP-", "")
        token = token.replace("TLP_", "").replace(" ", "")
        for level in cls:
            if level.value.split(":")[1] == token:
                return level
        if token == "WHITE":          # ancienne denomination de CLEAR
            return cls.CLEAR
        raise TLPParseError(
            f"Niveau TLP inconnu : {raw!r}. Attendu CLEAR, GREEN, AMBER ou RED."
        )

    @classmethod
    def parse_prudent(cls, raw: object) -> "TLPLevel":
        """Comme parse(), mais un niveau illisible vaut RED, jamais CLEAR.

        Dans le doute, on retient le plus restrictif : se tromper dans ce
        sens coute une analyse locale de plus, se tromper dans l'autre sens
        divulgue un indicateur.
        """
        try:
            return cls.parse(raw)
        except TLPParseError:
            return cls.RED

    @classmethod
    def strictest(cls, *levels: "TLPLevel") -> "TLPLevel":
        """Le plus restrictif de plusieurs niveaux : une classification ne se
        dilue pas."""
        return max(levels, key=lambda t: t.rank)

    @property
    def rank(self) -> int:
        return {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:RED": 3}[self.value]

    @property
    def allows_external(self) -> bool:
        """Vrai si une requete vers une source externe est permise."""
        return self.rank <= TLPLevel.GREEN.rank

    @property
    def restricted(self) -> bool:
        """Vrai si toute sortie vers un tiers est interdite (AMBER et RED).

        Une seule definition de « restreint » : elle etait ecrite en toutes
        lettres (rank >= AMBER.rank) a neuf endroits.
        """
        return not self.allows_external

    @property
    def requires_logging(self) -> bool:
        return self.rank >= TLPLevel.GREEN.rank

    @property
    def exportable(self) -> bool:
        """Vrai si le rapport peut sortir de l'organisation."""
        return self.rank <= TLPLevel.GREEN.rank


class TLPViolation(PermissionError):
    """Une sortie reseau a ete tentee pour un IOC cloisonne."""


# Niveaux d'interrogation consideres comme purement locaux.
_LOCAL_LEVELS = {SourceLevel.CACHE, SourceLevel.LOCAL_FEED}


@dataclass
class TLPGate:
    """Point de passage obligatoire entre le coeur et la couche sources.

    Chaque refus est enregistre : le rapport final doit pouvoir enumerer
    les sources qui n'ont PAS ete consultees, et pourquoi.
    """

    level: TLPLevel = TLPLevel.CLEAR
    blocked: list[dict] = field(default_factory=list)
    allowed_count: int = 0

    def permits(self, source_name: str, source_level: SourceLevel) -> bool:
        """Decide sans lever d'exception. Utilise par l'orchestrateur."""
        if source_level in _LOCAL_LEVELS:
            return True
        if self.level.allows_external:
            return True
        self._record(source_name, source_level)
        return False

    def assert_permits(self, source_name: str, source_level: SourceLevel) -> None:
        """Variante stricte : leve TLPViolation. Utilisee par le client HTTP.

        C'est la derniere barriere avant la socket : meme si un appelant
        oubliait de consulter permits(), la requete serait refusee ici.
        """
        if source_level in _LOCAL_LEVELS:
            return
        if self.level.allows_external:
            return
        self._record(source_name, source_level)
        raise TLPViolation(
            f"Requete vers {source_name} refusee : l'indicateur est classifie "
            f"{self.level.value}. Aucune sortie reseau n'est autorisee a ce niveau."
        )

    def note_allowed(self, source_name: str) -> None:
        self.allowed_count += 1
        if self.level.requires_logging:
            log.info(
                "TLP %s — requete autorisee vers %s a %s",
                self.level.value, source_name,
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
            )

    def _record(self, source_name: str, source_level: SourceLevel) -> None:
        entry = {
            "source": source_name,
            "level": source_level.name,
            "reason": f"cloisonnement {self.level.value}",
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        self.blocked.append(entry)
        log.warning(
            "TLP %s — requete BLOQUEE vers %s (%s)",
            self.level.value, source_name, source_level.name,
        )

    # -- restitution ---------------------------------------------------
    def summary(self) -> dict:
        """Resume destine au rapport : ce qui a ete consulte, ce qui non."""
        return {
            "tlp": self.level.value,
            "external_allowed": self.level.allows_external,
            "sources_queried": self.allowed_count,
            "sources_blocked": len(self.blocked),
            "blocked_detail": self.blocked,
            "restriction_notice": self._notice(),
        }

    def _notice(self) -> str | None:
        if not self.blocked:
            return None
        names = ", ".join(sorted({b["source"] for b in self.blocked}))
        return (
            f"Analyse restreinte par le cloisonnement {self.level.value}. "
            f"Sources non consultees : {names}. "
            "Le score ne porte que sur les donnees locales disponibles ; "
            "le niveau de confiance en tient compte."
        )


def classify(raw: object = None) -> TLPLevel:
    """Classification d'un IOC. Defaut CLEAR, surclassement par l'utilisateur."""
    return TLPLevel.parse(raw)


def marking_for_report(level: TLPLevel) -> str:
    """Mention portee en en-tete et en pied de chaque page de rapport."""
    guidance = {
        TLPLevel.CLEAR: "Diffusion publique sans restriction",
        TLPLevel.GREEN: "Diffusion limitee a la communaute",
        TLPLevel.AMBER: "Diffusion limitee a l'organisation",
        TLPLevel.RED: "Destinataires nommes uniquement — ne pas rediffuser",
    }
    return f"{level.value} — {guidance[level]}"
