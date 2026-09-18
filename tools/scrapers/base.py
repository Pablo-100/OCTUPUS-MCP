"""Socle commun aux scrapers — niveau 2.

Les regles de scraping du cahier des charges sont appliquees ici, une
seule fois, pour que chaque scraper les respecte sans avoir a y penser :

  1. robots.txt verifie avant tout acces ;
  2. User-Agent identifiant le projet et un contact ;
  3. delai minimal de 2 a 3 s entre deux requetes sur un meme domaine
     (porte par core/rate_limiter.py, via config.RATE_LIMITS) ;
  4. jamais deux requetes simultanees sur le meme domaine — garanti par le
     verrou par source du rate limiter ;
  5. cache de 24 h minimum sur tout resultat scrape ;
  6. si la structure HTML change, resultat PARTIEL et non exception fatale.

La regle 6 merite une explication. Un scraper depend de la mise en page
d'un site tiers, qui peut changer sans preavis. Un scraper casse ne doit
jamais interrompre une analyse : il retourne « indisponible », et le
moteur recalcule le score sur les sources qui ont repondu. C'est la
difference entre une demonstration qui deraille et une demonstration qui
signale proprement une source manquante.
"""
from __future__ import annotations

import logging
import re
from abc import abstractmethod

import config
from config import SourceLevel
from core.http_client import check_robots, client
from core.models import IOC, SourceResult
from core.tlp import TLPGate
from tools.apis.base import Connector

log = logging.getLogger("threat_intel.scraper")

_ROBOTS_CACHE: dict[str, bool] = {}


class ScraperConnector(Connector):
    """Source consultee par analyse de page, faute d'API officielle."""

    level = SourceLevel.SCRAPING
    domain: str = ""
    respect_robots: bool = True

    async def _allowed(self, path: str) -> bool:
        if not self.respect_robots or not self.domain:
            return True
        key = f"{self.domain}{path}"
        if key not in _ROBOTS_CACHE:
            _ROBOTS_CACHE[key] = await check_robots(self.domain, path)
        return _ROBOTS_CACHE[key]

    async def _get_html(self, url: str, path: str, gate: TLPGate | None,
                        *, params=None) -> tuple[str | None, str | None]:
        """Recupere une page. Retourne (html, erreur) — ne leve jamais."""
        if not await self._allowed(path):
            return None, f"robots.txt de {self.domain} interdit {path}."

        res = await client.get(
            url, source=self.name, level=self.level, gate=gate,
            params=params, expect_json=False, max_wait=12.0,
            headers={
                "Accept": "text/html,application/xhtml+xml",
                "Accept-Language": "en-US,en;q=0.8",
            },
        )
        if not res.ok:
            return None, res.error or f"{self.name} injoignable."
        if not res.text:
            return None, f"{self.name} : reponse vide."
        return res.text, None

    @staticmethod
    def _soup(html: str):
        """Analyse le HTML. lxml si disponible, sinon l'analyseur integre."""
        from bs4 import BeautifulSoup
        try:
            return BeautifulSoup(html, "lxml")
        except Exception:
            return BeautifulSoup(html, "html.parser")

    @staticmethod
    def _ratio(text: str, patterns: list[str]) -> tuple[int, int] | None:
        """Extrait un rapport « n / m » (detections sur moteurs testes)."""
        for pat in patterns:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                try:
                    return int(m.group(1)), int(m.group(2))
                except (ValueError, IndexError):
                    continue
        return None

    def partial(self, reason: str) -> SourceResult:
        """Resultat partiel : la source n'a pas pu etre lue, sans drame."""
        log.info("%s : lecture partielle — %s", self.name, reason)
        return self.down(f"Lecture partielle : {reason}")

    @abstractmethod
    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        ...
