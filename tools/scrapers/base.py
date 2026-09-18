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

# Prefixes internes : ils qualifient l'erreur entre _get_html et
# partial(), et n'apparaissent jamais dans un message affiche.
INJOIGNABLE = "\x00injoignable\x00"
REDESSINEE = "\x00redessinee\x00"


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
        """Recupere une page. Retourne (html, erreur) — ne leve jamais.

        L'erreur retournee est prefixee par sa NATURE, que `partial()`
        relit pour classer l'incident. Une page servie mais illisible et
        un site en panne demandent deux actions differentes.
        """
        if not await self._allowed(path):
            return None, f"{INJOIGNABLE}robots.txt de {self.domain} interdit {path}."

        res = await client.get(
            url, source=self.name, level=self.level, gate=gate,
            params=params, expect_json=False, max_wait=12.0,
            headers={
                "Accept": "text/html,application/xhtml+xml",
                "Accept-Language": "en-US,en;q=0.8",
            },
        )
        if not res.ok:
            return None, f"{INJOIGNABLE}{res.error or 'site injoignable'}"
        if not res.text:
            # Le site a repondu 200 avec un corps vide : ce n'est pas une
            # panne reseau, c'est une reponse qu'on ne sait pas lire.
            return None, f"{REDESSINEE}reponse vide malgre un HTTP 200"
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
        """La source n'a pas pu etre lue. Classe l'incident, sans drame.

        Deux natures, deux consequences :

          injoignable — site en panne, robots.txt, reseau coupe. Rien a
            faire : ca repassera tout seul.
          redessinee  — le site a REPONDU mais sa page ne ressemble plus
            a ce que ce scraper sait lire. Le connecteur est casse et le
            restera : quelqu'un doit y aller.

        Aucun score ne change : dans les deux cas la source n'a pas de
        verdict. Ce qui change, c'est qui doit agir.
        """
        if reason.startswith(INJOIGNABLE):
            nature, detail = "unreachable", reason[len(INJOIGNABLE):]
            message = f"Source injoignable : {detail}"
        else:
            nature = "layout_changed"
            detail = reason[len(REDESSINEE):] if reason.startswith(REDESSINEE) else reason
            message = (f"Page servie mais illisible ({detail}) — "
                       f"{self.domain} a vraisemblablement ete redessine, "
                       f"ce connecteur doit etre repris.")
            log.warning("%s : page non reconnue — %s. Connecteur a reprendre.",
                        self.name, detail)

        if nature == "unreachable":
            log.info("%s : injoignable — %s", self.name, detail)

        resultat = self.down(message)
        # La nature voyage avec le resultat : le tableau de bord et
        # l'autodiagnostic la lisent pour distinguer une panne passagere
        # d'un connecteur a reparer.
        resultat.data["failure_kind"] = nature
        return resultat

    @abstractmethod
    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        ...
