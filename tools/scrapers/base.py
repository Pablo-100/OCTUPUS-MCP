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
from core.models import IOC, SourceResult, Status
from core.tlp import TLPGate
from tools.apis.base import Connector

log = logging.getLogger("threat_intel.scraper")

# Prefixes internes : ils qualifient l'erreur entre _get_html et
# partial(), et n'apparaissent jamais dans un message affiche.
INJOIGNABLE = "\x00injoignable\x00"
REDESSINEE = "\x00redessinee\x00"


class ScraperConnector(Connector):
    """Source consultee par analyse de page, faute d'API officielle."""

    level = SourceLevel.SCRAPING
    domain: str = ""
    respect_robots: bool = True

    def cache_ttl(self, ioc: IOC, result: SourceResult) -> int:
        """Regle de scraping n.5 : un resultat POSITIF lu sur une page est
        garde 24 h au moins. La regle existait dans config (SCRAPE_CACHE_TTL)
        sans que rien ne l'applique : un resultat de scraping sur une adresse
        n'etait memorise que 6 h.

        Un resultat NEGATIF suit en revanche la duree courte des « inconnus »
        (config.NEGATIVE_CACHE_TTL_SECONDS) : un echantillon frais est inconnu
        des pages de bac a sable pendant quelques heures, puis analyse. Le
        garder 24 h le ferait passer pour sain pendant une journee. La
        politesse envers le site reste assuree par le debit (2 a 3 s) et
        par robots.txt, pas par ce cache."""
        base = super().cache_ttl(ioc, result)
        if result.status == Status.NOT_FOUND:
            return base
        return max(base, config.SCRAPE_CACHE_TTL)

    async def _allowed(self, path: str, gate: TLPGate | None = None) -> bool:
        # check_robots memorise le fichier par domaine (24 h) : pas de second
        # cache ici, qui ne tiendrait aucun compte de l'expiration.
        if not self.respect_robots or not self.domain:
            return True
        return await check_robots(self.domain, path, gate)

    async def _get_html(self, url: str, path: str, gate: TLPGate | None,
                        *, params=None) -> tuple[str | None, str | None]:
        """Recupere une page. Retourne (html, erreur) — ne leve jamais.

        L'erreur retournee est prefixee par sa NATURE, que `partial()`
        relit pour classer l'incident. Une page servie mais illisible et
        un site en panne demandent deux actions differentes.
        """
        if not await self._allowed(path, gate):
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
            detail = res.error or "site injoignable"
            # Le code chiffre est ce qui distingue un refus d'acces
            # d'une panne ; il ne doit pas dependre du libelle que
            # le site a bien voulu renvoyer.
            if res.status and str(res.status) not in detail:
                detail = f"HTTP {res.status} — {detail}"
            return None, f"{INJOIGNABLE}{detail}"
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

    # Les pages publiques de bac a sable portent le plus souvent une date
    # d'analyse. Elle n'est ni garantie ni normalisee : on la lit quand
    # elle est la, et on laisse la source non datee sinon — le niveau 3
    # du traitement de la fraicheur s'en charge.
    _RE_DATE = re.compile(
        r"(20\d{2}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?))?")

    @classmethod
    def _date_de_page(cls, texte: str):
        """Date d'analyse lue dans la page, ou None.

        La PLUS RECENTE est retenue : une page de rapport cite souvent
        plusieurs dates (soumission, analyse, mise a jour de la base), et
        c'est la derniere observation qui compte pour la fraicheur.
        """
        from tools.apis.base import parse_date
        candidates = []
        for m in cls._RE_DATE.finditer(texte[:20000]):
            brut = m.group(1) + ("T" + m.group(2) if m.group(2) else "")
            d = parse_date(brut)
            if d is not None:
                candidates.append(d)
        if not candidates:
            return None
        from datetime import datetime, timezone
        maintenant = datetime.now(timezone.utc)
        # Une date future est une erreur de lecture, pas une observation.
        passees = [d for d in candidates if d <= maintenant]
        return max(passees) if passees else None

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
            # Un refus d'autorisation se distingue d'une panne : il ne se
            # resoudra pas tout seul, il demande une cle.
            if re.search(r"\b(401|403)\b", detail):
                nature = "auth_required"
                message = (f"Acces refuse ({detail}) — {self.domain} exige "
                           f"desormais une autorisation ; la source reste "
                           f"exclue du calcul tant qu'elle n'est pas fournie.")
            elif re.search(r"\b429\b", detail):
                # La cle est bonne et le code aussi : c'est la cadence
                # qui a ete refusee. Cela redeviendra disponible seul.
                nature = "quota_exceeded"
                message = (f"Cadence refusee ({detail}) — {self.domain} a "
                           f"momentanement ferme l'acces ; la source "
                           f"redeviendra disponible d'elle-meme.")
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

        # La nature voyage avec le resultat : le tableau de bord et
        # l'autodiagnostic la lisent pour distinguer une panne passagere
        # d'un connecteur a reparer. Elle est declaree ici plutot que
        # relue dans le message : le scraper sait deja ce qu'il a vu.
        return self.down(message, kind=nature)

    @abstractmethod
    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        ...
