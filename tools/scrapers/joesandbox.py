"""Joe Sandbox Cloud Basic — rapports publics. Niveau 2.

Les analyses lancees sur l'offre Basic sont publiques et consultables par
empreinte. Joe Sandbox publie un score de detonation sur 100 et, le plus
souvent, une famille nommee.

REQ-S-01 — aucune soumission
----------------------------
Ce module ne fait que CHERCHER un rapport deja public. Joe Sandbox
propose un point d'envoi de fichiers ; il n'est jamais appele, et aucune
fonction d'envoi n'existe ici.

Regle de scraping n.6 — lecture partielle
-----------------------------------------
La page de recherche est un rendu HTML classique, plus stable que les
interfaces riches, mais elle peut changer. En cas de doute sur ce qui est
lu, ce connecteur renvoie « lecture partielle » plutot qu'un verdict
fragile : une source muette est honnete, une source qui invente ne l'est
pas.
"""
from __future__ import annotations

import config

import re

from config import IOCType
from core.models import IOC, SourceResult
from core.tlp import TLPGate
from tools.scrapers.base import ScraperConnector

_RECHERCHE = "https://www.joesandbox.com/search"

# Le score Joe Sandbox est sur 100. Les seuils reprennent ceux publies
# par l'editeur dans sa propre legende.
_SEUIL_MALVEILLANT = 60
_SEUIL_SUSPECT = 30

_RE_SCORE = re.compile(r"\b(\d{1,3})\s*/\s*100\b")
_RE_FAMILLE = re.compile(
    r"\b(emotet|qakbot|qbot|agenttesla|formbook|redline|remcos|njrat|"
    r"asyncrat|lokibot|raccoon|vidar|smokeloader|trickbot|dridex|"
    r"cobaltstrike|cobalt strike|amadey|stealc|lumma|ursnif|icedid)\b",
    re.IGNORECASE)


class JoeSandboxConnector(ScraperConnector):
    # Desactive : la recherche publique repond HTTP 403 (compte exige).
    # Voir tools/scrapers/anyrun.py pour le raisonnement. Se reactive d'une
    # ligne si la plateforme rouvre l'acces anonyme.
    enabled = False

    name = "joesandbox"
    domain = "www.joesandbox.com"
    supports = {IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256}
    weight = 8
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        html, erreur = await self._get_html(
            _RECHERCHE, "/search", gate, params={"q": ioc.value})
        if erreur:
            return self.partial(erreur)

        try:
            soup = self._soup(html)
            for balise in soup(["script", "style", "noscript"]):
                balise.decompose()
            texte = soup.get_text(" ", strip=True)
        except Exception as exc:
            return self.partial(f"analyse HTML impossible ({type(exc).__name__})")

        minuscule = texte.lower()
        if ("no results" in minuscule or "no analysis" in minuscule
                or "0 results" in minuscule):
            return self.clean(
                evidence=["Joe Sandbox : aucun rapport public pour cette empreinte."])

        # L'empreinte cherchee doit apparaitre dans la page : sinon nous
        # lisons une page generique, pas un resultat.
        if ioc.value.lower() not in minuscule:
            return self.clean(
                evidence=["Joe Sandbox : aucun rapport public pour cette empreinte."])

        trouve = _RE_SCORE.search(texte)
        if not trouve:
            return self.partial("score de detonation introuvable dans la page")

        try:
            brut = int(trouve.group(1))
        except ValueError:
            return self.partial("score de detonation illisible")
        if not 0 <= brut <= 100:
            return self.partial("score de detonation hors bornes")

        famille_trouvee = _RE_FAMILLE.search(texte)
        famille = famille_trouvee.group(1).lower() if famille_trouvee else None

        if brut >= _SEUIL_MALVEILLANT:
            libelle = "malveillant"
        elif brut >= _SEUIL_SUSPECT:
            libelle = "suspect"
        else:
            libelle = "aucune menace detectee"

        if brut < _SEUIL_SUSPECT and not famille:
            return self.clean(
                data={"threat_score": brut, "verdict": libelle},
                evidence=[f"Joe Sandbox : rapport public present, score "
                          f"{brut}/100 — {libelle}."],
            )

        score = brut / 100.0
        if famille:
            score = max(score, 0.85)

        preuve = f"Joe Sandbox : score de detonation {brut}/100 — {libelle}"
        if famille:
            preuve += f", famille {famille}"
        preuve += "."

        return self.ok(
            score=score,
            observed_at=self._date_de_page(texte),
            data={
                "threat_score": brut,
                "verdict": libelle,
                "malware_family": famille,
                "report_url": f"{_RECHERCHE}?q={ioc.value}",
            },
            # Aucune TTP n'est deduite ici. La famille, quand elle est
            # nommee par la plateforme, est transmise a tools/mitre.py qui
            # lira les techniques dans le bundle STIX local en citant sa
            # source (mapping de niveau 2).
            evidence=[preuve],
        )
