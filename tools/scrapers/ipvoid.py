"""IPVoid — agregateur de listes noires d'adresses IP. Niveau 2.

IPVoid teste une adresse contre plusieurs dizaines de listes noires et
publie un rapport « X / Y detections ». C'est ce rapport qui est lu.

Le score est le rapport detections / moteurs testes, borne : une seule
liste noire sur quarante ne suffit pas a condamner une adresse, mais dix
sur quarante constituent un signal serieux.
"""
from __future__ import annotations

import config

from config import IOCType
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.scrapers.base import ScraperConnector

_URL = "https://www.ipvoid.com/ip-blacklist-check/"

_RATIO_PATTERNS = [
    r"(\d+)\s*/\s*(\d+)\s*(?:detections?|blacklists?)",
    r"Detections?\s*Counts?\s*</td>\s*<td[^>]*>\s*(\d+)\s*/\s*(\d+)",
    r"blacklist[^0-9]{0,40}(\d+)\s*/\s*(\d+)",
]


class IPVoidConnector(ScraperConnector):
    # Bloque par le fournisseur — desactive par defaut.
    #
    # IPVoid exige desormais un jeton de formulaire : une requete directe renvoie la page de saisie, jamais un resultat.
    #
    # Le connecteur est conserve : il documente la tentative et se
    # reactive d'une ligne si la politique change. Mais le laisser actif
    # produirait une source systematiquement en echec, ce qui pollue le
    # rapport sans rien apporter. Les listes noires qu'il agregeait sont
    # desormais interrogees directement par DNS — voir tools/apis/dnsbl.py.
    enabled = False

    name = "ipvoid"
    domain = "www.ipvoid.com"
    supports = {IOCType.IP}
    weight = 8
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        html, err = await self._get_html(
            _URL, "/ip-blacklist-check/", gate, params={"ip": ioc.value}
        )
        if err:
            return self.partial(err)

        ratio = self._ratio(html, _RATIO_PATTERNS)
        if ratio is None:
            return self.partial("compteur de detections introuvable dans la page")

        detections, engines = ratio
        if engines <= 0:
            return self.partial("nombre de moteurs nul")

        data: dict = {"detections": detections, "engines_total": engines}

        # Contexte complementaire, si la mise en page le permet encore
        try:
            soup = self._soup(html)
            for row in soup.find_all("tr")[:80]:
                cells = row.find_all("td")
                if len(cells) != 2:
                    continue
                label = cells[0].get_text(strip=True).lower()
                value = sanitize_text(cells[1].get_text(strip=True), max_len=80).text
                if "isp" in label:
                    data["isp"] = value
                elif "country" in label and "code" not in label:
                    data["country"] = value
                elif "asn" in label:
                    data["asn"] = value
        except Exception:
            pass  # regle n.6 : la mise en page peut changer sans casser l'analyse

        note = f"IPVoid : {detections} liste(s) noire(s) sur {engines} signalent cette adresse."
        if detections == 0:
            return self.clean(data=data, evidence=[note])
        return self.ok(score=min(1.0, detections / engines * 2.5),
                       data=data, evidence=[note])
