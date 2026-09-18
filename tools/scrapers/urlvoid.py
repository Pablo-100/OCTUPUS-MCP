"""URLVoid — agregateur de listes noires de domaines. Niveau 2.

Pendant d'IPVoid pour les noms de domaine. Meme normalisation : rapport
detections / moteurs testes, amplifie puis borne a 1,0.
"""
from __future__ import annotations

import config

from config import IOCType
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.scrapers.base import ScraperConnector

_BASE = "https://www.urlvoid.com/scan"

# La page rend : Detections Counts</span></td><td><span class="label ...">0/36</span>
# Le libelle PRECEDE les chiffres, et des balises s'intercalent : un motif
# qui attend le mot apres les chiffres ne matche jamais. C'est ce qui
# faisait echouer ce connecteur alors que la page etait correctement
# recuperee.
_RATIO_PATTERNS = [
    r"Detections?\s*Counts?.{0,240}?>\s*(\d{1,3})\s*/\s*(\d{1,3})\s*<",
    r"Detections?\s*Counts?.{0,240}?(\d{1,3})\s*/\s*(\d{1,3})",
    r"(\d{1,3})\s*/\s*(\d{1,3})\s*(?:detections?|blacklists?|engines?)",
]


class URLVoidConnector(ScraperConnector):
    name = "urlvoid"
    domain = "www.urlvoid.com"
    supports = {IOCType.DOMAIN}
    weight = 7
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        path = f"/scan/{ioc.value}/"
        html, err = await self._get_html(f"{_BASE}/{ioc.value}/", path, gate)
        if err:
            return self.partial(err)

        ratio = self._ratio(html, _RATIO_PATTERNS)
        if ratio is None:
            return self.partial("compteur de detections introuvable dans la page")

        detections, engines = ratio
        if engines <= 0:
            return self.partial("nombre de moteurs nul")

        data: dict = {"detections": detections, "engines_total": engines}
        try:
            soup = self._soup(html)
            for row in soup.find_all("tr")[:80]:
                cells = row.find_all("td")
                if len(cells) != 2:
                    continue
                label = cells[0].get_text(strip=True).lower()
                value = sanitize_text(cells[1].get_text(strip=True), max_len=80).text
                if "domain registration" in label or "registered" in label:
                    data["registered"] = value
                elif "server location" in label:
                    data["server_location"] = value
                elif "ip address" in label:
                    data["ip_address"] = value
                elif "asn" in label:
                    data["asn"] = value
        except Exception:
            pass  # regle n.6

        note = f"URLVoid : {detections} moteur(s) sur {engines} signalent ce domaine."
        if detections == 0:
            return self.clean(data=data, evidence=[note])
        return self.ok(score=min(1.0, detections / engines * 2.5),
                       data=data, evidence=[note])
