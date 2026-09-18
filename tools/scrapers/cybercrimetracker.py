"""CyberCrime Tracker — panneaux de commande et controle. Niveau 2.

Le site publie un tableau HTML simple des panneaux de controle observes.
Une correspondance ici est un signal fort : il ne s'agit pas d'une
reputation degradee mais d'une infrastructure offensive identifiee.
"""
from __future__ import annotations

import config

from config import IOCType
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import parse_date
from tools.scrapers.base import ScraperConnector

_URL = "https://cybercrime-tracker.net/index.php"


class CyberCrimeTrackerConnector(ScraperConnector):
    name = "cybercrimetracker"
    domain = "cybercrime-tracker.net"
    supports = {IOCType.IP, IOCType.DOMAIN, IOCType.URL}
    weight = 7
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=2.5)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        needle = ioc.value
        if ioc.type == IOCType.URL:
            needle = needle.split("://", 1)[-1].split("/", 1)[0]

        html, err = await self._get_html(
            _URL, "/index.php", gate, params={"search": needle}
        )
        if err:
            return self.partial(err)

        try:
            soup = self._soup(html)
            rows = soup.find_all("tr")
        except Exception as exc:
            return self.partial(f"analyse HTML impossible ({type(exc).__name__})")

        matches: list[dict] = []
        newest = None
        for row in rows[:200]:
            cells = [c.get_text(strip=True) for c in row.find_all("td")]
            if len(cells) < 3:
                continue
            joined = " ".join(cells)
            if needle.lower() not in joined.lower():
                continue
            date_txt, url_txt = cells[0], cells[1]
            family = cells[2] if len(cells) > 2 else ""
            matches.append({
                "date": sanitize_text(date_txt, max_len=30).text,
                "panel_url": sanitize_text(url_txt, max_len=160).text,
                "family": sanitize_text(family, max_len=40).text,
            })
            seen = parse_date(date_txt)
            if seen and (newest is None or seen > newest):
                newest = seen

        if not matches:
            return self.clean(
                evidence=["CyberCrime Tracker : aucun panneau de controle associe."]
            )

        families = sorted({m["family"] for m in matches if m["family"]})
        return self.ok(
            score=0.9, observed_at=newest,
            data={"panels": matches[:8], "panel_count": len(matches),
                  "families": families[:6]},
            mitre=["T1071", "T1102"],  # C2 applicatif, service web
            evidence=[
                f"CyberCrime Tracker : {len(matches)} panneau(x) de commande et "
                "controle associe(s)"
                + (f" — {', '.join(families[:3])}" if families else "") + "."
            ],
        )
