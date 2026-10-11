"""CyberCrime Tracker — panneaux de commande et controle. Niveau 2.

Le site publie un tableau HTML simple des panneaux de controle observes.
Une correspondance ici est un signal fort : il ne s'agit pas d'une
reputation degradee mais d'une infrastructure offensive identifiee.
"""
from __future__ import annotations

from datetime import datetime, timezone

import config

from config import IOCType
from core import validators
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import parse_date
from tools.scrapers.base import ScraperConnector

_URL = "https://cybercrime-tracker.net/index.php"

# Au-dela, une mention est historique (voir _fetch).
ANCIENNETE_MAX_JOURS = 365


class CyberCrimeTrackerConnector(ScraperConnector):
    name = "cybercrimetracker"
    domain = "cybercrime-tracker.net"
    supports = {IOCType.IP, IOCType.DOMAIN, IOCType.URL}
    weight = 7
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=2.5)

    @staticmethod
    def _correspond(ioc: IOC, needle: str, url_txt: str, ip_txt: str) -> bool:
        """La ligne designe-t-elle CET indicateur ?

        Egalite de champ, jamais sous-chaine : le site cherche en texte libre,
        et « 1.2.3.4 » est une sous-chaine de « 11.2.3.45 » comme « a.com » de
        « data.com ». Une adresse se compare a la colonne IP ; un nom d'hote
        a l'hote de l'URL du panneau (lui-meme ou l'un de ses sous-domaines).
        """
        if ioc.type == IOCType.IP:
            return ip_txt.strip().lower() == needle
        hote = validators.hote_de(url_txt)
        return hote == needle or hote.endswith("." + needle)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        needle = ioc.value
        if ioc.type == IOCType.URL:
            needle = validators.hote_de(needle)
        needle = needle.lower()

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
            # Colonnes du site : DATE | URL | IP | TYPE (la famille). L'ancien
            # code lisait la famille dans la troisieme colonne, qui est
            # l'adresse IP : « famille : 8.8.8.8 ».
            if len(cells) < 4:
                continue
            date_txt, url_txt, ip_txt, family = cells[0], cells[1], cells[2], cells[3]
            if not self._correspond(ioc, needle, url_txt, ip_txt):
                continue
            matches.append({
                "date": sanitize_text(date_txt, max_len=30).text,
                "panel_url": sanitize_text(url_txt, max_len=160).text,
                "ip": sanitize_text(ip_txt, max_len=45).text,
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

        # Une mention ANCIENNE n'est pas un indicateur actuel. Une adresse ou
        # un domaine change de main ; le dernier panneau liste il y a des
        # annees ne dit rien de l'etat present (8.8.8.8 y figurait pour un
        # panneau de 2019 parke sur cette adresse). On le rapporte comme
        # historique, sans score et sans rattachement MITRE — le decompte
        # exact reste visible dans les donnees.
        if newest is not None:
            age_j = (datetime.now(timezone.utc) - newest).days
            if age_j > ANCIENNETE_MAX_JOURS:
                return self.clean(
                    observed_at=newest,
                    data={"panels": matches[:8], "panel_count": len(matches),
                          "families": families[:6], "historical": True},
                    evidence=[
                        f"CyberCrime Tracker : {len(matches)} mention(s) "
                        f"historique(s), la plus recente date de "
                        f"{newest.date().isoformat()} ({age_j // 365} an(s)) — "
                        "trop ancienne pour valoir indicateur actuel."])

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
