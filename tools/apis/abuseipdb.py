"""AbuseIPDB — signalements d'adresses malveillantes. Niveau 5, 1000 req/jour.

Poids eleve (20) pour le volume de signalements, mais la qualite depend
des declarants : c'est precisement pourquoi le correctif GreyNoise et la
liste blanche d'infrastructures existent. Une part importante des
signalements bruts provient de balayage Internet de masse, qui ne vise
personne en particulier.
"""
from __future__ import annotations

import config
from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

ENDPOINT = "https://api.abuseipdb.com/api/v2/check"

# Categories AbuseIPDB dont le rattachement MITRE est documente.
_CATEGORY_MITRE = {
    4: ["T1498"],       # DDoS
    14: ["T1595"],      # Port scan
    15: ["T1110"],      # Hacking
    18: ["T1110"],      # Brute-force
    21: ["T1190"],      # Web app attack
    22: ["T1110.001"],  # SSH brute-force
    23: ["T1190"],      # IoT targeted
}
_CATEGORY_LABEL = {
    3: "fraude par courriel", 4: "deni de service distribue",
    5: "attaque FTP", 6: "abus de proxy", 9: "proxy ouvert",
    10: "spam web", 11: "spam de courriel", 14: "balayage de ports",
    15: "intrusion", 18: "force brute", 19: "spam de formulaire",
    20: "spam de blog", 21: "attaque applicative web",
    22: "force brute SSH", 23: "cible IoT",
}


class AbuseIPDBConnector(Connector):
    name = "abuseipdb"
    level = SourceLevel.QUOTA_API
    supports = {IOCType.IP}
    requires_key = True
    weight = 20
    cost = 1        # une unite de quota par interrogation
    rate_limit = config.RateLimit(per_day=1000, min_interval_s=0.2)

    def __init__(self) -> None:
        self.api_key = config.API_KEYS.abuseipdb

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        res = await client.get(
            ENDPOINT, source=self.name, level=self.level, gate=gate,
            params={"ipAddress": ioc.value, "maxAgeInDays": 90, "verbose": ""},
            headers={"Key": self.api_key or "", "Accept": "application/json"},
        )

        if res.status == 401:
            return self.down("AbuseIPDB : cle API refusee.", kind="auth_required")
        if res.status == 429:
            return self.down("AbuseIPDB : quota journalier epuise (429).", kind="quota_exceeded")
        if not res.ok:
            return self.down(res.error or "AbuseIPDB injoignable.")

        payload = (res.json or {}).get("data") or {}
        confidence = int(payload.get("abuseConfidenceScore") or 0)
        reports = int(payload.get("totalReports") or 0)
        whitelisted = bool(payload.get("isWhitelisted"))

        categories: set[int] = set()
        for report in (payload.get("reports") or [])[:50]:
            for cat in report.get("categories") or []:
                try:
                    categories.add(int(cat))
                except (TypeError, ValueError):
                    continue

        mitre: list[str] = []
        for cat in categories:
            mitre.extend(_CATEGORY_MITRE.get(cat, []))

        data = {
            "abuse_confidence": confidence,
            "reports": reports,
            "distinct_reporters": payload.get("numDistinctUsers"),
            "country": sanitize_text(str(payload.get("countryCode") or ""),
                                     max_len=8).text,
            "isp": sanitize_text(str(payload.get("isp") or ""), max_len=80).text,
            "usage_type": sanitize_text(str(payload.get("usageType") or ""),
                                        max_len=60).text,
            "domain": sanitize_text(str(payload.get("domain") or ""), max_len=80).text,
            "is_whitelisted": whitelisted,
            "is_tor": bool(payload.get("isTor")),
            "categories": sorted(
                _CATEGORY_LABEL.get(c, f"categorie {c}") for c in categories
            )[:8],
        }

        observed = parse_date(payload.get("lastReportedAt"))

        # AbuseIPDB maintient sa propre liste blanche (resolveurs publics,
        # infrastructures majeures). On la respecte.
        if whitelisted:
            return self.clean(
                observed_at=observed, data=data,
                evidence=["AbuseIPDB : adresse en liste blanche de la plateforme."],
            )

        if confidence == 0:
            return self.clean(
                observed_at=observed, data=data,
                evidence=[f"AbuseIPDB : aucun signalement retenu ({reports} rapports bruts)."],
            )

        note = f"AbuseIPDB : indice d'abus {confidence}/100 sur {reports} signalement(s)"
        if data["categories"]:
            note += " — " + ", ".join(data["categories"][:3])
        if data["is_tor"]:
            note += " (noeud Tor)"

        return self.ok(
            score=confidence / 100.0, observed_at=observed, data=data,
            mitre=sorted(set(mitre)), evidence=[note + "."],
        )
