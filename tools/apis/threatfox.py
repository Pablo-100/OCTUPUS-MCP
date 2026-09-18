"""ThreatFox (abuse.ch) — base communautaire d'IOC. Niveau 3, sans cle.

Note de conception : le cahier des charges initial classait ThreatFox en
source a scraper. C'est inutile — la plateforme expose une API officielle
gratuite. Le scraping a donc ete abandonne : il aurait dependu de la
structure HTML de la page, se serait casse sans preavis, et aurait pu
contrevenir aux conditions d'utilisation.
"""
from __future__ import annotations

import os

from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

ENDPOINT = "https://threatfox-api.abuse.ch/api/v1/"

# Le niveau de confiance declare par ThreatFox est deja une note sur 100.
_MIN_CONFIDENCE = 25


class ThreatFoxConnector(Connector):
    name = "threatfox"
    level = SourceLevel.FREE_API
    supports = {
        IOCType.IP, IOCType.DOMAIN, IOCType.URL,
        IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256,
    }
    weight = 10
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        headers = {}
        key = os.getenv("ABUSECH_AUTH_KEY")
        if key:
            headers["Auth-Key"] = key

        res = await client.post(
            ENDPOINT, source=self.name, level=self.level, gate=gate,
            json_body={"query": "search_ioc", "search_term": ioc.value},
            headers=headers,
        )
        if not res.ok:
            return self.down(res.error or "ThreatFox injoignable.")

        payload = res.json or {}
        status = payload.get("query_status")
        if status in ("no_result", "no_results"):
            return self.clean(evidence=["ThreatFox : indicateur inconnu."])
        if status != "ok":
            return self.down(f"ThreatFox : reponse {status!r}.")

        entries = payload.get("data") or []
        if not entries:
            return self.clean(evidence=["ThreatFox : aucune correspondance."])

        best = max(entries, key=lambda e: int(e.get("confidence_level") or 0))
        confidence = int(best.get("confidence_level") or 50)
        if confidence < _MIN_CONFIDENCE:
            return self.clean(
                evidence=[f"ThreatFox : correspondance de faible confiance ({confidence})."]
            )

        malware = sanitize_text(
            best.get("malware_printable") or best.get("malware") or "inconnu",
            max_len=60).text
        threat_type = sanitize_text(best.get("threat_type") or "", max_len=60).text
        tags = [sanitize_text(str(t), max_len=30).text
                for t in (best.get("tags") or [])][:10]

        return self.ok(
            score=min(1.0, confidence / 100.0),
            observed_at=parse_date(best.get("first_seen") or best.get("last_seen")),
            data={
                "malware_family": malware,
                "threat_type": threat_type,
                "confidence_level": confidence,
                "matches": len(entries),
                "tags": tags,
            },
            evidence=[
                f"ThreatFox : {threat_type or 'menace'} — famille {malware} "
                f"(confiance declaree {confidence}/100)."
            ],
        )
