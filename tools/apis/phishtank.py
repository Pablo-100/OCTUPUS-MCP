"""PhishTank — base communautaire d'URLs d'hameconnage. Niveau 3.

Source specialisee : elle ne connait que l'hameconnage. Un « absent de ma
base » ne prouve donc rien quant a la benignite d'une URL — c'est
exactement le cas que traite config.NARROW_COVERAGE_SOURCES, qui reduit
le poids de son silence au denominateur.

En revanche son verdict positif est probant : une URL VERIFIEE par la
communaute PhishTank est une page d'hameconnage confirmee par des
relecteurs humains.

La cle applicative est optionnelle. Sans elle, l'API reste consultable
avec un debit plus faible ; le rate limiter s'en charge.
"""
from __future__ import annotations

import base64
import os

from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

ENDPOINT = "https://checkurl.phishtank.com/checkurl/"


class PhishTankConnector(Connector):
    name = "phishtank"
    level = SourceLevel.FREE_API
    supports = {IOCType.URL}
    weight = 10
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        payload = {
            "url": base64.b64encode(ioc.value.encode()).decode(),
            "format": "json",
        }
        app_key = os.getenv("PHISHTANK_APP_KEY")
        if app_key:
            payload["app_key"] = app_key

        res = await client.post(
            ENDPOINT, source=self.name, level=self.level, gate=gate,
            data=payload,
            headers={"Accept": "application/json"},
        )
        if not res.ok:
            return self.down(res.error or "PhishTank injoignable.")

        body = res.json if isinstance(res.json, dict) else {}
        results = body.get("results") or {}
        if not results:
            return self.clean(evidence=["PhishTank : reponse sans resultat."])

        in_database = bool(results.get("in_database"))
        if not in_database:
            return self.clean(
                evidence=["PhishTank : URL absente de la base d'hameconnage."]
            )

        verified = str(results.get("verified", "")).lower() in ("true", "y", "yes")
        valid = bool(results.get("valid"))

        # Une soumission non encore relue par la communaute vaut moins
        # qu'une entree verifiee : la difference est portee par le score.
        if verified and valid:
            score = 0.95
            note = "PhishTank : hameconnage CONFIRME par relecture communautaire."
        elif verified and not valid:
            return self.clean(
                data={"verified": True, "valid": False},
                evidence=["PhishTank : signalement relu puis invalide (faux positif)."],
            )
        else:
            score = 0.55
            note = "PhishTank : signalement d'hameconnage en attente de relecture."

        return self.ok(
            score=score,
            observed_at=parse_date(results.get("verified_at")
                                   or results.get("submitted_at")),
            data={
                "in_database": True,
                "verified": verified,
                "valid": valid,
                "phish_id": results.get("phish_id"),
                "detail_page": sanitize_text(
                    str(results.get("phish_detail_page") or ""), max_len=160).text,
            },
            mitre=["T1566.002"],   # Phishing : Spearphishing Link
            evidence=[note],
        )
