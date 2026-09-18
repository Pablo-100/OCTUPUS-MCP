"""URLhaus (abuse.ch) — URLs distribuant des malwares. Niveau 3, sans cle."""
from __future__ import annotations

import os

from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

BASE = "https://urlhaus-api.abuse.ch/v1"


class URLhausConnector(Connector):
    name = "urlhaus"
    level = SourceLevel.FREE_API
    supports = {
        IOCType.URL, IOCType.DOMAIN, IOCType.IP,
        IOCType.HASH_MD5, IOCType.HASH_SHA256,
    }
    weight = 20
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        headers = {}
        key = os.getenv("ABUSECH_AUTH_KEY")
        if key:
            headers["Auth-Key"] = key

        if ioc.type == IOCType.URL:
            endpoint, field = f"{BASE}/url/", {"url": ioc.value}
        elif ioc.type in (IOCType.DOMAIN, IOCType.IP):
            endpoint, field = f"{BASE}/host/", {"host": ioc.value}
        else:
            endpoint, field = f"{BASE}/payload/", {
                "md5_hash" if ioc.type == IOCType.HASH_MD5 else "sha256_hash": ioc.value
            }

        res = await client.post(endpoint, source=self.name, level=self.level,
                                gate=gate, data=field, headers=headers)
        if not res.ok:
            return self.down(res.error or "URLhaus injoignable.")

        payload = res.json or {}
        status = payload.get("query_status")
        if status in ("no_results", "not_found", "ok_no_results"):
            return self.clean(evidence=["URLhaus : indicateur inconnu."])
        if status != "ok":
            return self.down(f"URLhaus : reponse {status!r}.")

        # Reponse « host » : liste d'URLs hebergees
        if "urls" in payload:
            urls = payload.get("urls") or []
            online = [u for u in urls if u.get("url_status") == "online"]
            if not urls:
                return self.clean(evidence=["URLhaus : aucune URL connue sur cet hote."])
            score = 0.9 if online else 0.55
            newest = max(
                (parse_date(u.get("date_added")) for u in urls if u.get("date_added")),
                default=None,
            )
            return self.ok(
                score=score, observed_at=newest,
                data={
                    "urls_known": len(urls),
                    "urls_online": len(online),
                    "blacklists": payload.get("blacklists", {}),
                },
                evidence=[
                    f"URLhaus : {len(urls)} URL(s) malveillante(s) hebergee(s), "
                    f"dont {len(online)} encore active(s)."
                ],
            )

        # Reponse « url » ou « payload »
        threat = sanitize_text(payload.get("threat") or "", max_len=60).text
        url_status = payload.get("url_status") or ""
        signature = sanitize_text(payload.get("signature") or "", max_len=60).text
        tags = [sanitize_text(str(t), max_len=30).text
                for t in (payload.get("tags") or [])][:10]

        score = 0.95 if url_status == "online" else 0.7
        if ioc.type.is_hash:
            score = 0.9

        note = (f"URLhaus : {threat or 'contenu malveillant'}"
                + (f", famille {signature}" if signature else "")
                + (f", statut {url_status}" if url_status else "") + ".")

        return self.ok(
            score=score,
            observed_at=parse_date(payload.get("date_added")
                                   or payload.get("firstseen")),
            data={
                "threat": threat, "url_status": url_status,
                "signature": signature, "tags": tags,
                "file_type": sanitize_text(payload.get("file_type") or "",
                                           max_len=20).text,
            },
            evidence=[note],
        )
