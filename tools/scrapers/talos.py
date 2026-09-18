"""Cisco Talos Intelligence — reputation d'adresse et de domaine. Niveau 2.

Talos ne propose pas d'API publique gratuite. La page de reputation est
alimentee par une interface interne que le site interroge lui-meme ;
c'est cette interface qui est consultee ici, avec repli sur l'analyse de
la page si sa forme change (regle n.6).
"""
from __future__ import annotations

import config

from config import IOCType
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.scrapers.base import ScraperConnector

_API = "https://talosintelligence.com/sb_api/query_lookup"
_PAGE = "https://talosintelligence.com/reputation_center/lookup"

# Echelle Talos, du meilleur au pire
_REPUTATION = {
    "good": 0.0, "favorable": 0.05, "neutral": 0.2,
    "questionable": 0.6, "untrusted": 0.85, "poor": 0.9, "bad": 0.95,
}


class TalosConnector(ScraperConnector):
    # Bloque par le fournisseur — desactive par defaut.
    #
    # Cisco refuse l'acces automatise (HTTP 403) : l'interface interne est protegee par un controle anti-robot.
    #
    # Le connecteur est conserve : il documente la tentative et se
    # reactive d'une ligne si la politique change. Mais le laisser actif
    # produirait une source systematiquement en echec, ce qui pollue le
    # rapport sans rien apporter. Les listes noires qu'il agregeait sont
    # desormais interrogees directement par DNS — voir tools/apis/dnsbl.py.
    enabled = False

    name = "talos"
    domain = "talosintelligence.com"
    supports = {IOCType.IP, IOCType.DOMAIN}
    weight = 8
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        if not await self._allowed("/sb_api/"):
            return self.partial("robots.txt interdit l'acces.")

        res = await client.get(
            _API, source=self.name, level=self.level, gate=gate,
            params={
                "query": "/api/v2/details/ip/" if ioc.type == IOCType.IP
                         else "/api/v2/details/domain/",
                "query_entry": ioc.value,
                "offset": "0", "order": "ip asc",
            },
            headers={"Referer": f"{_PAGE}?search={ioc.value}",
                     "Accept": "application/json"},
            max_wait=12.0,
        )
        if not res.ok or not res.json:
            return self.partial(res.error or "reponse inexploitable")

        payload = res.json if isinstance(res.json, dict) else {}
        email_rep = str(payload.get("email_score_name") or "").lower()
        web_rep = str(payload.get("web_score_name") or "").lower()

        scores = [
            _REPUTATION[r] for r in (email_rep, web_rep) if r in _REPUTATION
        ]
        if not scores:
            return self.partial("reputation absente de la reponse")

        score = max(scores)
        data = {
            "email_reputation": email_rep or None,
            "web_reputation": web_rep or None,
            "country": sanitize_text(str(payload.get("country") or ""), max_len=60).text,
            "network_owner": sanitize_text(
                str(payload.get("network_owner") or ""), max_len=80).text,
            "blocklists": sanitize_text(
                str(payload.get("blacklists") or ""), max_len=120).text,
        }
        note = (
            f"Talos : reputation web « {web_rep or 'n/c'} », "
            f"courriel « {email_rep or 'n/c'} »."
        )
        if score >= 0.5:
            return self.ok(score=score, data=data, evidence=[note])
        return self.clean(data=data, evidence=[note])
