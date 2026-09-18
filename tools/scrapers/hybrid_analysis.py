"""Hybrid Analysis — rapports publics de bac a sable. Niveau 2.

Seuls les RESULTATS PUBLICS sont consultes, par empreinte. Aucun fichier
n'est jamais envoye a la plateforme : le point d'entree de soumission
existe dans leur API, il n'est pas utilise, et aucun code du projet ne
l'appelle (REQ-S-01).

Hybrid Analysis expose un verdict (malicious / suspicious / no specific
threat) et, surtout, des techniques MITRE observees lors de la detonation
— une information que peu de sources gratuites fournissent.
"""
from __future__ import annotations

import config

import os
import re

from config import IOCType
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import parse_date
from tools.scrapers.base import ScraperConnector

_API = "https://www.hybrid-analysis.com/api/v2/search/hash"
_PAGE = "https://www.hybrid-analysis.com/sample"

_VERDICT_SCORE = {
    "malicious": 0.95,
    "suspicious": 0.6,
    "no specific threat": 0.05,
    "whitelisted": 0.0,
}
_RE_TECHNIQUE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


class HybridAnalysisConnector(ScraperConnector):
    name = "hybrid_analysis"
    domain = "www.hybrid-analysis.com"
    supports = {IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256}
    weight = 8
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        # L'API officielle accepte une cle gratuite. Si elle est presente,
        # on l'utilise : c'est plus stable et plus respectueux qu'une
        # lecture de page.
        api_key = os.getenv("HYBRID_ANALYSIS_API_KEY")
        if api_key:
            res = await client.post(
                _API, source=self.name, level=self.level, gate=gate,
                data={"hash": ioc.value},
                headers={"api-key": api_key, "accept": "application/json",
                         "User-Agent": "Falcon Sandbox"},
            )
            if res.ok and isinstance(res.json, list):
                return self._from_api(res.json)

        html, err = await self._get_html(
            f"{_PAGE}/{ioc.value}", f"/sample/{ioc.value}", gate
        )
        if err:
            return self.partial(err)

        low = html.lower()
        verdict = next((v for v in _VERDICT_SCORE if v in low), None)
        if verdict is None:
            if "no results" in low or "not found" in low:
                return self.clean(
                    evidence=["Hybrid Analysis : aucun rapport public pour cette empreinte."]
                )
            return self.partial("verdict introuvable dans la page")

        # Aucune extraction de technique MITRE depuis la page HTML.
        #
        # Une recherche d'identifiants T1xxx sur la page entiere ramene la
        # matrice ATT&CK complete affichee dans la navigation du site, et
        # non les techniques observees pour CET echantillon. Le
        # rattachement serait donc faux tout en paraissant precis — le pire
        # des cas pour un analyste. Les techniques ne sont exploitees que
        # par la voie API, ou elles arrivent en champ structure
        # (`mitre_attcks`). Voir la regle absolue de tools/mitre.py.
        score = _VERDICT_SCORE[verdict]
        data = {"verdict": verdict, "mitre_available": False}
        note = (f"Hybrid Analysis : verdict public « {verdict} » "
                "(lecture de page — techniques MITRE non exploitables).")

        if score >= 0.5:
            return self.ok(score=score, data=data, evidence=[note])
        return self.clean(data=data, evidence=[note])

    def _from_api(self, entries: list) -> SourceResult:
        if not entries:
            return self.clean(evidence=["Hybrid Analysis : empreinte inconnue."])

        best = max(
            entries,
            key=lambda e: _VERDICT_SCORE.get(str(e.get("verdict") or "").lower(), 0.0),
        )
        verdict = str(best.get("verdict") or "").lower()
        score = _VERDICT_SCORE.get(verdict, 0.3)

        techniques: set[str] = set()
        for sig in best.get("mitre_attcks") or []:
            tid = sig.get("technique_code") or sig.get("attck_id")
            if tid:
                techniques.add(str(tid).upper())

        data = {
            "verdict": verdict,
            "threat_score": best.get("threat_score"),
            "malware_family": sanitize_text(
                str(best.get("vx_family") or ""), max_len=50).text,
            "environment": sanitize_text(
                str(best.get("environment_description") or ""), max_len=60).text,
        }
        observed = parse_date(best.get("analysis_start_time"))
        note = f"Hybrid Analysis : verdict « {verdict or 'non concluant'} »"
        if data["malware_family"]:
            note += f", famille {data['malware_family']}"

        if score >= 0.5:
            return self.ok(score=score, observed_at=observed, data=data,
                           mitre=sorted(techniques), evidence=[note + "."])
        return self.clean(observed_at=observed, data=data,
                          mitre=sorted(techniques), evidence=[note + "."])
