"""Hybrid Analysis — rapports publics de bac a sable. Niveau 2.

Seuls les RESULTATS PUBLICS sont consultes, par empreinte, via l'API
officielle (cle gratuite). Aucun fichier
n'est jamais envoye a la plateforme : le point d'entree de soumission
existe dans leur API, il n'est pas utilise, et aucun code du projet ne
l'appelle (REQ-S-01).

Hybrid Analysis expose un verdict (malicious / suspicious / no specific
threat) et, surtout, des techniques MITRE observees lors de la detonation
— une information que peu de sources gratuites fournissent.
"""
from __future__ import annotations

import config
from config import IOCType
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import parse_date
from tools.scrapers.base import ScraperConnector

_API = "https://www.hybrid-analysis.com/api/v2/search/hash"

_VERDICT_SCORE = {
    "malicious": 0.95,
    "suspicious": 0.6,
    "no specific threat": 0.05,
    "whitelisted": 0.0,
}


class HybridAnalysisConnector(ScraperConnector):
    name = "hybrid_analysis"
    domain = "www.hybrid-analysis.com"
    supports = {IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256}
    weight = 8
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    @property
    def enabled(self) -> bool:
        """Actif seulement avec une cle.

        La page publique de l'echantillon est desormais rendue cote client :
        le connecteur la recevait « servie mais illisible » a chaque appel.
        Sans cle gratuite (HYBRID_ANALYSIS_API_KEY), il ne serait qu'une
        requete espacee de 3 s qui echoue — il n'est donc pas enregistre.
        """
        return bool(config.API_KEYS.hybrid_analysis)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        # API officielle uniquement. La page publique de l'echantillon est
        # rendue cote client, donc illisible : la lire en repli ne produisait
        # qu'un « verdict introuvable ». Les techniques MITRE n'arrivent de
        # toute facon que par le champ structure `mitre_attcks` de l'API
        # (une page HTML ramenait toute la matrice ATT&CK de la navigation).
        res = await client.post(
            _API, source=self.name, level=self.level, gate=gate,
            data={"hash": ioc.value},
            headers={"api-key": config.API_KEYS.hybrid_analysis or "",
                     "accept": "application/json",
                     "User-Agent": "Falcon Sandbox"},
        )
        if not res.ok or not isinstance(res.json, list):
            return self.down(res.error or "Hybrid Analysis : reponse inattendue.")
        return self._from_api(res.json)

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
