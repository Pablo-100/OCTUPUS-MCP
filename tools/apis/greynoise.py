"""GreyNoise Community — reducteur de faux positifs. Niveau 4, cle gratuite.

Ce connecteur n'ajoute AUCUNE detection : il en retire.

Une part importante des signalements bruts d'AbuseIPDB provient
d'adresses qui balaient Internet entier sans viser personne en
particulier. Sans correctif, le moteur attribuerait un score eleve a des
machines qui ne representent aucune menace ciblee pour l'organisation.

Le verdict GreyNoise est lu par tools/correlator.py, qui applique
l'ajustement config.GREYNOISE_BENIGN_ADJUSTMENT apres l'agregation. Ce
connecteur se contente donc de poser proprement le champ
`data["classification"]`.
"""
from __future__ import annotations

import config
from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

ENDPOINT = "https://api.greynoise.io/v3/community"


class GreyNoiseConnector(Connector):
    name = "greynoise"
    level = SourceLevel.KEYED_API
    supports = {IOCType.IP}
    requires_key = True
    # Poids EXPLICITE, et non le defaut : laisser ce 5 implicite
    # violait REQ-S-08 — personne ne l'avait decide.
    #
    # GreyNoise ne sert pas a accuser mais a DISCULPER : un scanner
    # de masse benin est une explication, pas une charge. Sa vraie
    # contribution passe par config.GREYNOISE_BENIGN_ADJUSTMENT
    # (-15 points), un ajustement ADDITIF applique APRES agregation
    # — voir tools/correlator.py. Ce n'est volontairement pas un
    # poids negatif, qui aurait destabilise le denominateur.
    weight = 5
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=0.2)

    def __init__(self) -> None:
        self.api_key = config.API_KEYS.greynoise

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        res = await client.get(
            f"{ENDPOINT}/{ioc.value}", source=self.name, level=self.level,
            gate=gate, headers={"key": self.api_key or "",
                                "Accept": "application/json"},
        )

        if res.status == 404:
            # Adresse jamais observee en balayage : ni signal, ni correctif.
            return self.clean(
                data={"classification": "unseen"},
                evidence=["GreyNoise : adresse jamais observee en balayage de masse."],
            )
        if res.status in (401, 403):
            return self.down("GreyNoise : cle API refusee.", kind="auth_required")
        if res.status == 429:
            return self.down("GreyNoise : quota epuise.", kind="quota_exceeded")
        if not res.ok:
            return self.down(res.error or "GreyNoise injoignable.")

        payload = res.json or {}
        classification = str(payload.get("classification") or "unknown").lower()
        noise = bool(payload.get("noise"))
        riot = bool(payload.get("riot"))
        actor = sanitize_text(str(payload.get("name") or ""), max_len=60).text
        observed = parse_date(payload.get("last_seen"))

        data = {
            "classification": classification,
            "noise": noise,
            "riot": riot,          # RIOT = service courant et legitime
            "actor": actor,
            "last_seen": payload.get("last_seen"),
        }

        # Cas 1 — bruit de fond benin : c'est le correctif principal.
        if classification == "benign" or riot:
            data["classification"] = "benign"
            label = (
                f"service Internet courant ({actor})" if riot
                else f"balayage de masse benin ({actor or 'acteur non nomme'})"
            )
            return self.clean(
                observed_at=observed, data=data,
                evidence=[
                    f"GreyNoise : {label}. Cette adresse ne cible pas "
                    f"l'organisation — correctif de {config.GREYNOISE_BENIGN_ADJUSTMENT} "
                    "points applique au score agrege."
                ],
            )

        # Cas 2 — balayage reconnu comme hostile
        if classification == "malicious":
            return self.ok(
                score=0.8, observed_at=observed, data=data,
                mitre=["T1595"],  # Active Scanning
                evidence=[
                    "GreyNoise : balayage hostile confirme"
                    + (f" ({actor})" if actor else "") + "."
                ],
            )

        # Cas 3 — bruit non qualifie
        if noise:
            return self.ok(
                score=0.25, observed_at=observed, data=data,
                mitre=["T1595"],
                evidence=["GreyNoise : activite de balayage non qualifiee."],
            )

        return self.clean(
            observed_at=observed, data=data,
            evidence=["GreyNoise : aucune activite de balayage observee."],
        )
