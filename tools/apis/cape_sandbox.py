"""CAPE Sandbox — instance publique. Niveau 3, sans cle.

CAPE (Config And Payload Extraction) est un bac a sable ouvert, derive de
Cuckoo, oriente extraction de configuration de malware. Son interet ici
est double :

  * il identifie souvent la FAMILLE (Emotet, QakBot, AgentTesla...), ce
    qui alimente le mapping MITRE de niveau 2 — famille connue, TTP lues
    dans le bundle STIX local, jamais inventees ;
  * il expose un score de detonation, produit par observation reelle du
    comportement, la ou la plupart des sources gratuites ne font que
    consulter des listes.

REQ-S-01 — aucune soumission
----------------------------
L'API CAPE accepte des soumissions de fichiers. Ce connecteur ne
l'utilise jamais : il ne fait que CHERCHER une analyse deja publique, par
empreinte. Aucune fonction d'envoi n'existe dans ce module.

L'instance publique est un service offert : le rate limiter la traite en
consequence, et un echec de sa part est une donnee, pas une erreur.
"""
from __future__ import annotations

import config

from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

BASE = "https://www.capesandbox.com/apiv2"

# Le score CAPE est sur 10. Au-dela de 7, la detonation a observe un
# comportement clairement malveillant ; en dessous de 2, rien de notable.
_PLANCHER_NOTABLE = 1.0

_CHAMP = {
    IOCType.HASH_MD5: "md5",
    IOCType.HASH_SHA1: "sha1",
    IOCType.HASH_SHA256: "sha256",
}


class CAPESandboxConnector(Connector):
    name = "cape_sandbox"
    level = SourceLevel.FREE_API
    supports = set(_CHAMP)
    weight = 8
    cost = 0
    rate_limit = config.RateLimit(per_minute=10, min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        champ = _CHAMP[ioc.type]
        res = await client.get(
            f"{BASE}/tasks/search/{champ}/{ioc.value}/",
            source=self.name, level=self.level, gate=gate,
            headers={"Accept": "application/json"}, max_wait=15.0,
        )
        if not res.ok:
            return self.down(res.error or "CAPE Sandbox injoignable.")

        corps = res.json if isinstance(res.json, dict) else {}
        if corps.get("error"):
            message = str(corps.get("error_value") or corps.get("error"))
            if "not found" in message.lower() or "no analysis" in message.lower():
                return self.clean(
                    evidence=["CAPE Sandbox : aucune analyse publique pour "
                              "cette empreinte."])
            return self.down(
                f"CAPE Sandbox : {sanitize_text(message, max_len=120).text}")

        taches = corps.get("data") or []
        if not isinstance(taches, list) or not taches:
            return self.clean(
                evidence=["CAPE Sandbox : aucune analyse publique pour "
                          "cette empreinte."])

        # Plusieurs detonations du meme echantillon sont possibles. On
        # retient la plus severe : une execution qui a revele un
        # comportement malveillant ne s'annule pas parce qu'une autre,
        # dans un environnement different, n'a rien vu.
        def _note(t: dict) -> float:
            try:
                return float(t.get("malscore") or 0.0)
            except (TypeError, ValueError):
                return 0.0

        pire = max(taches, key=_note)
        malscore = _note(pire)

        familles = sorted({
            sanitize_text(str(f), max_len=60).text
            for t in taches
            for f in (t.get("detections") or ([t["malfamily"]] if t.get("malfamily") else []))
            if f
        })

        if malscore < _PLANCHER_NOTABLE and not familles:
            return self.clean(
                data={"tasks": len(taches), "verdict": malscore},
                evidence=[f"CAPE Sandbox : {len(taches)} detonation(s), "
                          f"aucun comportement notable (score {malscore:g}/10)."],
            )

        # Une famille nommee vaut davantage qu'un score seul : elle est
        # verifiable et elle ouvre le mapping MITRE de niveau 2.
        score = min(1.0, malscore / 10.0)
        if familles:
            score = max(score, 0.8)

        preuve = f"CAPE Sandbox : score de detonation {malscore:g}/10"
        if familles:
            preuve += f", famille identifiee : {', '.join(familles[:3])}"
        preuve += f" ({len(taches)} analyse(s) publique(s))."

        return self.ok(
            score=score,
            observed_at=parse_date(pire.get("added_on") or pire.get("started_on")),
            data={
                "tasks": len(taches),
                "threat_score": malscore,
                "malware_family": familles[0] if familles else None,
                "families": familles[:8],
                "environment": sanitize_text(
                    str(pire.get("machine") or ""), max_len=60).text or None,
                "file_type": sanitize_text(
                    str(pire.get("target") or ""), max_len=120).text or None,
            },
            # Les TTP ne sont pas deduites ici : la famille est transmise
            # a tools/mitre.py, qui les lit dans le bundle STIX local et
            # cite sa source. Aucune technique n'est inventee.
            evidence=[preuve],
        )
