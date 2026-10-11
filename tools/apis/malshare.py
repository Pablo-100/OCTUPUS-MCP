"""MalShare — depot public d'echantillons de malware. Niveau 3.

MalShare est un depot communautaire : un fichier qui s'y trouve a ete
soumis par quelqu'un comme etant un echantillon de malware. C'est une
information utile mais faible a elle seule — la presence dans un depot
n'est pas un verdict de moteur. Le poids de la source le traduit.

REQ-S-01 — le point important
-----------------------------
MalShare expose une action `upload` et une action `download`. Aucune des
deux n'est appelee ici, et aucun code du projet ne les appelle. Ce
connecteur n'envoie que l'empreinte, et ne recupere que des metadonnees.
Telecharger un echantillon depuis le poste d'analyse serait a la fois
inutile a la notation et contraire au perimetre passif du projet.

La cle est gratuite (inscription sur malshare.com). Sans cle, le
connecteur se declare simplement non configure : c'est une absence
signalee, pas une panne.
"""
from __future__ import annotations

import config

from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date
from config import API_KEYS

ENDPOINT = "https://malshare.com/api.php"


class MalshareConnector(Connector):
    name = "malshare"
    level = SourceLevel.FREE_API
    supports = {IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256}
    requires_key = True
    weight = 7
    cost = 0
    rate_limit = config.RateLimit(per_day=2000, min_interval_s=1.0)

    def __init__(self) -> None:
        self.api_key = getattr(API_KEYS, "malshare", None)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        res = await client.get(
            ENDPOINT, source=self.name, level=self.level, gate=gate,
            params={
                "api_key": self.api_key,
                "action": "details",
                "hash": ioc.value,
            },
            headers={"Accept": "application/json"},
        )
        if not res.ok:
            return self.down(res.error or "MalShare injoignable.")

        corps = res.json
        # L'API repond en texte brut quand l'empreinte est inconnue.
        if not isinstance(corps, dict):
            texte = (res.text or "").strip().lower()
            if "not found" in texte or "sample not found" in texte or not texte:
                return self.clean(
                    evidence=["MalShare : empreinte absente du depot."])
            if "invalid api key" in texte or "account" in texte:
                return self.down("MalShare : cle refusee.", kind="auth_required")
            return self.down("MalShare : reponse inattendue.")

        if corps.get("ERROR") or corps.get("error"):
            message = str(corps.get("ERROR") or corps.get("error"))
            if "not found" in message.lower():
                return self.clean(
                    evidence=["MalShare : empreinte absente du depot."])
            return self.down(f"MalShare : {sanitize_text(message, max_len=120).text}")

        sha256 = corps.get("sha256") or corps.get("SHA256")
        if not sha256:
            return self.clean(evidence=["MalShare : aucune fiche pour cette empreinte."])

        # Les sources antivirus jointes, quand elles existent, sont la
        # partie probante de la fiche. La seule presence dans le depot
        # reste un indice modere.
        sources = corps.get("SOURCES") or corps.get("sources") or []
        if isinstance(sources, str):
            sources = [sources]
        familles = [f for f in (corps.get("F_TYPE"), corps.get("file_type")) if f]

        score = 0.75 if sources else 0.55
        preuve = ("MalShare : echantillon present dans le depot public"
                  + (f", {len(sources)} source(s) de distribution connue(s)."
                     if sources else "."))

        return self.ok(
            score=score,
            observed_at=parse_date(corps.get("added") or corps.get("date")),
            data={
                "sha256": sha256,
                "md5": corps.get("md5") or corps.get("MD5"),
                "sha1": corps.get("sha1") or corps.get("SHA1"),
                "file_type": sanitize_text(str(familles[0]) if familles else "",
                                           max_len=60).text or None,
                "file_name": sanitize_text(
                    str((corps.get("FILENAMES") or [""])[0]
                        if isinstance(corps.get("FILENAMES"), list)
                        else corps.get("FILENAMES") or ""), max_len=120).text or None,
                "sources": [sanitize_text(str(s), max_len=120).text
                            for s in sources[:8]],
            },
            evidence=[preuve],
        )
