"""MXToolbox — verification de listes noires de messagerie. Niveau 2.

Avertissement de conception : MXToolbox rend ses resultats par script, et
la page renvoyee au premier appel ne contient pas encore les verdicts.
Le connecteur tente l'interface interne utilisee par le site, et se
declare en lecture partielle si elle n'est pas exploitable — conformement
a la regle n.6, plutot que de simuler un resultat.

Cette source est donc la moins fiable du dispositif. C'est assume : son
poids est faible (7) et son indisponibilite ne bloque rien.
"""
from __future__ import annotations

import config

import re

from config import IOCType
from core.http_client import client
from core.models import IOC, SourceResult
from core.tlp import TLPGate
from tools.scrapers.base import ScraperConnector

_LOOKUP = "https://mxtoolbox.com/api/v1/Lookup"
_PAGE = "https://mxtoolbox.com/SuperTool.aspx"


class MXToolboxConnector(ScraperConnector):
    # Bloque par le fournisseur — desactive par defaut.
    #
    # MXToolbox repond 401 sans authentification.
    #
    # Le connecteur est conserve : il documente la tentative et se
    # reactive d'une ligne si la politique change. Mais le laisser actif
    # produirait une source systematiquement en echec, ce qui pollue le
    # rapport sans rien apporter. Les listes noires qu'il agregeait sont
    # desormais interrogees directement par DNS — voir tools/apis/dnsbl.py.
    enabled = False

    name = "mxtoolbox"
    domain = "mxtoolbox.com"
    supports = {IOCType.IP, IOCType.DOMAIN}
    weight = 7
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        if not await self._allowed("/api/v1/Lookup"):
            return self.partial("robots.txt interdit l'acces.")

        res = await client.get(
            _LOOKUP, source=self.name, level=self.level, gate=gate,
            params={"command": "blacklist", "argument": ioc.value},
            headers={"Accept": "application/json", "Referer": _PAGE},
            max_wait=12.0,
        )
        if not res.ok:
            return self.partial(res.error or "interface interne indisponible")

        payload = res.json
        if not isinstance(payload, dict):
            # Repli : compter les mentions dans le HTML brut
            if res.text and "blacklist" in res.text.lower():
                listed = len(re.findall(r"\bListed\b", res.text))
                if listed:
                    return self.ok(
                        score=min(1.0, listed / 15.0),
                        data={"listings": listed},
                        evidence=[f"MXToolbox : {listed} liste(s) noire(s) positive(s)."],
                    )
            return self.partial("format de reponse non reconnu")

        failed = payload.get("Failed") or []
        passed = payload.get("Passed") or []
        warnings = payload.get("Warnings") or []
        total = len(failed) + len(passed) + len(warnings)

        if total == 0:
            return self.partial("aucun resultat de liste noire dans la reponse")

        names = []
        for entry in failed[:8]:
            name = entry.get("Name") if isinstance(entry, dict) else None
            if name:
                names.append(str(name)[:40])

        data = {
            "listed_count": len(failed),
            "checked_total": total,
            "blacklists": names,
        }
        note = f"MXToolbox : inscrit sur {len(failed)} liste(s) noire(s) sur {total} verifiees."
        if not failed:
            return self.clean(data=data, evidence=[note])
        return self.ok(score=min(1.0, len(failed) / total * 3.0),
                       data=data, evidence=[note])
