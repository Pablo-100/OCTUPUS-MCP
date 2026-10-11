"""AlienVault OTX — renseignement communautaire. Niveau 4, cle gratuite illimitee.

Source privilegiee pour le rattachement MITRE ATT&CK : le champ
`attack_ids` des publications est renseigne EXPLICITEMENT par l'auteur.
L'information est donc declaree, pas deduite — c'est la priorite 1 de la
methode de rattachement (voir tools/mitre.py).
"""
from __future__ import annotations

import re
from collections import Counter

import config
from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

# Une technique s'ecrit T1071 ou T1071.001 ; TA0011 est une tactique.
_RE_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Fragments de nom des sources de validation d'OTX qui attestent une
# indicateur legitime.
_SOURCES_LEGITIMES = ("whitelist", "false_positive", "alexa", "majestic",
                      "umbrella", "tranco", "akamai")

# Seuil au-dela duquel l'union des publications cesse d'etre informative.
MAX_TECHNIQUES = 20

BASE = "https://otx.alienvault.com/api/v1/indicators"

_PATH = {
    IOCType.IP: "IPv4",
    IOCType.DOMAIN: "domain",
    IOCType.URL: "url",
    IOCType.HASH_MD5: "file",
    IOCType.HASH_SHA1: "file",
    IOCType.HASH_SHA256: "file",
}


class OTXConnector(Connector):
    name = "otx"
    level = SourceLevel.KEYED_API
    supports = set(_PATH)
    requires_key = True
    weight = 15
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=0.1)

    def __init__(self) -> None:
        self.api_key = config.API_KEYS.otx

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        section = _PATH[ioc.type]
        if ioc.type == IOCType.IP and ":" in ioc.value:
            section = "IPv6"

        res = await client.get(
            f"{BASE}/{section}/{ioc.value}/general",
            source=self.name, level=self.level, gate=gate,
            headers={"X-OTX-API-KEY": self.api_key or ""},
        )

        if res.status == 404:
            return self.clean(evidence=["OTX : indicateur inconnu."])
        if res.status in (401, 403):
            return self.down("OTX : cle API refusee.", kind="auth_required")
        if not res.ok:
            return self.down(res.error or "OTX injoignable.")

        payload = res.json or {}

        # OTX sait lui-meme quand un indicateur est legitime : le champ
        # `validation` porte les listes blanches (resolveurs, grands sites,
        # classements de popularite) qui l'ont reconnu. Un resolveur public
        # figure dans des centaines de publications — des analyses qui le
        # mentionnent, pas des accusations — et ce compte seul le faisait
        # passer pour malveillant (0,85). La liste blanche de la solution
        # n'etait qu'un emplatre sur ce symptome.
        validations = [
            v for v in (payload.get("validation") or [])
            if isinstance(v, dict) and any(
                m in str(v.get("source", "")).lower()
                for m in _SOURCES_LEGITIMES)
        ]
        if validations:
            # Libelles tires de NOTRE liste, pas du texte d'OTX : le mot
            # « whitelist » est lui-meme un motif d'injection pour le
            # neutralisateur, qui l'aurait remplace par [NEUTRALISE].
            noms = sorted({m for v in validations for m in _SOURCES_LEGITIMES
                           if m in str(v.get("source", "")).lower()})
            return self.clean(
                data={"validation": noms},
                evidence=["OTX : indicateur valide comme legitime par "
                          + ", ".join(noms) + "."],
            )

        info = payload.get("pulse_info") or {}
        pulses = info.get("pulses") or []
        count = int(info.get("count") or len(pulses))

        if count == 0:
            return self.clean(evidence=["OTX : aucune publication ne mentionne cet indicateur."])

        # Rattachement MITRE declare par les auteurs des publications.
        # On compte combien de publications INDEPENDANTES citent chaque
        # technique : une empreinte tres partagee (EICAR, par exemple)
        # apparait dans des dizaines de publications sans rapport entre
        # elles, dont l'union des attack_ids ne veut plus rien dire.
        citations: Counter[str] = Counter()
        tags: set[str] = set()
        adversaries: set[str] = set()
        newest = None

        for pulse in pulses[:40]:
            vues: set[str] = set()
            for attack in pulse.get("attack_ids") or []:
                tid = attack.get("id") if isinstance(attack, dict) else attack
                if not tid:
                    continue
                tid = str(tid).strip().upper()
                # TAxxxx est une tactique, pas une technique.
                if _RE_TECHNIQUE.match(tid):
                    vues.add(tid)
            citations.update(vues)
            for tag in (pulse.get("tags") or [])[:10]:
                tags.add(sanitize_text(str(tag), max_len=30).text)
            adv = pulse.get("adversary")
            if adv:
                adversaries.add(sanitize_text(str(adv), max_len=60).text)
            created = parse_date(pulse.get("created") or pulse.get("modified"))
            if created and (newest is None or created > newest):
                newest = created

        # Une seule publication peut etre le fait d'un contributeur isole ;
        # la convergence de plusieurs publications est bien plus probante.
        if count >= 10:
            score = 0.85
        elif count >= 5:
            score = 0.7
        elif count >= 2:
            score = 0.55
        else:
            score = 0.4

        # Au-dela de ce seuil, l'union n'est plus un rattachement : on
        # ne retient que les techniques citees par plusieurs publications.
        ecartees = 0
        if len(citations) > MAX_TECHNIQUES:
            convergentes = {t for t, n in citations.items() if n >= 2}
            if len(convergentes) > MAX_TECHNIQUES:
                convergentes = {
                    t for t, _ in citations.most_common(MAX_TECHNIQUES)}
            ecartees = len(citations) - len(convergentes)
            techniques = convergentes
        else:
            techniques = set(citations)

        pulse_names = [
            sanitize_text(str(p.get("name", "")), max_len=70).text
            for p in pulses[:3] if p.get("name")
        ]

        return self.ok(
            score=score, observed_at=newest,
            data={
                "pulse_count": count,
                "pulse_names": pulse_names,
                "tags": sorted(tags)[:12],
                "adversaries": sorted(adversaries)[:5],
                "attack_ids": sorted(techniques),
            },
            mitre=sorted(techniques),
            evidence=[
                f"OTX : mentionne dans {count} publication(s) communautaire(s)"
                + (f", attribue a {', '.join(sorted(adversaries)[:2])}" if adversaries else "")
                + "."
                + (f" {ecartees} technique(s) citee(s) par une seule publication "
                   f"ont ete ecartee(s) : sur un indicateur aussi partage, "
                   f"l'union des rattachements ne designe plus rien."
                   if ecartees else "")
            ],
        )
