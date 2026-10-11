"""Shodan — deux connecteurs distincts.

InternetDB (niveau 3) ne demande ni cle ni quota : ports, vulnerabilites
et etiquettes d'une adresse. Il permet d'enrichir toutes les analyses en
masse sans consommer le moindre credit.

L'API Shodan complete (niveau 5) consomme un credit par recherche : elle
n'est sollicitee que lorsque le detail est reellement necessaire.

Ces deux sources apportent du CONTEXTE, pas un verdict de malveillance :
leur poids est faible (5). Un serveur avec beaucoup de ports ouverts est
mal configure, pas forcement hostile.
"""
from __future__ import annotations

import config
from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

INTERNETDB = "https://internetdb.shodan.io"
SHODAN_API = "https://api.shodan.io"

# Ports frequemment associes a de l'infrastructure de commande et controle
# ou a des services qui ne devraient pas etre exposes publiquement.
_SUSPECT_PORTS = {
    23: "Telnet en clair", 445: "SMB expose", 3389: "RDP expose",
    5900: "VNC expose", 1433: "MSSQL expose", 3306: "MySQL expose",
    6379: "Redis sans authentification", 27017: "MongoDB expose",
    9200: "Elasticsearch expose", 11211: "Memcached expose",
    4444: "port Metasploit courant", 1080: "proxy SOCKS",
    50050: "Cobalt Strike (port par defaut)",
}


def _assess(ports: list[int], vulns: list[str], tags: list[str]) -> tuple[float, list[str]]:
    """Traduit un profil d'exposition en score de contexte."""
    notes: list[str] = []
    score = 0.0

    flagged = [p for p in ports if p in _SUSPECT_PORTS]
    if flagged:
        score += min(0.35, 0.09 * len(flagged))
        notes.append(
            "Ports sensibles exposes : "
            + ", ".join(f"{p} ({_SUSPECT_PORTS[p]})" for p in sorted(flagged)[:5])
            + "."
        )
    if 50050 in ports:
        score = max(score, 0.75)
        notes.append("Port 50050 ouvert : port par defaut d'un serveur Cobalt Strike.")

    if vulns:
        score += min(0.35, 0.05 * len(vulns))
        notes.append(
            f"{len(vulns)} vulnerabilite(s) connue(s) : "
            + ", ".join(sorted(vulns)[:5]) + "."
        )

    hostile_tags = {"malware", "c2", "compromised", "botnet", "phishing", "proxy"}
    hit = hostile_tags.intersection({t.lower() for t in tags})
    if hit:
        score = max(score, 0.7)
        notes.append("Etiquettes Shodan : " + ", ".join(sorted(hit)) + ".")

    if len(ports) > 25:
        notes.append(f"{len(ports)} ports ouverts : surface d'exposition tres large.")

    return min(1.0, score), notes


class InternetDBConnector(Connector):
    """Shodan InternetDB — sans cle, sans quota."""

    name = "shodan_internetdb"
    level = SourceLevel.FREE_API
    supports = {IOCType.IP}
    weight = 5
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        res = await client.get(
            f"{INTERNETDB}/{ioc.value}", source=self.name,
            level=self.level, gate=gate,
        )
        if res.status == 404:
            return self.clean(evidence=["InternetDB : adresse non indexee."])
        if not res.ok:
            return self.down(res.error or "InternetDB injoignable.")

        payload = res.json or {}
        ports = [int(p) for p in (payload.get("ports") or []) if str(p).isdigit()]
        vulns = [str(v) for v in (payload.get("vulns") or [])][:30]
        tags = [sanitize_text(str(t), max_len=30).text
                for t in (payload.get("tags") or [])][:15]
        hostnames = [sanitize_text(str(h), max_len=80).text
                     for h in (payload.get("hostnames") or [])][:10]

        score, notes = _assess(ports, vulns, tags)
        # InternetDB ne date pas ses reponses : ses champs se limitent a
        # cpes, hostnames, ip, ports, tags et vulns. Aucune date n'est donc
        # transmise au moteur, qui traitera l'observation comme actuelle
        # faute de mieux — et le dira dans la couverture temporelle.
        data = {
            "ports": sorted(ports)[:40],
            "port_count": len(ports),
            "vulns": vulns,
            "vuln_count": len(vulns),
            "tags": tags,
            "hostnames": hostnames,
        }
        if score > 0:
            return self.ok(score=score, data=data, evidence=notes)
        return self.clean(
            data=data,
            evidence=notes or ["InternetDB : exposition sans signal particulier."],
        )


class ShodanConnector(Connector):
    """API Shodan complete — consomme un credit par recherche."""

    name = "shodan"
    level = SourceLevel.QUOTA_API
    supports = {IOCType.IP}
    requires_key = True
    weight = 5
    cost = 1        # une unite de quota par interrogation
    rate_limit = config.RateLimit(per_minute=60, min_interval_s=1.0)

    def __init__(self) -> None:
        self.api_key = config.API_KEYS.shodan

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        res = await client.get(
            f"{SHODAN_API}/shodan/host/{ioc.value}",
            source=self.name, level=self.level, gate=gate,
            params={"key": self.api_key},
        )
        if res.status == 404:
            return self.clean(evidence=["Shodan : aucune information sur cet hote."])
        if not res.ok:
            return self.down(res.error or "Shodan injoignable.")

        payload = res.json or {}
        ports = [int(p) for p in (payload.get("ports") or []) if str(p).isdigit()]
        vulns = list((payload.get("vulns") or {}))[:30]
        tags = [sanitize_text(str(t), max_len=30).text
                for t in (payload.get("tags") or [])][:15]

        score, notes = _assess(ports, vulns, tags)
        # Shodan date ses scans : une exposition relevee il y a trois mois
        # ne vaut pas celle d'hier, et le moteur doit pouvoir en tenir
        # compte au lieu de tout traiter comme actuel.
        vu_le = parse_date(payload.get("last_update"))
        data = {
            "ports": sorted(ports)[:40],
            "port_count": len(ports),
            "vulns": vulns,
            "country": sanitize_text(payload.get("country_name") or "", max_len=60).text,
            "city": sanitize_text(payload.get("city") or "", max_len=60).text,
            "asn": sanitize_text(payload.get("asn") or "", max_len=20).text,
            "org": sanitize_text(payload.get("org") or "", max_len=80).text,
            "os": sanitize_text(payload.get("os") or "", max_len=40).text,
            "tags": tags,
        }
        if score > 0:
            return self.ok(score=score, observed_at=vu_le, data=data, evidence=notes)
        return self.clean(observed_at=vu_le, data=data,
                          evidence=notes or ["Shodan : exposition sans signal."])
