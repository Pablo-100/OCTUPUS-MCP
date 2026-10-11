"""VirusTotal API v3 — niveau 5, quota strict (4 req/min, 500/jour).

Poids le plus eleve du systeme (25) : VirusTotal agrege plus de soixante-dix
moteurs antivirus, c'est deja un consensus a lui seul.

IMPORTANT — aucun fichier n'est jamais televerse (REQ-S-01). Seule
l'empreinte est soumise, via le point d'entree /files/{hash}. Le point
d'entree de depot de fichier existe dans l'API : il n'est pas utilise, et
aucun code du projet ne l'appelle.
"""
from __future__ import annotations

import base64

import config
from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

BASE = "https://www.virustotal.com/api/v3"


def _url_id(url: str) -> str:
    """Identifiant VirusTotal d'une URL : base64url sans remplissage."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotalConnector(Connector):
    name = "virustotal"
    level = SourceLevel.QUOTA_API
    supports = {
        IOCType.IP, IOCType.DOMAIN, IOCType.URL,
        IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256,
    }
    requires_key = True
    # Poids le plus fort du projet : un consensus de plusieurs
    # dizaines de moteurs, pas l'avis d'un seul editeur.
    weight = 25
    cost = 1        # une unite de quota par interrogation
    # Quatre requetes par minute sur le palier gratuit : c'est la
    # fenetre glissante qui le garantit. L'intervalle minimal n'est
    # la que par politesse — l'allonger revenait a s'interdire la
    # rafale que le fournisseur autorise.
    rate_limit = config.RateLimit(per_minute=4, per_day=500, min_interval_s=1.0)

    def __init__(self) -> None:
        self.api_key = config.API_KEYS.virustotal

    def _endpoint(self, ioc: IOC) -> str:
        if ioc.type == IOCType.IP:
            return f"{BASE}/ip_addresses/{ioc.value}"
        if ioc.type == IOCType.DOMAIN:
            return f"{BASE}/domains/{ioc.value}"
        if ioc.type == IOCType.URL:
            return f"{BASE}/urls/{_url_id(ioc.value)}"
        return f"{BASE}/files/{ioc.value}"

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        res = await client.get(
            self._endpoint(ioc), source=self.name, level=self.level, gate=gate,
            headers={"x-apikey": self.api_key or "", "Accept": "application/json"},
            max_wait=25.0,
        )

        if res.status == 404:
            return self.clean(evidence=["VirusTotal : objet inconnu de la base."])
        if res.status == 401:
            return self.down("VirusTotal : cle API refusee.", kind="auth_required")
        if res.status == 429:
            return self.down("VirusTotal : quota epuise (429).", kind="quota_exceeded")
        if not res.ok:
            return self.down(res.error or "VirusTotal injoignable.")

        attrs = ((res.json or {}).get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = malicious + suspicious + harmless + undetected

        if total == 0:
            return self.clean(evidence=["VirusTotal : aucun moteur n'a analyse cet objet."])

        # Normalisation : un moteur « suspect » compte pour moitie d'un
        # moteur « malveillant ». Le rapport est ramene dans [0, 1].
        score = (malicious + 0.5 * suspicious) / total

        observed = parse_date(
            attrs.get("last_analysis_date") or attrs.get("last_modification_date")
        )

        data = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "engines_total": total,
            "reputation": attrs.get("reputation"),
        }

        # Champs contextuels, tous neutralises avant de sortir du connecteur
        for key, src in (
            ("country", "country"), ("asn", "asn"),
            ("as_owner", "as_owner"), ("file_type", "type_description"),
            ("meaningful_name", "meaningful_name"),
        ):
            value = attrs.get(src)
            if value is not None:
                data[key] = sanitize_text(str(value), max_len=80).text

        families = [
            sanitize_text(str(v.get("suggested_threat_label", "")), max_len=60).text
            for v in [attrs.get("popular_threat_classification") or {}]
            if v.get("suggested_threat_label")
        ]
        if families:
            data["malware_family"] = families[0]

        if score > 0:
            label = f"{malicious} moteur(s) sur {total} classent cet objet malveillant"
            if suspicious:
                label += f", {suspicious} le jugent suspect"
            return self.ok(score=score, observed_at=observed, data=data,
                           evidence=[f"VirusTotal : {label}."])

        return self.clean(
            observed_at=observed, data=data,
            evidence=[f"VirusTotal : aucune detection sur {total} moteurs."],
        )
