"""NVD — enrichissement des vulnerabilites. Niveau 3, sans cle.

Ce module n'est pas un connecteur d'IOC : aucune adresse ni empreinte ne
s'y recherche. Il sert a enrichir les identifiants CVE remontes par
Shodan InternetDB ou par le catalogue CISA KEV, pour qu'un rapport
n'affiche pas un simple « CVE-2021-44228 » sans dire de quoi il retourne.

Le debit est volontairement bas (5 requetes/minute) : le NVD demande aux
consommateurs sans cle de rester en deca de ce seuil.
"""
from __future__ import annotations

import re

from config import SourceLevel
from cache.database import get_cache
from core.http_client import client
from core.sanitizer import sanitize_text

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

_CVE_TTL = 30 * 86400  # une fiche CVE publiee ne change quasiment plus


def is_cve(value: str) -> bool:
    return bool(_RE_CVE.match(str(value).strip()))


def _severity_from_metrics(metrics: dict) -> tuple[str, float | None]:
    """Extrait la severite CVSS, en privilegiant la version la plus recente."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        data = entries[0].get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entries[0].get("baseSeverity") or ""
        if score is not None:
            return str(severity).upper(), float(score)
    return "", None


async def lookup_cve(cve_id: str) -> dict | None:
    """Fiche resumee d'un CVE, ou None si introuvable.

    Le resultat est mis en cache 30 jours : interroger le NVD pour la
    meme CVE a chaque analyse serait du gaspillage, et le contenu d'une
    fiche publiee ne bouge pratiquement plus.
    """
    cve_id = str(cve_id).strip().upper()
    if not is_cve(cve_id):
        return None

    cache = get_cache()
    cached = cache.get(cve_id, "nvd")
    if cached is not None:
        return cached[0]

    res = await client.get(
        ENDPOINT, source="nvd", level=SourceLevel.FREE_API,
        params={"cveId": cve_id}, max_wait=10.0,
    )
    if not res.ok:
        return None

    vulns = (res.json or {}).get("vulnerabilities") or []
    if not vulns:
        return None

    cve = vulns[0].get("cve") or {}
    descriptions = cve.get("descriptions") or []
    english = next(
        (d.get("value") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value") if descriptions else "",
    )
    severity, score = _severity_from_metrics(cve.get("metrics") or {})

    record = {
        "cve": cve_id,
        "published": cve.get("published"),
        "severity": severity,
        "cvss_score": score,
        "description": sanitize_text(english or "", max_len=300).text,
    }
    cache.set(cve_id, "nvd", record, ttl=_CVE_TTL)
    return record


async def enrich_cves(cve_ids: list[str], *, limit: int = 8) -> list[dict]:
    """Enrichit une liste de CVE, en bornant le nombre de requetes.

    La borne evite qu'un hote exposant quarante vulnerabilites ne declenche
    quarante requetes a 6 secondes d'intervalle : les plus severes suffisent
    a qualifier le risque.
    """
    out: list[dict] = []
    for cve_id in list(dict.fromkeys(cve_ids))[:limit]:
        record = await lookup_cve(cve_id)
        if record:
            out.append(record)
    out.sort(key=lambda r: r.get("cvss_score") or 0.0, reverse=True)
    return out
