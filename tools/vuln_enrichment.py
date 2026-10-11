"""Enrichissement des vulnerabilites exposees.

Shodan InternetDB rend la liste des CVE associees a une adresse. Brute,
cette liste ne dit rien a un analyste : « CVE-2021-44228 » n'est pas une
information exploitable tant qu'on ignore si elle est reellement
exploitee et s'il existe un exploit public.

Ce module croise donc les CVE decouvertes avec trois referentiels :

  CISA KEV      la vulnerabilite est-elle ACTIVEMENT EXPLOITEE ?
                (feed local, reponse instantanee, signal le plus fort)
  Exploit-DB    existe-t-il un exploit public utilisable ?
                (feed local)
  NVD           quelle severite CVSS, et de quoi s'agit-il ?
                (API, plafonnee a 8 requetes, pour la lisibilite du rapport)

Le croisement s'execute APRES la collecte, parce qu'il depend de ce que
les sources ont rendu. Il produit un verdict de source a part entiere,
qui entre dans la formule comme les autres — et non un bonus applique en
douce au score.
"""
from __future__ import annotations

import logging

from config import SourceLevel
from core.models import IOC, SourceResult, Status
from core.tlp import TLPGate
from tools import feeds
from tools.apis import nvd

log = logging.getLogger("threat_intel.vuln")

# Une vulnerabilite au catalogue CISA KEV est exploitee en conditions
# reelles : ce n'est plus un risque theorique.
_SCORE_KEV = 0.8
_SCORE_KEV_RANSOMWARE = 0.92
_SCORE_EXPLOIT_PUBLIC = 0.5
_SCORE_VULN_ONLY = 0.15

# Les fiches NVD decorent le rapport, elles ne font pas le verdict : trois
# suffisent a qualifier le risque, et le temps total est borne (voir
# nvd.enrich_cves).
_MAX_NVD_LOOKUPS = 3
_BUDGET_NVD_S = 8.0


def _collect_cves(results: list[SourceResult]) -> list[str]:
    """Rassemble les CVE remontees par l'ensemble des sources."""
    found: list[str] = []
    for r in results:
        if not r.responded:
            continue
        for value in (r.data.get("vulns") or []):
            token = str(value).strip().upper()
            if nvd.is_cve(token) and token not in found:
                found.append(token)
    return found


async def enrich(ioc: IOC, results: list[SourceResult],
                 gate: TLPGate | None = None) -> list[SourceResult]:
    """Croise les CVE exposees avec KEV, Exploit-DB et le NVD.

    Retourne zero ou un SourceResult supplementaire. Ne leve jamais :
    l'enrichissement est un bonus, pas une dependance de l'analyse.
    """
    cves = _collect_cves(results)
    if not cves:
        return []

    try:
        kev_hits = feeds.kev_lookup(cves)
        edb_hits = feeds.exploitdb_lookup(cves)
    except Exception as exc:
        log.warning("Croisement des vulnerabilites impossible : %s",
                    type(exc).__name__)
        return []

    kev_ids = {h["cve"] for h in kev_hits}
    edb_ids = {h["cve"] for h in edb_hits}
    ransomware = [h for h in kev_hits
                  if str(h.get("ransomware", "")).lower().startswith("known")]

    # Le NVD n'est interroge que pour les CVE qui comptent : celles du
    # catalogue KEV d'abord, puis celles disposant d'un exploit public.
    prioritaires = (
        [c for c in cves if c in kev_ids]
        + [c for c in cves if c in edb_ids and c not in kev_ids]
    )
    details: list[dict] = []
    try:
        details = await nvd.enrich_cves(prioritaires, limit=_MAX_NVD_LOOKUPS,
                                        gate=gate, budget_s=_BUDGET_NVD_S)
    except Exception as exc:
        log.info("NVD indisponible : %s", type(exc).__name__)

    # --- Verdict -----------------------------------------------------
    if ransomware:
        score, statut = _SCORE_KEV_RANSOMWARE, Status.OK
    elif kev_hits:
        score, statut = _SCORE_KEV, Status.OK
    elif edb_hits:
        score, statut = _SCORE_EXPLOIT_PUBLIC, Status.OK
    else:
        score, statut = _SCORE_VULN_ONLY, Status.NOT_FOUND

    evidence: list[str] = []
    if kev_hits:
        noms = ", ".join(sorted(kev_ids)[:4])
        evidence.append(
            f"CISA KEV : {len(kev_hits)} vulnerabilite(s) ACTIVEMENT EXPLOITEE(S) "
            f"exposee(s) — {noms}."
        )
    if ransomware:
        evidence.append(
            f"{len(ransomware)} d'entre elles sont utilisees dans des campagnes "
            "de rancongiciel connues."
        )
    if edb_hits:
        total = sum(h["exploit_count"] for h in edb_hits)
        evidence.append(
            f"Exploit-DB : {total} exploit(s) public(s) disponible(s) pour "
            f"{len(edb_hits)} des vulnerabilites exposees."
        )
    if not kev_hits and not edb_hits:
        evidence.append(
            f"{len(cves)} vulnerabilite(s) exposee(s), aucune au catalogue "
            "d'exploitation active ni pourvue d'exploit public connu."
        )

    # Une vulnerabilite exposee dit que la machine est une VICTIME possible,
    # pas qu'elle est hostile. Le signal entre dans la formule (poids 10, et
    # silence abattu) parce qu'il eclaire le risque, mais il ne doit jamais
    # se lire comme une accusation : on le dit dans la preuve elle-meme.
    evidence.append(
        "Lecture : une vulnerabilite exposee designe une machine "
        "potentiellement compromise ou compromettable — pas un attaquant.")

    critiques = [d for d in details if (d.get("cvss_score") or 0) >= 9.0]
    if critiques:
        evidence.append(
            "Severite critique (CVSS >= 9) : "
            + ", ".join(f"{d['cve']} ({d['cvss_score']})" for d in critiques[:3])
            + "."
        )

    # Rattachement MITRE : l'exploitation d'une application exposee est
    # documentee sous T1190. Priorite 3 — c'est une deduction fondee sur
    # le service expose, pas une observation.
    mitre = ["T1190"] if (kev_hits or edb_hits) else []

    return [SourceResult(
        source="cisa_kev",
        level=SourceLevel.LOCAL_FEED,
        status=statut,
        score=score,
        data={
            "cves_exposed": cves[:30],
            "cve_count": len(cves),
            "kev_count": len(kev_hits),
            "kev_cves": sorted(kev_ids)[:15],
            "ransomware_linked": len(ransomware),
            "public_exploits": sum(h["exploit_count"] for h in edb_hits),
            "exploitdb_cves": sorted(edb_ids)[:15],
            "details": details[:8],
        },
        mitre=mitre,
        evidence=evidence,
    )]


def summarize(result: SourceResult) -> str:
    """Restitution textuelle, pour le terminal et le rapport."""
    d = result.data
    lines = [f"Vulnerabilites exposees : {d.get('cve_count', 0)}"]
    if d.get("kev_count"):
        lines.append(
            f"  ACTIVEMENT EXPLOITEES (CISA KEV) : {d['kev_count']} — "
            + ", ".join(d.get("kev_cves", [])[:5])
        )
    if d.get("ransomware_linked"):
        lines.append(
            f"  Liees a des rancongiciels : {d['ransomware_linked']}"
        )
    if d.get("public_exploits"):
        lines.append(f"  Exploits publics disponibles : {d['public_exploits']}")
    for detail in d.get("details", [])[:5]:
        sev = detail.get("severity") or "?"
        score = detail.get("cvss_score")
        lines.append(
            f"  {detail['cve']:<18} CVSS {score if score is not None else '?':<5} {sev}"
        )
        if detail.get("description"):
            lines.append(f"      {detail['description'][:110]}")
    return "\n".join(lines)
