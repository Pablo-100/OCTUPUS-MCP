"""Croisement des vulnerabilites exposees avec CISA KEV et Exploit-DB.

Une liste brute de CVE ne dit rien a un analyste. Ce qui compte est de
savoir si la vulnerabilite est ACTIVEMENT EXPLOITEE et s'il existe un
exploit public. Ces tests verifient que le croisement produit le bon
verdict et, surtout, qu'il ne se substitue jamais aux sources.
"""
from __future__ import annotations

import pytest

from config import IOCType, SourceLevel
from core.models import IOC, SourceResult, Status
from core.tlp import TLPLevel
from tools import correlator, vuln_enrichment


def _ioc() -> IOC:
    return IOC(value="45.33.32.156", type=IOCType.IP, tlp=TLPLevel.CLEAR)


def _internetdb(vulns: list[str]) -> SourceResult:
    return SourceResult(
        source="shodan_internetdb", level=SourceLevel.FREE_API,
        status=Status.OK if vulns else Status.NOT_FOUND,
        score=0.1, data={"vulns": vulns, "ports": [80, 443]},
    )


# ---------------------------------------------------------------------
# Extraction des CVE
# ---------------------------------------------------------------------
def test_aucune_cve_aucun_enrichissement():
    assert vuln_enrichment._collect_cves([_internetdb([])]) == []


def test_cve_extraites_et_normalisees():
    src = _internetdb(["cve-2021-44228", "CVE-2017-0144", "pas-une-cve"])
    cves = vuln_enrichment._collect_cves([src])
    assert cves == ["CVE-2021-44228", "CVE-2017-0144"]


def test_cve_dedupliquees_entre_sources():
    a = _internetdb(["CVE-2021-44228"])
    b = SourceResult(source="shodan", level=SourceLevel.QUOTA_API,
                     status=Status.OK, score=0.2,
                     data={"vulns": ["CVE-2021-44228", "CVE-2014-0160"]})
    assert vuln_enrichment._collect_cves([a, b]) == [
        "CVE-2021-44228", "CVE-2014-0160"
    ]


def test_source_muette_ignoree():
    muette = SourceResult.unavailable("shodan_internetdb",
                                      SourceLevel.FREE_API, "timeout")
    muette.data = {"vulns": ["CVE-2021-44228"]}
    assert vuln_enrichment._collect_cves([muette]) == []


# ---------------------------------------------------------------------
# Verdict du croisement
# ---------------------------------------------------------------------
@pytest.mark.asyncio
async def test_sans_cve_aucun_resultat_produit():
    out = await vuln_enrichment.enrich(_ioc(), [_internetdb([])])
    assert out == []


@pytest.mark.asyncio
async def test_kev_produit_un_verdict_fort(monkeypatch):
    """Une vulnerabilite au catalogue KEV est exploitee en conditions reelles."""
    monkeypatch.setattr(vuln_enrichment.feeds, "kev_lookup", lambda c: [
        {"cve": "CVE-2021-44228", "vendor": "Apache", "product": "Log4j",
         "name": "Log4Shell", "date_added": "2021-12-10", "ransomware": "Known"},
    ])
    monkeypatch.setattr(vuln_enrichment.feeds, "exploitdb_lookup", lambda c: [])

    async def _pas_de_nvd(ids, limit=8):
        return []
    monkeypatch.setattr(vuln_enrichment.nvd, "enrich_cves", _pas_de_nvd)

    out = await vuln_enrichment.enrich(_ioc(), [_internetdb(["CVE-2021-44228"])])
    assert len(out) == 1
    res = out[0]
    assert res.source == "cisa_kev"
    assert res.status == Status.OK
    # Lien avec un rancongiciel : le verdict le plus severe
    assert res.score >= 0.9
    assert "T1190" in res.mitre
    assert any("ACTIVEMENT EXPLOITEE" in e for e in res.evidence)
    assert any("rancongiciel" in e for e in res.evidence)


@pytest.mark.asyncio
async def test_exploit_public_sans_kev(monkeypatch):
    monkeypatch.setattr(vuln_enrichment.feeds, "kev_lookup", lambda c: [])
    monkeypatch.setattr(vuln_enrichment.feeds, "exploitdb_lookup", lambda c: [
        {"cve": "CVE-2014-0160", "exploit_count": 3, "exploitdb_ids": ["1", "2", "3"]},
    ])

    async def _pas_de_nvd(ids, limit=8):
        return []
    monkeypatch.setattr(vuln_enrichment.nvd, "enrich_cves", _pas_de_nvd)

    out = await vuln_enrichment.enrich(_ioc(), [_internetdb(["CVE-2014-0160"])])
    res = out[0]
    assert res.status == Status.OK
    assert 0.4 <= res.score <= 0.6
    assert any("Exploit-DB" in e for e in res.evidence)


@pytest.mark.asyncio
async def test_vulnerabilite_sans_exploitation_connue(monkeypatch):
    """Exposer une CVE theorique n'est pas la meme chose qu'etre attaque."""
    monkeypatch.setattr(vuln_enrichment.feeds, "kev_lookup", lambda c: [])
    monkeypatch.setattr(vuln_enrichment.feeds, "exploitdb_lookup", lambda c: [])

    async def _pas_de_nvd(ids, limit=8):
        return []
    monkeypatch.setattr(vuln_enrichment.nvd, "enrich_cves", _pas_de_nvd)

    out = await vuln_enrichment.enrich(_ioc(), [_internetdb(["CVE-2099-0001"])])
    res = out[0]
    assert res.status == Status.NOT_FOUND
    assert res.score < 0.2
    assert res.mitre == []


@pytest.mark.asyncio
async def test_panne_du_croisement_ne_casse_rien(monkeypatch):
    """L'enrichissement est un bonus, jamais une dependance."""
    def _explose(cves):
        raise RuntimeError("feed corrompu")
    monkeypatch.setattr(vuln_enrichment.feeds, "kev_lookup", _explose)

    out = await vuln_enrichment.enrich(_ioc(), [_internetdb(["CVE-2021-44228"])])
    assert out == []


# ---------------------------------------------------------------------
# Integration dans le score
# ---------------------------------------------------------------------
def test_le_croisement_entre_dans_la_formule():
    """Le verdict KEV est une source, pas un bonus applique en douce.

    Il doit donc apparaitre dans la decomposition du score, avec son
    poids, comme n'importe quelle autre source.
    """
    kev = SourceResult(
        source="cisa_kev", level=SourceLevel.LOCAL_FEED, status=Status.OK,
        score=0.8, data={"kev_count": 1}, mitre=["T1190"],
    )
    analysis = correlator.correlate(_ioc(), [_internetdb(["CVE-2021-44228"]), kev])

    contributions = analysis.__dict__["_computation"]["contributions"]
    noms = {c["source"] for c in contributions}
    assert "cisa_kev" in noms
    entree = next(c for c in contributions if c["source"] == "cisa_kev")
    assert entree["weight"] == 10        # poids declare dans config
    assert entree["contribution_points"] > 0


def test_restitution_lisible():
    res = SourceResult(
        source="cisa_kev", level=SourceLevel.LOCAL_FEED, status=Status.OK,
        score=0.8,
        data={
            "cve_count": 3, "kev_count": 1, "kev_cves": ["CVE-2021-44228"],
            "ransomware_linked": 1, "public_exploits": 5,
            "details": [{"cve": "CVE-2021-44228", "cvss_score": 10.0,
                         "severity": "CRITICAL",
                         "description": "Apache Log4j2 JNDI features..."}],
        },
    )
    texte = vuln_enrichment.summarize(res)
    assert "CVE-2021-44228" in texte
    assert "ACTIVEMENT EXPLOITEES" in texte
    assert "10.0" in texte
