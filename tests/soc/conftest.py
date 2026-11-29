"""Fixtures de la couche SOC.

Chaque test a sa propre base, son propre fichier de blocage, et un faux
moteur d'enrichissement : AUCUN test de ce dossier n'emet de requete reseau,
et aucun ne touche a l'etat reel de l'analyste.
"""
from __future__ import annotations

import pytest

import config
from config import IOCType, SourceLevel
from core import pipeline
from core.models import IOC, Analysis, SourceResult, Status
from soc import sinks, triage

# Alerte Wazuh realiste (champs reels d'une regle de serveur web).
WAZUH = {
    "timestamp": "2026-11-06T10:00:00.000+0000",
    "rule": {"level": 10, "id": "31151",
             "description": "Multiple web server 400 error codes from same source ip.",
             "groups": ["web", "accesslog", "attack"],
             "mitre": {"id": ["T1190"]}},
    "agent": {"id": "001", "name": "web01", "ip": "10.0.0.5"},
    "manager": {"name": "wazuh"},
    "id": "1730887200.1234",
    "full_log": ('185.220.101.5 - - [06/Nov/2026:10:00:00] "GET /x HTTP/1.1" 404 '
                 '"curl/7.1" callback http://evil-c2.example.org/gate.php'),
    "data": {"srcip": "185.220.101.5", "url": "/wp-login.php"},
    "location": "/var/log/nginx/access.log",
}


def wazuh(**surcharges) -> dict:
    import copy
    a = copy.deepcopy(WAZUH)
    for chemin, valeur in surcharges.items():
        cible = a
        *debut, fin = chemin.split("__")
        for p in debut:
            cible = cible[p]
        cible[fin] = valeur
    return a


def fausse_analyse(valeur: str, score: float = 0.0, confiance: float = 0.8,
                   degrade: bool = False, mitre=(), preuve: str = "",
                   autoritaire: bool = False) -> Analysis:
    kind = (IOCType.IP if valeur.replace(".", "").isdigit() else IOCType.DOMAIN)
    ioc = IOC(value=valeur, type=kind)
    resultats = [SourceResult(
        source=nom, level=SourceLevel.QUOTA_API, status=Status.OK,
        score=score / 100.0, evidence=[preuve or f"{nom} dit {score}"],
        data={"malware_family": "Emotet"} if score >= 80 else {})
        for nom in ("virustotal", "otx", "abuseipdb")]
    a = Analysis(ioc=ioc, score=score, confidence=confiance,
                 band=config.band_for_score(score)[0], results=resultats,
                 mitre_techniques=[{"id": t} for t in mitre])
    a.degraded = degrade
    if autoritaire:
        a.results.append(SourceResult(source="feodo", level=SourceLevel.LOCAL_FEED,
                                      status=Status.OK, score=0.95,
                                      evidence=["Feodo : C2 actif"]))
    return a


@pytest.fixture(autouse=True)
def base_soc(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "soc.db"))
    monkeypatch.setenv("SOC_BLOCKLIST_FILE", str(tmp_path / "blocklist.txt"))
    for nom in ("SOC_API_TOKEN", "SOC_API_TOKENS", "SOC_ALLOWED_HOSTS",
                "SOC_INTERNAL_NETWORKS", "SOC_INTERNAL_DOMAINS",
                "SOC_CRITICAL_ASSETS", "SOC_SENSITIVE_RULE_GROUPS",
                "SOC_SINK_NDJSON", "SOC_SINK_SYSLOG", "SOC_SINK_WEBHOOK",
                "SOC_SINK_WEBHOOK_SECRET", "SOC_THEHIVE_URL", "SOC_THEHIVE_KEY",
                "SOC_RESPONDER_WEBHOOK", "SOC_STORE_RAW", "SOC_SINK_MAX_TLP",
                "SOC_DEFAULT_TLP"):
        monkeypatch.delenv(nom, raising=False)
    # Pas de re-evaluation periodique pendant un test.
    monkeypatch.setenv("SOC_RESCORE_MINUTES", "0")


@pytest.fixture
def moteur(monkeypatch):
    """Remplace pipeline.analyze_ioc. `scores` : valeur -> score (defaut 0)."""
    class Faux:
        scores: dict = {}
        confiance: float = 0.8
        degrade: bool = False
        autoritaires: set = set()
        appels: list = []

    faux = Faux()
    faux.appels = []
    faux.autoritaires = set()

    async def analyze(raw, *, tlp=None, max_level=SourceLevel.QUOTA_API, **kw):
        faux.appels.append({"value": raw, "tlp": str(getattr(tlp, "value", tlp)),
                            "max_level": max_level})
        return fausse_analyse(raw, faux.scores.get(raw, 0.0), faux.confiance,
                              faux.degrade,
                              mitre=("T1071",) if faux.scores.get(raw, 0) >= 60 else (),
                              autoritaire=raw in faux.autoritaires)

    monkeypatch.setattr(pipeline, "analyze_ioc", analyze)
    return faux


@pytest.fixture(autouse=True)
async def nettoyage():
    yield
    await sinks.vider()
    await triage.runtime.arreter()
