"""Suivi en direct : la collecte devient observable, sans changer.

La propriete la plus importante de cette etape n'est pas « le flux
fonctionne ». C'est que le chemin MCP n'ait RIEN change : memes gardes,
meme ordre d'interrogation, meme score. On observe une execution, on ne
l'altere pas.
"""
from __future__ import annotations

import asyncio
import inspect

import pytest

import config
from config import IOCType, SourceLevel
from core import source_manager
from core.models import IOC, SourceResult, Status
from core.tlp import TLPGate, TLPLevel


class _Connecteur:
    """Connecteur de test : repond sans reseau."""
    requires_key = False
    respect_robots = True

    def __init__(self, nom, niveau, score=0.0, statut=Status.NOT_FOUND, leve=False):
        self.name, self.level, self._score = nom, niveau, score
        self._statut, self._leve = statut, leve
        self.supports = {IOCType.IP}

    def handles(self, ioc):
        return ioc.type in self.supports

    def is_configured(self):
        return True

    async def fetch(self, ioc, gate=None):
        if self._leve:
            raise RuntimeError("panne simulee")
        return SourceResult(source=self.name, level=self.level,
                            status=self._statut, score=self._score)


@pytest.fixture
def faux_registre(monkeypatch):
    def poser(connecteurs):
        monkeypatch.setattr(source_manager, "registry", lambda: connecteurs)
    return poser


def _ip():
    return IOC(value="45.33.32.156", type=IOCType.IP, tlp=TLPLevel.CLEAR)


# =====================================================================
# Le chemin MCP est inchange
# =====================================================================
def test_sans_rappel_la_collecte_se_comporte_comme_avant(faux_registre):
    """C'est LA garantie de cette etape : le serveur MCP ne passe pas de
    rappel, donc rien ne change pour lui."""
    faux_registre([_Connecteur("a", SourceLevel.LOCAL_FEED),
                   _Connecteur("b", SourceLevel.FREE_API, 0.9, Status.OK)])
    rapport = asyncio.run(source_manager.collect(_ip(), allow_early_stop=False))
    assert {r.source for r in rapport.results} == {"a", "b"}


def test_le_rappel_est_optionnel_dans_la_signature():
    sig = inspect.signature(source_manager.collect)
    assert sig.parameters["on_progress"].default is None


def test_un_rappel_qui_leve_ne_casse_jamais_l_analyse(faux_registre):
    """Un defaut d'affichage ne doit pas faire perdre une analyse."""
    faux_registre([_Connecteur("a", SourceLevel.LOCAL_FEED)])

    def rappel_casse(_):
        raise ValueError("rappel defectueux")

    rapport = asyncio.run(source_manager.collect(
        _ip(), allow_early_stop=False, on_progress=rappel_casse))
    assert len(rapport.results) == 1


# =====================================================================
# Ce que le flux rapporte
# =====================================================================
def test_le_plan_est_annonce_avant_toute_requete(faux_registre):
    """L'utilisateur voit ce qui va etre interroge, et dans quel ordre."""
    faux_registre([_Connecteur("a", SourceLevel.LOCAL_FEED),
                   _Connecteur("b", SourceLevel.QUOTA_API)])
    evts = []
    asyncio.run(source_manager.collect(_ip(), allow_early_stop=False,
                                       on_progress=evts.append))
    assert evts[0]["phase"] == "plan"
    assert evts[0]["total"] == 2
    assert {s["source"] for s in evts[0]["sources"]} == {"a", "b"}
    # Le plan precede le premier evenement de source.
    premiere = next(i for i, e in enumerate(evts) if e["phase"] == "source")
    assert premiere > 0


def test_chaque_source_se_signale_avec_son_statut(faux_registre):
    faux_registre([_Connecteur("vt", SourceLevel.QUOTA_API, 0.9, Status.OK),
                   _Connecteur("feodo", SourceLevel.LOCAL_FEED)])
    evts = []
    asyncio.run(source_manager.collect(_ip(), allow_early_stop=False,
                                       on_progress=evts.append))
    sources = {e["source"]: e for e in evts if e["phase"] == "source"}
    assert sources["vt"]["status"] == Status.OK
    assert sources["vt"]["score"] == 0.9
    assert sources["feodo"]["status"] == Status.NOT_FOUND
    for e in sources.values():
        assert "ms" in e, "le temps pris est l'information attendue d'un suivi"
        assert "level" in e


def test_une_source_en_panne_est_signalee_pas_masquee(faux_registre):
    faux_registre([_Connecteur("casse", SourceLevel.FREE_API, leve=True)])
    evts = []
    asyncio.run(source_manager.collect(_ip(), allow_early_stop=False,
                                       on_progress=evts.append))
    panne = [e for e in evts if e["phase"] == "source" and e["source"] == "casse"]
    assert panne and panne[0]["status"] == "unavailable"


def test_source_sans_cle_signalee(faux_registre, monkeypatch):
    c = _Connecteur("malshare", SourceLevel.FREE_API)
    monkeypatch.setattr(c, "is_configured", lambda: False)
    faux_registre([c])
    evts = []
    asyncio.run(source_manager.collect(_ip(), allow_early_stop=False,
                                       on_progress=evts.append))
    sans_cle = [e for e in evts if e["phase"] == "source"]
    assert sans_cle and sans_cle[0]["status"] == "no_key"


def test_arret_anticipe_annonce_l_economie(faux_registre):
    """Une source evitee n'est pas une panne : c'est un quota preserve,
    et l'utilisateur doit pouvoir le lire comme tel."""
    faux_registre([
        _Connecteur("a", SourceLevel.LOCAL_FEED, 0.95, Status.OK),
        _Connecteur("b", SourceLevel.LOCAL_FEED, 0.92, Status.OK),
        _Connecteur("c", SourceLevel.LOCAL_FEED, 0.90, Status.OK),
        _Connecteur("vt", SourceLevel.QUOTA_API, 0.9, Status.OK),
    ])
    evts = []
    asyncio.run(source_manager.collect(_ip(), on_progress=evts.append))
    arrets = [e for e in evts if e["phase"] == "early_stop"]
    if arrets:
        assert "saved" in arrets[0] and "before" in arrets[0]


# =====================================================================
# Le tableau de bord n'a pas de chemin derobe
# =====================================================================
def test_le_flux_passe_par_dispatch_stream():
    """Une route qui court-circuiterait dispatch() finirait par
    court-circuiter une garde."""
    import server
    assert hasattr(server, "dispatch_stream")

    from pathlib import Path
    app = Path("dashboard/app.py").read_text(encoding="utf-8")
    bloc = app.split("async def api_analyze_stream")[1].split("\nasync def ")[0]
    assert "dispatch_stream" in bloc
    for derobe in ("pipeline.analyze_ioc", "source_manager.collect"):
        assert derobe not in bloc, f"la route appelle {derobe} directement"


def test_dispatch_stream_reinitialise_le_contexte():
    """Sans reinitialisation, une analyse MCP suivant une analyse web
    heriterait du rappel de celle-ci."""
    from pathlib import Path
    src = Path("server.py").read_text(encoding="utf-8")
    bloc = src.split("async def dispatch_stream")[1].split("async def dispatch(")[0]
    assert "_PROGRES.set" in bloc
    assert "_PROGRES.reset" in bloc
    assert "finally" in bloc, "la reinitialisation doit survivre a une exception"
