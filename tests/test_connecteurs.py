"""Contrat commun des connecteurs d'API — la nature d'un echec.

Une source qui ne repond pas ne pese sur aucun score : le calcul se fait
sur celles qui ont repondu, et la question est reglee. Mais toutes les
absences ne se valent pas du point de vue de l'exploitant :

  injoignable     le site est tombe. Il repassera. Rien a faire.
  refus d'acces   la plateforme exige desormais une cle. Cela ne
                  repassera JAMAIS sans qu'un humain en fournisse une.
  quota epuise    la cle est valide, le forfait est consomme. Cela
                  repassera a la periode suivante.

Confondues, ces trois situations produisent le meme message — « source
indisponible » — et plusieurs plateformes autrefois ouvertes restent donc
muettes pendant des mois sans que personne ne comprenne pourquoi. La
distinction ne change aucun score : elle designe qui doit agir, et quand.

Ces tests s'executent hors ligne : aucune requete reelle n'est emise.
"""
from __future__ import annotations

import asyncio

import pytest

from config import IOCType, SourceLevel
from core.http_client import HTTPResult
from core.models import IOC, Status
from tools.apis.base import Connector


@pytest.fixture
def sans_cache(monkeypatch):
    class _Muet:
        def get(self, *a, **k):
            return None

        def set(self, *a, **k):
            return None

        def log_query(self, *a, **k):
            return None

    import tools.apis.base as base
    monkeypatch.setattr(base, "get_cache", lambda **k: _Muet())


class _Sonde(Connector):
    """Connecteur minimal : sert uniquement a observer `down()`."""

    name = "sonde"
    level = SourceLevel.FREE_API
    supports = {IOCType.IP}

    async def _fetch(self, ioc, gate):        # pragma: no cover - inutilise
        return self.clean()


# ---------------------------------------------------------------------
# La lecture du code de reponse
# ---------------------------------------------------------------------
@pytest.mark.parametrize("message, attendu", [
    ("HTTP 401", "auth_required"),
    ("HTTP 403", "auth_required"),
    ("HTTP 429", "quota_exceeded"),
    ("HTTP 500", None),
    ("HTTP 503", None),
    ("site injoignable", None),
    ("delai depasse apres 14013 ms", None),
    ("requete 4291 abandonnee", None),
])
def test_le_code_de_reponse_nomme_la_nature_de_l_echec(message, attendu):
    """Les deux derniers cas sont le piege : un nombre n'est pas un code.

    Sans bornes de mot, « 14013 ms » contient « 401 » et « 4291 »
    contient « 429 » : une panne banale se serait presentee comme un
    refus d'acces, et l'exploitant serait parti chercher une cle qui ne
    manquait pas.
    """
    resultat = _Sonde().down(message)
    assert resultat.status == Status.UNAVAILABLE
    assert resultat.data.get("failure_kind") == attendu


def test_une_nature_declaree_l_emporte_sur_la_lecture_du_message():
    """Un connecteur qui sait n'a pas a etre devine.

    Plusieurs connecteurs reconnaissent le refus eux-memes et ecrivent un
    message en francais, sans code chiffre. Leur diagnostic doit passer.
    """
    resultat = _Sonde().down("Service : cle API refusee.",
                             kind="auth_required")
    assert resultat.data.get("failure_kind") == "auth_required"


def test_aucune_nature_ne_change_le_poids_d_une_source():
    """Garantie centrale : classer un echec ne classe pas un verdict."""
    for message in ("HTTP 401", "HTTP 429", "HTTP 503"):
        r = _Sonde().down(message)
        assert r.responded is False
        assert r.score == 0.0


# ---------------------------------------------------------------------
# Les connecteurs reels qui reconnaissent eux-memes le refus
# ---------------------------------------------------------------------
def _fetch(monkeypatch, Classe, reponse, ioc):
    import core.http_client as hc

    async def _reponse(*a, **k):
        return reponse

    monkeypatch.setattr(hc.client, "get", _reponse)
    monkeypatch.setattr(hc.client, "post", _reponse)
    return asyncio.run(Classe().fetch(ioc))


CAS = [
    ("tools.apis.abuseipdb", "AbuseIPDBConnector", IOCType.IP, "1.2.3.4"),
    ("tools.apis.virustotal", "VirusTotalConnector", IOCType.IP, "1.2.3.4"),
    ("tools.apis.greynoise", "GreyNoiseConnector", IOCType.IP, "1.2.3.4"),
    ("tools.apis.otx", "OTXConnector", IOCType.IP, "1.2.3.4"),
]


@pytest.mark.parametrize("module, classe, type_ioc, valeur", CAS)
def test_une_cle_refusee_se_declare_comme_telle(monkeypatch, sans_cache,
                                                module, classe, type_ioc,
                                                valeur):
    import importlib
    Classe = getattr(importlib.import_module(module), classe)
    r = _fetch(monkeypatch, Classe,
               HTTPResult(ok=False, status=401, error="HTTP 401"),
               IOC(value=valeur, type=type_ioc))
    assert r.status == Status.UNAVAILABLE
    assert r.data.get("failure_kind") == "auth_required", (
        f"{classe} presente une cle refusee comme une panne passagere")


@pytest.mark.parametrize("module, classe, type_ioc, valeur", CAS[:3])
def test_un_quota_epuise_se_distingue_d_une_panne(monkeypatch, sans_cache,
                                                  module, classe, type_ioc,
                                                  valeur):
    import importlib
    Classe = getattr(importlib.import_module(module), classe)
    r = _fetch(monkeypatch, Classe,
               HTTPResult(ok=False, status=429, error="HTTP 429"),
               IOC(value=valeur, type=type_ioc))
    assert r.data.get("failure_kind") == "quota_exceeded", (
        f"{classe} confond un forfait consomme avec une panne")


@pytest.mark.parametrize("module, classe, type_ioc, valeur", CAS)
def test_une_vraie_panne_reste_sans_nature_particuliere(monkeypatch,
                                                        sans_cache, module,
                                                        classe, type_ioc,
                                                        valeur):
    """Garde-fou : la nouvelle lecture ne doit rien avaler d'autre."""
    import importlib
    Classe = getattr(importlib.import_module(module), classe)
    r = _fetch(monkeypatch, Classe,
               HTTPResult(ok=False, status=503, error="HTTP 503"),
               IOC(value=valeur, type=type_ioc))
    assert r.status == Status.UNAVAILABLE
    assert r.data.get("failure_kind") is None


# ---------------------------------------------------------------------
# Le refus vient parfois de NOUS
# ---------------------------------------------------------------------
# Quand le creneau d'une source depasse le budget de l'analyse, c'est
# l'ordonnanceur qui renonce, pas le fournisseur qui tombe. Le message
# affiche vient alors de core/rate_limiter.py. Ces messages sont les
# notres : ce test verifie que ceux reellement produits sont reconnus,
# de sorte qu'une reformulation ne passe pas inapercue.
@pytest.fixture
def quota_isole(tmp_path, monkeypatch):
    """Le compteur de quotas est persiste : un test ne doit pas y toucher.

    Sans cette isolation, chaque execution de la suite consommait pour
    de bon des requetes du forfait journalier d'une source reelle.
    """
    import core.rate_limiter as rl
    monkeypatch.setattr(rl, "_STATE_PATH", tmp_path / "quota.json")
    return rl


def _messages_de_l_ordonnanceur() -> list[str]:
    import asyncio

    import config
    from core.rate_limiter import QuotaExceeded, RateLimiter

    messages = []

    # 1. Quota journalier epuise.
    limiteur = RateLimiter()
    limiteur._states["essai_jour"] = type(limiteur._state("essai_jour"))(
        limit=config.RateLimit(per_day=1))
    asyncio.run(limiteur.acquire("essai_jour"))
    try:
        asyncio.run(limiteur.acquire("essai_jour"))
    except QuotaExceeded as exc:
        messages.append(str(exc))

    # 2. Fenetre de la minute saturee, budget insuffisant.
    limiteur2 = RateLimiter()
    limiteur2._states["essai_minute"] = type(limiteur2._state("essai_minute"))(
        limit=config.RateLimit(per_minute=1))
    asyncio.run(limiteur2.acquire("essai_minute"))
    try:
        asyncio.run(limiteur2.acquire("essai_minute", max_wait=0.1))
    except QuotaExceeded as exc:
        messages.append(str(exc))

    # 3. Intervalle minimal non tenable dans le budget.
    limiteur3 = RateLimiter()
    limiteur3._states["essai_gap"] = type(limiteur3._state("essai_gap"))(
        limit=config.RateLimit(min_interval_s=30.0))
    asyncio.run(limiteur3.acquire("essai_gap"))
    try:
        asyncio.run(limiteur3.acquire("essai_gap", max_wait=0.1))
    except QuotaExceeded as exc:
        messages.append(str(exc))

    return messages


def test_les_refus_de_l_ordonnanceur_sont_reconnus(quota_isole):
    messages = _messages_de_l_ordonnanceur()
    assert len(messages) == 3, "les trois refus doivent bien etre leves"
    for message in messages:
        nature = _Sonde().down(message).data.get("failure_kind")
        assert nature == "quota_exceeded", (
            f"refus non reconnu, il passerait pour une panne : {message!r}")


def test_virustotal_reste_dans_les_quatre_requetes_par_minute(quota_isole):
    """La rafale est permise, le quota du fournisseur ne l'est pas.

    L'intervalle minimal de quinze secondes a ete ramene a une seconde :
    il faisait payer a CHAQUE analyse une attente que la fenetre
    glissante rend inutile. Ce test verifie que la regle du fournisseur
    — quatre requetes par minute — tient toujours sans lui.
    """
    import asyncio
    import time

    import config
    from core.rate_limiter import QuotaExceeded, RateLimiter

    limite = config.RATE_LIMITS["virustotal"]
    assert limite.per_minute == 4, "la fenetre du fournisseur doit rester posee"
    assert limite.min_interval_s <= 2.0, (
        "un intervalle long redevient le goulot que l'on vient de retirer")

    limiteur = RateLimiter()
    # La limite reelle, appliquee a un nom d'emprunt : le compteur
    # journalier de la vraie source n'a pas a bouger pour un test.
    limiteur._states["vt_essai"] = type(
        limiteur._state("vt_essai"))(limit=limite)

    async def rafale():
        debut = time.perf_counter()
        for _ in range(limite.per_minute):
            await limiteur.acquire("vt_essai")
        duree = time.perf_counter() - debut
        # La cinquieme doit etre refusee dans un budget raisonnable : la
        # fenetre est pleine, il faut attendre la minute suivante.
        refusee = False
        try:
            await limiteur.acquire("vt_essai", max_wait=5.0)
        except QuotaExceeded:
            refusee = True
        return duree, refusee

    duree, refusee = asyncio.run(rafale())
    assert duree < 2.0 * limite.per_minute, (
        f"quatre requetes ont pris {duree:.1f} s : l'intervalle minimal "
        "serialise encore ce que la fenetre suffit a borner")
    assert refusee, "la cinquieme requete de la minute doit etre refusee"
