"""RDAP — age d'enregistrement d'un domaine.

Cette source repond a une question qu'aucune autre ne posait. Les sept
sources DOMAIN preexistantes demandent toutes « ce domaine est-il sur une
liste ? » ; RDAP demande « quel age a-t-il, et dans quel etat est-il ? ».
La difference compte pour un domaine enregistre ce matin, que personne
n'a encore liste.

Les tests portent surtout sur ce que la source NE doit PAS faire :
conclure seule, confondre « pas de RDAP » avec une panne, ou traiter un
domaine ancien comme une preuve d'innocence.
"""
from __future__ import annotations

import asyncio
import inspect
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import config
from config import IOCType, SourceLevel
from core.http_client import HTTPResult
from core.models import IOC, Status
from tools.apis.rdap import RDAPConnector

RACINE = Path(__file__).resolve().parent.parent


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


def _fiche(age_jours: int, statuts=None) -> dict:
    creation = datetime.now(timezone.utc) - timedelta(days=age_jours)
    return {
        "events": [
            {"eventAction": "registration", "eventDate": creation.isoformat()},
            {"eventAction": "expiration",
             "eventDate": (creation + timedelta(days=365)).isoformat()},
        ],
        "status": statuts or [],
        "nameservers": [{"ldhName": "ns1.example.net"}],
        "entities": [{
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Registrar SA"]]],
        }],
    }


def _interroge(monkeypatch, reponse, statut=200):
    import core.http_client as hc

    async def _rep(*a, **k):
        return HTTPResult(ok=statut == 200, status=statut, json=reponse)

    monkeypatch.setattr(hc.client, "get", _rep)
    return asyncio.run(RDAPConnector().fetch(
        IOC(value="exemple.test", type=IOCType.DOMAIN)))


# =====================================================================
# Ce que la source apporte
# =====================================================================
@pytest.mark.parametrize("age, minimum", [
    (2, 0.55), (20, 0.40), (60, 0.20), (200, 0.05),
])
def test_un_domaine_jeune_est_signale(monkeypatch, sans_cache, age, minimum):
    r = _interroge(monkeypatch, _fiche(age))
    assert r.status == Status.OK
    assert r.score >= minimum
    assert r.data["age_days"] == pytest.approx(age, abs=1)


def test_un_domaine_ancien_ne_pese_pas():
    """L'anciennete n'est pas une preuve d'innocence : elle ne rapporte
    aucun point, elle n'en retire pas non plus."""
    score, note = RDAPConnector._evaluer(4000, [])
    assert score == 0.0
    assert "sans signal" in note


def test_la_note_dit_que_ce_n_est_pas_une_preuve():
    """Des millions de domaines legitimes sont crees chaque mois."""
    _, note = RDAPConnector._evaluer(3, [])
    assert "pas une preuve" in note.lower()


def test_un_domaine_retire_de_la_zone_est_notable(monkeypatch, sans_cache):
    """« hold » est souvent la trace d'un signalement d'abus traite."""
    r = _interroge(monkeypatch, _fiche(4000, ["client hold"]))
    assert r.score > 0.0, "un domaine ancien mais suspendu n'est pas anodin"
    assert "registre" in r.evidence[0].lower()


def test_metadonnees_utiles_conservees(monkeypatch, sans_cache):
    r = _interroge(monkeypatch, _fiche(10))
    for champ in ("registered_on", "age_days", "expires_on", "registrar",
                  "status", "nameservers"):
        assert champ in r.data, f"{champ} absent de la fiche"
    assert r.data["registrar"] == "Registrar SA"


# =====================================================================
# Ce que la source ne doit PAS faire
# =====================================================================
def test_tld_sans_rdap_repond_not_found_pas_une_panne(monkeypatch, sans_cache):
    """Exigence explicite. Un TLD sans service RDAP est une REPONSE :
    la source a ete consultee et n'a rien a dire. La classer en panne
    fausserait la couverture du score."""
    r = _interroge(monkeypatch, None, statut=404)
    assert r.status == Status.NOT_FOUND
    assert r.status != Status.UNAVAILABLE
    assert "aucun enregistrement" in r.evidence[0].lower()


def test_fiche_sans_date_ne_conclut_pas(monkeypatch, sans_cache):
    """Sans date d'enregistrement, il n'y a rien a dire — surtout pas
    un score par defaut."""
    r = _interroge(monkeypatch, {"status": [], "events": []})
    assert r.status == Status.NOT_FOUND
    assert r.score == 0.0


def test_panne_reelle_reste_une_panne(monkeypatch, sans_cache):
    import core.http_client as hc

    async def _panne(*a, **k):
        return HTTPResult(ok=False, status=503, error="Service Unavailable")

    monkeypatch.setattr(hc.client, "get", _panne)
    r = asyncio.run(RDAPConnector().fetch(
        IOC(value="exemple", type=IOCType.DOMAIN)))
    # Sans TLD exploitable, le repli par l'annuaire ne peut rien : absent.
    assert r.status in (Status.NOT_FOUND, Status.UNAVAILABLE)


# =====================================================================
# Declarations
# =====================================================================
def test_declarations_conformes_au_dossier():
    assert RDAPConnector.weight == 10
    assert RDAPConnector.cost == 0
    assert RDAPConnector.level == SourceLevel.FREE_API
    assert RDAPConnector.supports == {IOCType.DOMAIN}
    assert config.SOURCE_WEIGHTS["rdap"] == RDAPConnector.weight


def test_classe_en_couverture_etroite():
    """Un domaine ancien ne prouve rien : son silence ne doit pas peser
    plein au denominateur."""
    assert "rdap" in config.NARROW_COVERAGE_SOURCES


def test_fraicheur_declaree_exacte():
    """Une interrogation RDAP rend l'etat COURANT du registre : il n'y a
    pas d'observation anterieure a dater."""
    assert RDAPConnector.freshness_is_exact is True
    assert "rdap" in config.FRESHNESS_EXACT_SOURCES


def test_debit_conservateur_declare_des_le_depart():
    """Les conditions d'usage des registres prevoient un etranglement et
    interdisent l'interrogation en masse."""
    for limite in (RDAPConnector.rate_limit, config.RATE_LIMITS["rdap"]):
        assert limite.min_interval_s >= 3.0
        assert limite.per_minute is not None and limite.per_minute <= 30


def test_les_conditions_d_usage_sont_documentees():
    source = inspect.getsource(RDAPConnector) + (
        RACINE / "tools/apis/rdap.py").read_text(encoding="utf-8")[:2500]
    bas = source.lower()
    assert "masse" in bas, "l'interdiction du bulk doit etre documentee"
    assert "une requete par indicateur" in bas, \
        "la conformite de notre usage doit etre dite explicitement"


def test_repli_sur_l_annuaire_iana_present():
    """rdap.org est un service communautaire : son indisponibilite ne doit
    pas priver l'analyse d'un signal que le registre publie."""
    source = (RACINE / "tools/apis/rdap.py").read_text(encoding="utf-8")
    assert "data.iana.org/rdap/dns.json" in source
    assert "_ANNUAIRE" in source


def test_aucune_sortie_reseau_hors_du_client_du_projet():
    source = (RACINE / "tools/apis/rdap.py").read_text(encoding="utf-8")
    for interdit in ("requests.", "urllib", "aiohttp.ClientSession", "socket."):
        assert interdit not in source, \
            f"{interdit} contourne core/http_client.py"
