"""Passive DNS — correlation d'infrastructure, sous quatre garde-fous.

C'est le seul signal RELATIONNEL du projet : il dit vers quoi un domaine
a pointe, et quand. Mal garde, il serait aussi la pire usine a faux
positifs du projet — des millions de domaines legitimes partagent les
adresses de Cloudflare ou d'Akamai.

Le poids 12 de cette source est CONDITIONNEL aux quatre garde-fous. Ces
tests existent pour qu'il le reste.
"""
from __future__ import annotations

import asyncio
import csv
import time
from pathlib import Path

import pytest

import config
from config import IOCType, SourceLevel
from core.http_client import HTTPResult
from core.models import IOC, Status
from tools.apis.passivedns import PassiveDNSConnector

RACINE = Path(__file__).resolve().parent.parent


def _ms(jours: float) -> int:
    """Horodatage Mnemonic : millisecondes depuis l'epoque."""
    return int((time.time() - jours * 86400) * 1000)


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


@pytest.fixture(scope="module")
def ip_c2() -> str:
    """Une adresse reellement presente dans le feed Feodo local."""
    chemin = config.FEED_FILES["feodo"]
    if not chemin.exists():
        pytest.skip("feed Feodo absent — lancer scripts/bootstrap.py")
    with open(chemin, encoding="utf-8", errors="replace") as fh:
        for row in csv.reader(l for l in fh if not l.startswith("#")):
            if len(row) >= 6 and row[1] and row[1] != "dst_ip":
                return row[1].strip()
    pytest.skip("feed Feodo vide")


def _analyser(monkeypatch, entrees):
    import core.http_client as hc

    async def _rep(*a, **k):
        return HTTPResult(ok=True, status=200, json={
            "responseCode": 200, "count": len(entrees), "data": entrees})

    monkeypatch.setattr(hc.client, "get", _rep)
    return asyncio.run(PassiveDNSConnector().fetch(
        IOC(value="suspect.example.org", type=IOCType.DOMAIN)))


def _resolution(adresse, debut_j, fin_j):
    return {"rrtype": "a", "answer": adresse,
            "firstSeenTimestamp": _ms(debut_j),
            "lastSeenTimestamp": _ms(fin_j)}


# =====================================================================
# Garde-fou (a) — parade CDN
# =====================================================================
@pytest.mark.parametrize("cdn", ["8.8.8.8", "1.1.1.1"])
def test_a_une_adresse_allowlistee_est_ecartee(monkeypatch, sans_cache, cdn):
    """Le risque CDN n'est pas theorique : correler naivement ferait de
    chaque site derriere Cloudflare le voisin de tout ce qui s'y heberge."""
    r = _analyser(monkeypatch, [_resolution(cdn, 5, 1)])
    assert r.data["cdn_excluded_count"] == 1
    assert cdn in r.data["cdn_excluded"]
    assert not r.data["correlations"]
    assert r.score == 0.0


def test_a_le_cdn_est_ecarte_avant_toute_correlation(monkeypatch, sans_cache,
                                                     ip_c2):
    """L'allowlist prime : elle s'applique AVANT la consultation des
    feeds cures, pas apres."""
    r = _analyser(monkeypatch, [_resolution("8.8.8.8", 5, 1)])
    assert not r.data["correlations"]


# =====================================================================
# Garde-fou (b) — chevauchement temporel
# =====================================================================
def test_b_une_resolution_recente_se_correle(monkeypatch, sans_cache, ip_c2):
    r = _analyser(monkeypatch, [_resolution(ip_c2, 400, 180)])
    assert r.status == Status.OK
    assert len(r.data["correlations"]) == 1
    assert r.score > 0.0


def test_b_une_resolution_trop_ancienne_ne_se_correle_pas(monkeypatch,
                                                          sans_cache, ip_c2):
    """Deux usages successifs d'une meme adresse a des annees d'ecart ne
    disent rien l'un de l'autre : l'adresse a pu changer de main."""
    r = _analyser(monkeypatch, [_resolution(ip_c2, 1900, 1800)])
    assert not r.data["correlations"]
    assert r.score == 0.0


def test_b_une_resolution_sans_date_ne_se_correle_pas(monkeypatch, sans_cache,
                                                      ip_c2):
    """Sans fenetre temporelle, le chevauchement ne peut pas etre etabli.
    On s'abstient plutot que de supposer."""
    r = _analyser(monkeypatch, [{"rrtype": "a", "answer": ip_c2}])
    assert not r.data["correlations"]


# =====================================================================
# Garde-fou (c) — sources CUREES seulement
# =====================================================================
def test_c_une_adresse_non_repertoriee_ne_se_correle_pas(monkeypatch,
                                                         sans_cache):
    """Une adresse « mal notee » ne suffit pas : il faut qu'elle soit
    REPERTORIEE par une liste verifiee a la main."""
    r = _analyser(monkeypatch, [_resolution("203.0.113.45", 5, 1)])
    assert not r.data["correlations"]
    assert r.status == Status.NOT_FOUND


def test_c_seuls_les_feeds_cures_servent_de_reference():
    from tools import feeds

    assert set(feeds.FEEDS_CURES) <= {
        "feodo", "spamhaus", "malwarebazaar", "threatfox"}, \
        "la correlation ne doit pas s'appuyer sur de la reputation brute"


def test_c_le_croisement_est_purement_local():
    """Correler contre des API distantes aurait multiplie les requetes par
    le nombre d'adresses historiques d'un domaine."""
    source = (RACINE / "tools/feeds.py").read_text(encoding="utf-8")
    bloc = source.split("def classement_cure")[1]
    for interdit in ("client.get", "client.post", "await "):
        assert interdit not in bloc, \
            f"{interdit} dans le croisement : il doit rester local"


# =====================================================================
# Garde-fou (d) — la preuve nomme tout
# =====================================================================
def test_d_la_preuve_nomme_adresse_fenetre_et_source(monkeypatch, sans_cache,
                                                     ip_c2):
    """Jamais un score implicite : un analyste doit pouvoir refaire le
    raisonnement sans nous croire sur parole."""
    r = _analyser(monkeypatch, [_resolution(ip_c2, 400, 180)])
    preuve = r.evidence[0]

    assert ip_c2 in preuve, "l'adresse doit etre nommee"
    assert "du 20" in preuve or "vu le 20" in preuve, \
        "la fenetre temporelle doit etre nommee"
    assert "feodo" in preuve, "la source du classement doit etre nommee"

    c = r.data["correlations"][0]
    for champ in ("address", "window", "source", "detail", "evidence"):
        assert c.get(champ), f"{champ} absent de la correlation"


# =====================================================================
# Bornes et conditions d'usage
# =====================================================================
def test_le_score_reste_borne_meme_avec_beaucoup_de_correlations(
        monkeypatch, sans_cache, ip_c2):
    """C'est un indice d'infrastructure, pas un verdict de moteur."""
    r = _analyser(monkeypatch, [_resolution(ip_c2, 400 + i, 180)
                                for i in range(10)])
    assert r.score <= 0.85


def test_la_pagination_est_bornee_explicitement():
    """Un domaine tres actif peut compter des centaines de resolutions."""
    from tools.apis import passivedns

    assert passivedns.MAX_PAGES <= 6
    assert passivedns.MAX_RESOLUTIONS == (
        passivedns.TAILLE_PAGE * passivedns.MAX_PAGES)
    source = (RACINE / "tools/apis/passivedns.py").read_text(encoding="utf-8")
    assert "MAX_RESOLUTIONS" in source.split("async def _lire")[1], \
        "la borne doit etre appliquee dans la lecture, pas seulement declaree"


def test_debit_conservateur_car_le_quota_est_inconnu():
    """L'API n'annonce aucun quota : on ne le decouvrirait qu'en le
    heurtant."""
    for limite in (PassiveDNSConnector.rate_limit,
                   config.RATE_LIMITS["passivedns"]):
        assert limite.per_minute is not None and limite.per_minute <= 15
        assert limite.min_interval_s >= 3.0


def test_declarations_conformes_au_dossier():
    assert PassiveDNSConnector.weight == 12
    assert PassiveDNSConnector.cost == 0
    assert PassiveDNSConnector.level == SourceLevel.FREE_API
    # Domaines seulement : pour une adresse, la « correlation » relisait le
    # classement de cette meme adresse dans Feodo/Spamhaus — deja compte par
    # ces feeds — et le presentait comme une preuve independante.
    assert PassiveDNSConnector.supports == {IOCType.DOMAIN}
    assert config.SOURCE_WEIGHTS["passivedns"] == PassiveDNSConnector.weight


def test_le_poids_est_documente_comme_conditionnel():
    """Sans l'un des quatre garde-fous, il retomberait a 7."""
    source = (RACINE / "config.py").read_text(encoding="utf-8")
    avant = source.split('"passivedns": 12')[0][-700:]
    assert "garde-fous" in avant.lower()
    assert "7" in avant, "la valeur de repli doit etre ecrite"


def test_panne_reseau_reste_une_panne(monkeypatch, sans_cache):
    import core.http_client as hc

    async def _panne(*a, **k):
        return HTTPResult(ok=False, status=503, error="Service Unavailable")

    monkeypatch.setattr(hc.client, "get", _panne)
    r = asyncio.run(PassiveDNSConnector().fetch(
        IOC(value="s.example.org", type=IOCType.DOMAIN)))
    assert r.status == Status.UNAVAILABLE


def test_aucune_sortie_reseau_hors_du_client_du_projet():
    source = (RACINE / "tools/apis/passivedns.py").read_text(encoding="utf-8")
    for interdit in ("requests.", "urllib", "aiohttp.ClientSession", "socket."):
        assert interdit not in source, \
            f"{interdit} contourne core/http_client.py"
