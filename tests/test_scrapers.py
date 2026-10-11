"""Scrapers de niveau 2 — les 7 regles de scraping, verifiees.

Un scraper depend de la mise en page d'un site tiers, qui change sans
preavis. La propriete la plus importante n'est donc pas « il extrait
bien » — c'est « il ne fait jamais dérailler une analyse ». Une source
cassee doit se declarer indisponible et laisser le moteur recalculer le
score sur celles qui ont repondu.

Les tests n'atteignent AUCUN site reel : chaque reponse HTTP est
remplacee. Une suite qui depend d'Internet n'est pas une suite de tests,
c'est un pari.
"""
from __future__ import annotations

import asyncio
import inspect
import re
from pathlib import Path

import pytest

import config
from config import IOCType, SourceLevel
from core.http_client import HTTPResult
from core.models import IOC, Status
from core.tlp import TLPGate, TLPLevel

# ---------------------------------------------------------------------
# Le catalogue reel, lu depuis le registre : si un scraper est ajoute
# demain, il est teste sans qu'on touche a ce fichier.
# ---------------------------------------------------------------------
SCRAPERS = [
    ("talos", "tools.scrapers.talos", "TalosConnector"),
    ("ipvoid", "tools.scrapers.ipvoid", "IPVoidConnector"),
    ("urlvoid", "tools.scrapers.urlvoid", "URLVoidConnector"),
    ("mxtoolbox", "tools.scrapers.mxtoolbox", "MXToolboxConnector"),
    ("cybercrimetracker", "tools.scrapers.cybercrimetracker",
     "CyberCrimeTrackerConnector"),
    ("hybrid_analysis", "tools.scrapers.hybrid_analysis", "HybridAnalysisConnector"),
    ("malpedia", "tools.scrapers.malpedia", "MalpediaConnector"),
    ("anyrun", "tools.scrapers.anyrun", "AnyRunConnector"),
    ("joesandbox", "tools.scrapers.joesandbox", "JoeSandboxConnector"),
]


def _classe(chemin: str, nom: str):
    module = __import__(chemin, fromlist=[nom])
    return getattr(module, nom)


TOUS = [pytest.param(_classe(c, n), id=libelle) for libelle, c, n in SCRAPERS]


@pytest.fixture
def sans_cache(monkeypatch):
    """Neutralise le cache : sinon un test lit la reponse d'un autre."""
    class _CacheMuet:
        def get(self, *a, **k):
            return None

        def set(self, *a, **k):
            return None

        def log_query(self, *a, **k):
            return None

    import tools.apis.base as base
    monkeypatch.setattr(base, "get_cache", lambda **k: _CacheMuet())
    return _CacheMuet()


def _ioc_supporte(connecteur, tlp: TLPLevel = TLPLevel.CLEAR) -> IOC:
    """Un indicateur du type que ce scraper sait traiter.

    IOC est gele : le TLP se fixe a la construction, jamais apres. C'est
    volontaire — un indicateur ne doit pas pouvoir etre declasse en cours
    d'analyse.

    La famille de malware est fournie en compagnon : certains scrapers
    (Malpedia) ne documentent qu'une famille deja identifiee et
    s'abstiennent sans elle.
    """
    exemples = {
        IOCType.IP: "185.220.101.45",
        IOCType.DOMAIN: "malicious-c2.example.org",
        IOCType.URL: "http://malicious-c2.example.org/a",
        IOCType.HASH_MD5: "d41d8cd98f00b204e9800998ecf8427e",
        IOCType.HASH_SHA1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        IOCType.HASH_SHA256: (
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
    }
    for type_ioc in (IOCType.HASH_SHA256, IOCType.IP, IOCType.DOMAIN,
                     IOCType.URL, IOCType.HASH_MD5, IOCType.HASH_SHA1):
        if type_ioc in connecteur.supports:
            return IOC(value=exemples[type_ioc], type=type_ioc, tlp=tlp,
                       companions={"malware_family": "emotet"})
    pytest.skip(f"{connecteur.name} ne declare aucun type supporte")


# =====================================================================
# Regles structurelles — verifiables sans requete
# =====================================================================
@pytest.mark.parametrize("Classe", TOUS)
def test_regle_7_poids_inferieur_aux_apis_officielles(Classe):
    """Regle 7 : un scraper pese moins qu'une API officielle.

    Une page lue vaut moins qu'un verdict d'API : la lecture peut se
    tromper, l'API engage son editeur.
    """
    from tools.apis.virustotal import VirusTotalConnector
    from tools.apis.abuseipdb import AbuseIPDBConnector

    # Le poids est desormais declare par le connecteur : c'est la
    # declaration qu'on verifie, plus une table tenue a part.
    assert Classe.weight < VirusTotalConnector.weight, \
        f"{Classe.name} pese autant que VirusTotal"
    assert Classe.weight < AbuseIPDBConnector.weight, \
        f"{Classe.name} pese autant qu'AbuseIPDB"


@pytest.mark.parametrize("Classe", TOUS)
def test_scraper_est_bien_de_niveau_2(Classe):
    """L'ordre d'interrogation depend de ce niveau : il ne se devine pas."""
    assert Classe.level == SourceLevel.SCRAPING


@pytest.mark.parametrize("Classe", TOUS)
def test_regle_3_delai_minimal_declare(Classe):
    """Regle 3 : 2 a 3 s au minimum entre deux requetes sur un domaine."""
    limite = getattr(Classe, "rate_limit", None)
    assert limite is not None, f"{Classe.name} n'a aucun debit declare"
    assert limite.min_interval_s >= 2.0, (
        f"{Classe.name} : {limite.min_interval_s}s, en dessous du minimum")


@pytest.mark.parametrize("Classe", TOUS)
def test_regle_1_robots_respecte_par_defaut(Classe):
    """Regle 1 : robots.txt est verifie, sauf decision explicite."""
    assert Classe.respect_robots is True
    assert Classe.domain, f"{Classe.name} n'a pas de domaine declare"


@pytest.mark.parametrize("Classe", TOUS)
def test_regle_5_cache_d_au_moins_24h(Classe):
    """Regle 5 : un resultat scrape est garde 24 h au minimum."""
    ttl = config.SCRAPE_CACHE_TTL
    assert ttl >= 24 * 3600, f"cache scraping trop court : {ttl}s"


@pytest.mark.parametrize("Classe", TOUS)
def test_aucun_televersement_dans_un_scraper(Classe):
    """REQ-S-01 : meme un scraper de bac a sable n'envoie jamais de fichier."""
    source = Path(inspect.getfile(Classe)).read_text(encoding="utf-8")
    # On ignore les lignes de commentaire : elles expliquent justement
    # pourquoi l'envoi n'est pas fait.
    code = "\n".join(l for l in source.splitlines()
                     if not l.strip().startswith("#"))
    for motif in (r"\bfiles\s*=", r"data\s*=\s*open\(", r"\bupload\s*\("):
        assert not re.search(motif, code), f"{Classe.name} : envoi trouve ({motif})"


def test_regle_2_user_agent_identifie_le_projet():
    """Regle 2 : le site scrape doit pouvoir savoir qui le sollicite."""
    assert "MCP-ThreatIntel" in config.USER_AGENT
    assert "academic" in config.USER_AGENT.lower()
    assert "contact" in config.USER_AGENT.lower()


# =====================================================================
# Regle 6 — une source cassee ne tue jamais une analyse
# =====================================================================
@pytest.mark.parametrize("Classe", TOUS)
def test_regle_6_html_inattendu_donne_un_resultat_partiel(Classe, monkeypatch,
                                                          sans_cache):
    """Le site a change de mise en page : resultat partiel, pas exception."""
    import core.http_client as hc

    async def _page_meconnaissable(*a, **k):
        return HTTPResult(ok=True, status=200,
                          text="<html><body><h1>Nouvelle version</h1></body></html>",
                          json=None)

    monkeypatch.setattr(hc.client, "get", _page_meconnaissable)
    monkeypatch.setattr(hc.client, "post", _page_meconnaissable)
    monkeypatch.setattr(hc, "check_robots", lambda *a, **k: _vrai())

    connecteur = Classe()
    resultat = asyncio.run(connecteur.fetch(_ioc_supporte(connecteur)))
    assert resultat.source == Classe.name
    assert resultat.status in (Status.OK, Status.NOT_FOUND, Status.UNAVAILABLE)


@pytest.mark.parametrize("Classe", TOUS)
def test_site_injoignable_donne_une_source_indisponible(Classe, monkeypatch,
                                                        sans_cache):
    """Une panne reseau est une donnee, pas une erreur."""
    import core.http_client as hc

    async def _panne(*a, **k):
        return HTTPResult(ok=False, status=503, error="Service Unavailable")

    monkeypatch.setattr(hc.client, "get", _panne)
    monkeypatch.setattr(hc.client, "post", _panne)
    monkeypatch.setattr(hc, "check_robots", lambda *a, **k: _vrai())

    connecteur = Classe()
    resultat = asyncio.run(connecteur.fetch(_ioc_supporte(connecteur)))
    assert resultat.status == Status.UNAVAILABLE
    assert resultat.score == 0.0
    assert not resultat.responded


@pytest.mark.parametrize("Classe", TOUS)
def test_reponse_vide_ne_leve_pas(Classe, monkeypatch, sans_cache):
    import core.http_client as hc

    async def _vide(*a, **k):
        return HTTPResult(ok=True, status=200, text="", json=None)

    monkeypatch.setattr(hc.client, "get", _vide)
    monkeypatch.setattr(hc.client, "post", _vide)
    monkeypatch.setattr(hc, "check_robots", lambda *a, **k: _vrai())

    connecteur = Classe()
    resultat = asyncio.run(connecteur.fetch(_ioc_supporte(connecteur)))
    assert resultat.status in (Status.NOT_FOUND, Status.UNAVAILABLE)


@pytest.mark.parametrize("Classe", TOUS)
def test_exception_interne_est_absorbee(Classe, monkeypatch, sans_cache):
    """Meme un bug du scraper ne remonte pas jusqu'a l'utilisateur."""
    import core.http_client as hc

    async def _explose(*a, **k):
        raise RuntimeError("panne simulee au milieu de la lecture")

    monkeypatch.setattr(hc.client, "get", _explose)
    monkeypatch.setattr(hc.client, "post", _explose)
    monkeypatch.setattr(hc, "check_robots", lambda *a, **k: _vrai())

    connecteur = Classe()
    resultat = asyncio.run(connecteur.fetch(_ioc_supporte(connecteur)))
    assert resultat.status == Status.UNAVAILABLE
    assert resultat.error


# =====================================================================
# REQ-S-03 — cloisonnement TLP avant toute sortie
# =====================================================================
@pytest.mark.parametrize("Classe", TOUS)
def test_tlp_amber_bloque_le_scraper_avant_la_requete(Classe, monkeypatch,
                                                      sans_cache):
    """AMBER : zero requete externe, sans exception."""
    import core.http_client as hc
    appels = []

    async def _compte(*a, **k):
        appels.append(a)
        return HTTPResult(ok=True, status=200, text="<html></html>")

    monkeypatch.setattr(hc.client, "get", _compte)
    monkeypatch.setattr(hc.client, "post", _compte)

    connecteur = Classe()
    ioc = _ioc_supporte(connecteur, TLPLevel.AMBER)
    resultat = asyncio.run(connecteur.fetch(ioc, gate=TLPGate(TLPLevel.AMBER)))

    assert resultat.status == Status.BLOCKED
    assert appels == [], f"{Classe.name} a emis une requete sous TLP:AMBER"


@pytest.mark.parametrize("Classe", TOUS)
def test_tlp_red_bloque_le_scraper(Classe, monkeypatch, sans_cache):
    import core.http_client as hc
    appels = []

    async def _compte(*a, **k):
        appels.append(a)
        return HTTPResult(ok=True, status=200, text="<html></html>")

    monkeypatch.setattr(hc.client, "get", _compte)
    monkeypatch.setattr(hc.client, "post", _compte)

    connecteur = Classe()
    ioc = _ioc_supporte(connecteur, TLPLevel.RED)
    resultat = asyncio.run(connecteur.fetch(ioc, gate=TLPGate(TLPLevel.RED)))

    assert resultat.status == Status.BLOCKED
    assert appels == []


# =====================================================================
# Typage
# =====================================================================
@pytest.mark.parametrize("Classe", TOUS)
def test_type_non_supporte_repond_sans_requete(Classe, monkeypatch, sans_cache):
    """Un scraper d'empreintes ne doit pas interroger un site pour une IP."""
    import core.http_client as hc
    appels = []

    async def _compte(*a, **k):
        appels.append(a)
        return HTTPResult(ok=True, status=200, text="")

    monkeypatch.setattr(hc.client, "get", _compte)
    monkeypatch.setattr(hc.client, "post", _compte)

    non_supportes = set(IOCType) - set(Classe.supports)
    non_supportes = {t for t in non_supportes
                     if t.name.startswith(("IP", "DOMAIN", "URL", "HASH"))}
    if not non_supportes:
        pytest.skip(f"{Classe.name} supporte tous les types")

    type_ioc = sorted(non_supportes, key=lambda t: t.name)[0]
    valeurs = {
        IOCType.IP: "8.8.8.8",
        IOCType.DOMAIN: "example.com",
        IOCType.URL: "http://example.com/",
        IOCType.HASH_MD5: "d41d8cd98f00b204e9800998ecf8427e",
        IOCType.HASH_SHA1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        IOCType.HASH_SHA256: "e" * 64,
    }
    if type_ioc not in valeurs:
        pytest.skip("type sans valeur d'exemple")

    connecteur = Classe()
    resultat = asyncio.run(
        connecteur.fetch(IOC(value=valeurs[type_ioc], type=type_ioc)))
    assert resultat.status == Status.NOT_FOUND
    assert appels == []


# ---------------------------------------------------------------------
async def _vrai() -> bool:
    return True


# =====================================================================
# OTX — un rattachement qui designe tout ne designe rien
# =====================================================================
# Defaut constate sur un export reel : pour l'empreinte EICAR, presente
# dans des dizaines de publications sans rapport entre elles, OTX
# retournait l'union de 76 attack_ids. Le rapport devenait illisible et
# la piste reelle disparaissait dans le bruit.
def test_otx_ecarte_les_techniques_non_convergentes(monkeypatch, sans_cache):
    import core.http_client as hc
    from tools.apis.otx import OTXConnector, MAX_TECHNIQUES

    # 30 publications : deux techniques citees par toutes, et une
    # technique unique par publication — le bruit a ecarter.
    pulses = [
        {"name": f"publication {i}", "created": "2026-01-01T00:00:00Z",
         "attack_ids": ["T1071.001", "T1059", f"T{2000 + i}"]}
        for i in range(30)
    ]

    async def _reponse(*a, **k):
        return HTTPResult(ok=True, status=200,
                          json={"pulse_info": {"count": 30, "pulses": pulses}})

    monkeypatch.setattr(hc.client, "get", _reponse)
    connecteur = OTXConnector()
    connecteur.api_key = "cle-de-test"

    resultat = asyncio.run(connecteur.fetch(
        IOC(value="e" * 64, type=IOCType.HASH_SHA256)))

    assert resultat.status == Status.OK
    assert len(resultat.mitre) <= MAX_TECHNIQUES
    # Les convergentes sont conservees, les isolees ecartees.
    assert "T1071.001" in resultat.mitre
    assert "T1059" in resultat.mitre
    assert not any(t.startswith("T20") for t in resultat.mitre)
    # Et l'ecart est DIT, pas masque.
    assert "ecartee" in " ".join(resultat.evidence)


def test_otx_ecarte_les_identifiants_de_tactique(monkeypatch, sans_cache):
    """TA0011 est une tactique : elle n'a rien a faire dans mitre."""
    import core.http_client as hc
    from tools.apis.otx import OTXConnector

    async def _reponse(*a, **k):
        return HTTPResult(ok=True, status=200, json={"pulse_info": {
            "count": 1,
            "pulses": [{"name": "p", "attack_ids": ["T1071.001", "TA0011", "TA0004"]}],
        }})

    monkeypatch.setattr(hc.client, "get", _reponse)
    connecteur = OTXConnector()
    connecteur.api_key = "cle-de-test"

    resultat = asyncio.run(connecteur.fetch(
        IOC(value="e" * 64, type=IOCType.HASH_SHA256)))
    assert resultat.mitre == ["T1071.001"]


def test_otx_garde_tout_quand_le_lot_est_raisonnable(monkeypatch, sans_cache):
    """En dessous du seuil, aucune technique n'est perdue."""
    import core.http_client as hc
    from tools.apis.otx import OTXConnector

    async def _reponse(*a, **k):
        return HTTPResult(ok=True, status=200, json={"pulse_info": {
            "count": 2,
            "pulses": [
                {"name": "a", "attack_ids": ["T1071.001", "T1059"]},
                {"name": "b", "attack_ids": ["T1566.001"]},
            ],
        }})

    monkeypatch.setattr(hc.client, "get", _reponse)
    connecteur = OTXConnector()
    connecteur.api_key = "cle-de-test"

    resultat = asyncio.run(connecteur.fetch(
        IOC(value="e" * 64, type=IOCType.HASH_SHA256)))
    assert set(resultat.mitre) == {"T1071.001", "T1059", "T1566.001"}
    assert "ecartee" not in " ".join(resultat.evidence)


# =====================================================================
# Registre declaratif — le connecteur porte sa fiche
# =====================================================================
# Avant, poids et debit vivaient dans config.py, a des centaines de
# lignes du code qui interroge la source. Ajouter une source demandait
# d'editer deux fichiers, et rien ne signalait l'oubli : une source sans
# poids retombait en silence sur le defaut. C'est ce qui etait arrive a
# GreyNoise, qui pesait 5 sans que personne l'ait decide.
#
# Le connecteur declare desormais sa fiche. config.py garde les tables de
# resolution — de simples dictionnaires, sans dependance, donc sans
# risque de cycle a l'import. Les tests ci-dessous interdisent toute
# divergence entre les deux : la declaration reste lisible, la table
# reste sure, et l'oubli devient impossible.
def _tous_les_connecteurs():
    """Connecteurs declares, y compris ceux qui sont desactives."""
    import logging
    logging.disable(logging.CRITICAL)
    classes = []
    for _, chemin, nom in SCRAPERS:
        classes.append(_classe(chemin, nom))
    for chemin, nom in [
        ("tools.apis.virustotal", "VirusTotalConnector"),
        ("tools.apis.abuseipdb", "AbuseIPDBConnector"),
        ("tools.apis.shodan_client", "ShodanConnector"),
        ("tools.apis.shodan_client", "InternetDBConnector"),
        ("tools.apis.otx", "OTXConnector"),
        ("tools.apis.greynoise", "GreyNoiseConnector"),
        ("tools.apis.threatfox", "ThreatFoxConnector"),
        ("tools.apis.urlhaus", "URLhausConnector"),
        ("tools.apis.malwarebazaar", "MalwareBazaarConnector"),
        ("tools.apis.phishtank", "PhishTankConnector"),
        ("tools.apis.dnsbl", "DNSBLConnector"),
        ("tools.apis.openphish", "OpenPhishConnector"),
        ("tools.apis.malshare", "MalshareConnector"),
        ("tools.apis.cape_sandbox", "CAPESandboxConnector"),
        ("tools.feeds", "FeodoFeedConnector"),
        ("tools.feeds", "SpamhausFeedConnector"),
        ("tools.feeds", "URLhausFeedConnector"),
        ("tools.feeds", "MalwareBazaarFeedConnector"),
    ]:
        classes.append(_classe(chemin, nom))
    return classes


def test_chaque_connecteur_declare_sa_fiche():
    """Aucune source ne doit retomber en silence sur le defaut."""
    sans_poids = [c.name for c in _tous_les_connecteurs()
                  if "weight" not in c.__dict__]
    assert not sans_poids, f"sources sans poids declare : {sans_poids}"

    sans_cout = [c.name for c in _tous_les_connecteurs()
                 if "cost" not in c.__dict__]
    assert not sans_cout, f"sources sans cout declare : {sans_cout}"


def test_declaration_et_table_ne_divergent_jamais():
    """La declaration est lue par l'humain, la table par le moteur.

    Les laisser diverger produirait un fichier qui dit une chose et un
    calcul qui en fait une autre — le pire des deux mondes.
    """
    divergences = []
    for c in _tous_les_connecteurs():
        attendu = config.SOURCE_WEIGHTS.get(c.name, config.DEFAULT_SOURCE_WEIGHT)
        if c.weight != attendu:
            divergences.append(f"{c.name} : declare {c.weight}, table {attendu}")
    assert not divergences, "declaration et table divergent : " + " ; ".join(divergences)


def test_debit_declare_et_table_ne_divergent_jamais():
    divergences = []
    for c in _tous_les_connecteurs():
        declare = getattr(c, "rate_limit", None)
        if declare is None:
            continue
        table = config.RATE_LIMITS.get(c.name)
        assert table is not None, f"{c.name} declare un debit absent de la table"
        if (declare.min_interval_s, declare.per_minute, declare.per_day) != \
           (table.min_interval_s, table.per_minute, table.per_day):
            divergences.append(c.name)
    assert not divergences, f"debits divergents : {divergences}"


def test_greynoise_declare_son_poids_explicitement():
    """REQ-S-08 : ce 5 avait ete subi, pas decide.

    GreyNoise ne sert pas a accuser mais a DISCULPER : sa contribution
    reelle passe par l'ajustement additif de -15 points applique apres
    agregation, et non par son poids.
    """
    from tools.apis.greynoise import GreyNoiseConnector

    assert "weight" in GreyNoiseConnector.__dict__, \
        "le poids de GreyNoise ne doit pas etre implicite"
    assert "greynoise" in config.SOURCE_WEIGHTS, \
        "GreyNoise doit figurer explicitement dans la table"

    source = Path(inspect.getfile(GreyNoiseConnector)).read_text(encoding="utf-8")
    avant = source.split("weight =")[0][-1400:]
    assert "GREYNOISE_BENIGN_ADJUSTMENT" in avant, \
        "le poids doit renvoyer a l'ajustement qui porte le vrai effet"
    assert "correlator" in avant, "le commentaire doit renvoyer au calcul"


def test_seules_les_apis_a_quota_declarent_un_cout():
    """Un feed local ou un scraping depense du temps, pas du credit."""
    from config import SourceLevel

    for c in _tous_les_connecteurs():
        if c.level == SourceLevel.QUOTA_API:
            assert c.cost >= 1, f"{c.name} consomme un quota sans le declarer"
        else:
            assert c.cost == 0, \
                f"{c.name} declare un cout sans consommer de credit"


def test_un_connecteur_desactive_declare_quand_meme_sa_fiche():
    """Une fiche est une declaration : elle ne depend pas de l'activation.

    Les trois scrapers desactives (403 anti-robot) doivent rester
    corrects le jour ou on les reactive.
    """
    from tools.scrapers.talos import TalosConnector

    assert TalosConnector.enabled is False
    assert TalosConnector.weight == config.SOURCE_WEIGHTS["talos"]
    assert TalosConnector.rate_limit.min_interval_s >= 2.0


# =====================================================================
# « Redessinee » n'est pas « injoignable »
# =====================================================================
# Les deux retombaient sur UNAVAILABLE avec le meme message. Ce sont
# pourtant deux incidents opposes : un site en panne repassera tout seul,
# un connecteur dont la page a change restera casse jusqu'a ce que
# quelqu'un y aille. Les confondre laisse un scraper mort passer pour une
# panne passagere pendant des mois.
def _fetch_avec(monkeypatch, sans_cache, reponse, Classe=None):
    import core.http_client as hc
    from tools.scrapers.joesandbox import JoeSandboxConnector

    Classe = Classe or JoeSandboxConnector

    async def _reponse(*a, **k):
        return reponse

    monkeypatch.setattr(hc.client, "get", _reponse)
    monkeypatch.setattr(hc.client, "post", _reponse)
    monkeypatch.setattr(hc, "check_robots", lambda *a, **k: _vrai())

    connecteur = Classe()
    return asyncio.run(connecteur.fetch(
        IOC(value="e" * 64, type=IOCType.HASH_SHA256)))


def test_site_en_panne_classe_injoignable(monkeypatch, sans_cache):
    r = _fetch_avec(monkeypatch, sans_cache,
                    HTTPResult(ok=False, status=503, error="Service Unavailable"))
    assert r.status == Status.UNAVAILABLE
    assert r.data.get("failure_kind") == "unreachable"
    assert "injoignable" in (r.error or "").lower()


def test_page_meconnaissable_classe_redessinee(monkeypatch, sans_cache):
    """Le site a REPONDU : ce n'est pas le reseau, c'est notre lecture."""
    page = ('<html><body><div>Rapport ' + "e" * 64
            + ' \u2014 nouvelle maquette</div></body></html>')
    r = _fetch_avec(monkeypatch, sans_cache,
                    HTTPResult(ok=True, status=200, text=page))
    assert r.status == Status.UNAVAILABLE
    assert r.data.get("failure_kind") == "layout_changed"
    erreur = (r.error or "").lower()
    assert "redessine" in erreur, "le message doit nommer la cause probable"
    assert "repris" in erreur, "et dire que le connecteur demande une reprise"


def test_corps_vide_malgre_200_est_une_page_illisible(monkeypatch, sans_cache):
    """Un HTTP 200 sans contenu n'est pas une panne reseau."""
    r = _fetch_avec(monkeypatch, sans_cache,
                    HTTPResult(ok=True, status=200, text=""))
    assert r.data.get("failure_kind") == "layout_changed"


def test_la_nature_de_panne_ne_change_aucun_score(monkeypatch, sans_cache):
    """Dans les deux cas la source n'a pas de verdict : elle ne pese pas.

    La distinction sert a savoir qui doit agir, pas a modifier un calcul.
    """
    # Attention au cas de test : une page qui ne contient PAS l'empreinte
    # signifie legitimement « aucun rapport public », ce qui est une
    # reponse. Le cas « redessinee » est une page qui contient bien
    # l'empreinte mais plus ce que le scraper sait y lire.
    page_redessinee = ("<html><body>Rapport " + "e" * 64
                       + " — nouvelle maquette</body></html>")
    for reponse in (HTTPResult(ok=False, status=503, error="panne"),
                    HTTPResult(ok=True, status=200, text=page_redessinee)):
        r = _fetch_avec(monkeypatch, sans_cache, reponse)
        assert r.responded is False
        assert r.score == 0.0


# ---------------------------------------------------------------------
# Troisieme nature : le refus d'autorisation.
#
# Plusieurs plateformes autrefois ouvertes exigent desormais une cle.
# Leur refus arrivait jusqu'ici avec le meme visage qu'une panne reseau,
# et personne n'allait chercher plus loin : on attendait que « ca
# repasse ». Or cela ne repassera jamais sans cle. La distinction ne
# change aucun score — elle designe qui doit agir.
# ---------------------------------------------------------------------
def test_refus_d_autorisation_ne_se_lit_pas_comme_une_panne(monkeypatch,
                                                            sans_cache):
    for code in (401, 403):
        r = _fetch_avec(monkeypatch, sans_cache,
                        HTTPResult(ok=False, status=code, error="Forbidden"))
        assert r.status == Status.UNAVAILABLE
        assert r.data.get("failure_kind") == "auth_required", (
            f"HTTP {code} confondu avec une panne passagere")
        erreur = (r.error or "").lower()
        assert "refuse" in erreur and "autorisation" in erreur, (
            "le message doit nommer la cause : il manque une cle")


def test_une_vraie_panne_reste_une_panne(monkeypatch, sans_cache):
    """Garde-fou : la nouvelle nature ne doit pas avaler les autres."""
    for code in (500, 502, 503, 504):
        r = _fetch_avec(monkeypatch, sans_cache,
                        HTTPResult(ok=False, status=code, error="panne"))
        assert r.data.get("failure_kind") == "unreachable", (
            f"HTTP {code} classe a tort en refus d'autorisation")


def test_un_nombre_qui_contient_401_n_est_pas_un_refus(monkeypatch,
                                                       sans_cache):
    """La lecture du code se fait sur un nombre entier, pas sur un motif.

    Sans bornes de mot, un delai de « 14012 ms » ou un identifiant de
    requete suffisait a faire passer une panne pour un refus d'acces.
    """
    r = _fetch_avec(monkeypatch, sans_cache,
                    HTTPResult(ok=False, status=503,
                               error="timeout apres 14013 ms"))
    assert r.data.get("failure_kind") == "unreachable"


def test_le_refus_d_autorisation_ne_pese_sur_aucun_score(monkeypatch,
                                                         sans_cache):
    r = _fetch_avec(monkeypatch, sans_cache,
                    HTTPResult(ok=False, status=403, error="Forbidden"))
    assert r.responded is False
    assert r.score == 0.0
