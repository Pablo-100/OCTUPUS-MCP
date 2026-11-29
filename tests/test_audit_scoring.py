"""Scoring, confiance, cache : les defauts de CALIBRAGE.

Un test de formule (`test_scoring.py`) verifie que le calcul fait ce que sa
documentation dit. Ces tests-ci verifient que ce qu'il dit est JUSTE : sur
des cas realistes, le verdict est celui qu'un analyste attend.

Chaque cas porte le chiffre qui a revele le defaut.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

import config
from config import IOCType, SourceLevel
from core.models import IOC, SourceResult, Status
from tools import correlator

MAINTENANT = datetime.now(timezone.utc)


def _src(nom, score, niveau=SourceLevel.FREE_API, statut=Status.OK, age_j=None):
    return SourceResult(
        source=nom, level=niveau, status=statut, score=score,
        observed_at=(MAINTENANT - timedelta(days=age_j)
                     if age_j is not None else None))


def _hash():
    return IOC(value="a" * 64, type=IOCType.HASH_SHA256)


# =====================================================================
# Une empreinte ne se perime pas
# =====================================================================
@pytest.mark.parametrize("age_j", [1, 90, 180, 365, 730, 2000])
def test_un_malware_connu_reste_malveillant_quel_que_soit_l_age(age_j):
    """Avant : 75 a 90 jours, 17 a 180, 4 a 365, 0,2 a 730 — « benin »."""
    resultats = [
        _src("virustotal", 70 / 72, SourceLevel.QUOTA_API, age_j=age_j),
        _src("malwarebazaar", 0.95, age_j=age_j),
        _src("otx", 0.0, SourceLevel.KEYED_API, Status.NOT_FOUND),
        _src("threatfox", 0.0, statut=Status.NOT_FOUND),
        _src("malshare", 0.0, statut=Status.NOT_FOUND),
    ]
    analyse = correlator.correlate(_hash(), resultats)
    assert analyse.score >= 60.0, (
        f"un echantillon detecte il y a {age_j} j tombe a {analyse.score:.1f}")


def test_les_adresses_et_les_domaines_continuent_de_se_perimer():
    """La decroissance reste juste pour ce qui change de main."""
    vieux = _src("virustotal", 1.0, SourceLevel.QUOTA_API, age_j=60)
    ip = correlator.correlate(IOC(value="45.33.32.156", type=IOCType.IP), [vieux])
    dom = correlator.correlate(
        IOC(value="exemple-c2.org", type=IOCType.DOMAIN), [vieux])
    assert ip.score < 1.0 and dom.score < 10.0


def test_le_texte_d_explication_dit_qu_il_n_y_a_pas_de_decroissance():
    analyse = correlator.correlate(_hash(), [_src("virustotal", 0.9)])
    assert "aucune decroissance" in correlator.explain(analyse)


# =====================================================================
# La liste blanche a deux niveaux
# =====================================================================
FEODO = lambda: _src("feodo", 0.95, SourceLevel.LOCAL_FEED)       # noqa: E731


def _ip(valeur):
    return IOC(value=valeur, type=IOCType.IP)


def test_une_plage_cdn_listee_par_une_source_probante_n_est_plus_plafonnee():
    """Avant : 10 (« benin ») pour une adresse Cloudflare listee par Feodo,
    URLhaus et AbuseIPDB ; 93,3 pour la meme adresse hors de la plage."""
    resultats = [FEODO(), _src("urlhaus", 0.95), _src("abuseipdb", 0.9,
                                                      SourceLevel.QUOTA_API)]
    dedans = correlator.correlate(_ip("104.16.5.5"), resultats)
    dehors = correlator.correlate(_ip("198.51.100.9"), resultats)
    assert dedans.score == pytest.approx(dehors.score)
    assert dedans.score >= config.AUTHORITATIVE_SCORE_FLOOR
    regles = [a["rule"] for a in dedans.adjustments]
    assert "allowlist_overridden_by_authoritative_source" in regles
    assert "allowlist_infrastructure" not in regles


def test_une_plage_cdn_sans_preuve_probante_reste_plafonnee():
    """Le but initial est conserve : eviter les faux positifs sur un CDN."""
    resultats = [_src("abuseipdb", 0.9, SourceLevel.QUOTA_API),
                 _src("otx", 0.85, SourceLevel.KEYED_API)]
    analyse = correlator.correlate(_ip("104.16.5.5"), resultats)
    assert analyse.score <= config.ALLOWLIST_SCORE_CAP


@pytest.mark.parametrize("resolveur", ["8.8.8.8", "1.1.1.1", "9.9.9.9"])
def test_un_resolveur_public_reste_plafonne_meme_face_a_une_preuve(resolveur):
    """Niveau DUR : un resolveur n'heberge pas de commande et controle."""
    analyse = correlator.correlate(_ip(resolveur), [FEODO()])
    assert analyse.score <= config.ALLOWLIST_SCORE_CAP


def test_un_sous_domaine_d_un_grand_site_n_est_plus_aveugle_aux_preuves():
    """docs.google.com / sites.google.com hebergent du contenu tiers."""
    phishing = [_src("urlhaus", 0.95), _src("cybercrimetracker", 0.9,
                                            SourceLevel.SCRAPING)]
    sous = IOC(value="sites.google.com", type=IOCType.DOMAIN)
    exact = IOC(value="google.com", type=IOCType.DOMAIN)
    assert (correlator.correlate(sous, phishing).score
            >= config.AUTHORITATIVE_SCORE_FLOOR)
    assert correlator.correlate(exact, phishing).score <= config.ALLOWLIST_SCORE_CAP


def test_les_plages_cdn_ne_sont_plus_dans_la_liste_dure():
    from core import validators
    assert validators.is_allowlisted_ip("104.16.1.1")            # souple
    assert not validators.is_hard_allowlisted_ip("104.16.1.1")
    assert validators.is_hard_allowlisted_ip("8.8.8.8")
    assert validators.is_hard_allowlisted_ip("1.1.1.9")          # 1.1.1.0/24


# =====================================================================
# La confiance mesure ce qu'elle dit mesurer
# =====================================================================
SANS_CLE = [SourceResult.no_key(n, SourceLevel.KEYED_API)
            for n in ("otx", "greynoise", "virustotal", "abuseipdb", "shodan")]


def test_une_source_sans_cle_ne_fait_pas_baisser_la_couverture():
    """Rien n'a ete tente : elle ne peut pas compter comme un echec.

    Avant, un poste sans cle plafonnait la couverture a ~23 %."""
    propres = [_src("shodan_internetdb", 0.0, statut=Status.NOT_FOUND),
               _src("dnsbl", 0.0, statut=Status.NOT_FOUND)]
    a = correlator.correlate(_ip("203.0.113.7"), propres)
    b = correlator.correlate(_ip("203.0.113.7"), propres + SANS_CLE)
    assert b._computation["coverage"] == a._computation["coverage"] == 1.0
    assert b.confidence == a.confidence


def test_une_panne_reelle_abaisse_bien_la_couverture():
    """En revanche une source SOLLICITEE restee muette doit se voir."""
    propres = [_src("shodan_internetdb", 0.0, statut=Status.NOT_FOUND),
               _src("dnsbl", 0.0, statut=Status.NOT_FOUND)]
    panne = [SourceResult.unavailable("abuseipdb", SourceLevel.QUOTA_API, "HTTP 503")]
    a = correlator.correlate(_ip("203.0.113.7"), propres)
    b = correlator.correlate(_ip("203.0.113.7"), propres + panne)
    assert b._computation["coverage"] < a._computation["coverage"]


def test_le_silence_des_listes_etroites_n_est_pas_un_desaccord():
    """Avant : un C2 actif confirme par Feodo avait 4 % de confiance parce
    que d'autres listes etroites ne le connaissaient pas — c'est leur role."""
    resultats = [
        FEODO(),
        _src("spamhaus", 0.0, SourceLevel.LOCAL_FEED, Status.NOT_FOUND),
        _src("cybercrimetracker", 0.0, SourceLevel.SCRAPING, Status.NOT_FOUND),
        _src("passivedns", 0.0, statut=Status.NOT_FOUND),
        _src("threatfox", 0.0, statut=Status.NOT_FOUND),
    ]
    analyse = correlator.correlate(_ip("198.51.100.9"), resultats)
    assert analyse._computation["concordance"] == 1.0
    assert analyse.confidence >= 0.35


def test_une_source_large_qui_dit_propre_reste_un_desaccord():
    """Le correctif ne doit pas supprimer le desaccord reel : VirusTotal
    qui voit 0 detection contredit bel et bien Feodo."""
    resultats = [FEODO(), _src("virustotal", 0.0, SourceLevel.QUOTA_API,
                               Status.NOT_FOUND)]
    analyse = correlator.correlate(_ip("198.51.100.9"), resultats)
    assert analyse._computation["concordance"] < 1.0


def test_le_produit_des_quatre_facteurs_redonne_toujours_la_confiance():
    resultats = [FEODO(), _src("dnsbl", 0.0, statut=Status.NOT_FOUND),
                 _src("spamhaus", 0.0, SourceLevel.LOCAL_FEED, Status.NOT_FOUND),
                 SourceResult.unavailable("threatfox", SourceLevel.FREE_API, "x")
                 ] + SANS_CLE
    a = correlator.correlate(_ip("198.51.100.9"), resultats)
    c = a._computation
    produit = c["coverage"] * c["concordance"] * c["breadth"] * c["temporal_factor"]
    assert produit == pytest.approx(a.confidence, abs=0.002)


# =====================================================================
# Un fournisseur, une voix
# =====================================================================
def test_shodan_internetdb_et_shodan_ne_votent_pas_deux_fois():
    resultats = [
        _src("shodan_internetdb", 0.6),
        _src("shodan", 0.6, SourceLevel.QUOTA_API),
        _src("abuseipdb", 0.2, SourceLevel.QUOTA_API),
    ]
    analyse = correlator.correlate(_ip("203.0.113.9"), resultats)
    noms = [r.source for r in analyse.results if r.responded]
    assert sum(n.startswith("shodan") for n in noms) == 1


def test_le_verdict_le_plus_informe_du_fournisseur_l_emporte():
    resultats = [
        _src("shodan_internetdb", 0.0, statut=Status.NOT_FOUND),
        _src("shodan", 0.6, SourceLevel.QUOTA_API),
    ]
    analyse = correlator.correlate(_ip("203.0.113.9"), resultats)
    retenus = [r for r in analyse.results if r.source.startswith("shodan")]
    assert [r.source for r in retenus] == ["shodan"]


def test_une_source_sans_cle_reste_visible_dans_le_rapport():
    """La deduplication ne touche que les reponses exploitables."""
    resultats = [_src("shodan_internetdb", 0.0, statut=Status.NOT_FOUND),
                 SourceResult.no_key("shodan", SourceLevel.QUOTA_API),
                 _src("abuseipdb", 0.0, SourceLevel.QUOTA_API, Status.NOT_FOUND)]
    analyse = correlator.correlate(_ip("203.0.113.9"), resultats)
    assert "shodan" in [r.source for r in analyse.results]


# =====================================================================
# Cache : un « inconnu » expire vite, une accusation reste
# =====================================================================
from tools.apis.base import Connector                                 # noqa: E402
from cache.database import get_cache                                  # noqa: E402


class _Sonde(Connector):
    name = "sonde_audit"
    level = SourceLevel.FREE_API
    supports = {IOCType.HASH_SHA256, IOCType.IP}
    nature = "inconnu"

    async def _fetch(self, ioc, gate):
        if self.nature == "inconnu":
            return self.clean(evidence=["inconnu"])
        return self.ok(0.9, evidence=["connu"])


def _duree_memorisee(ioc, nature):
    sonde = _Sonde()
    sonde.nature = nature
    get_cache().invalidate(ioc.value)
    asyncio.run(sonde.fetch(ioc))
    ligne = get_cache()._conn.execute(
        "SELECT created_at, expires_at FROM cache_entries WHERE source = ?",
        ("sonde_audit",)).fetchone()
    return ligne["expires_at"] - ligne["created_at"]


def test_un_hash_inconnu_ne_reste_pas_trente_jours_dans_le_cache():
    """Avant : 30 jours. Un echantillon frais est inconnu quelques heures,
    puis detecte : le memoriser un mois le faisait passer pour sain."""
    duree = _duree_memorisee(_hash(), "inconnu")
    assert duree == pytest.approx(
        config.NEGATIVE_CACHE_TTL_SECONDS[IOCType.HASH_SHA256], abs=2)
    assert duree <= 12 * 3600


def test_un_hash_connu_garde_sa_longue_duree():
    duree = _duree_memorisee(_hash(), "connu")
    assert duree == pytest.approx(
        config.CACHE_TTL_SECONDS[IOCType.HASH_SHA256], abs=2)


def test_les_feeds_locaux_ne_passent_pas_par_le_cache_sql():
    """Lecture en memoire : les cacher coutait une ecriture par indicateur et
    faisait survivre un « absent » apres le rechargement du feed."""
    from tools import feeds
    for classe in (feeds.FeodoFeedConnector, feeds.SpamhausFeedConnector,
                   feeds.URLhausFeedConnector, feeds.MalwareBazaarFeedConnector):
        # Le critere est le NIVEAU : un cinquieme feed ne peut pas l'oublier.
        assert classe.level == SourceLevel.LOCAL_FEED, classe.name


def test_un_feed_local_n_ecrit_rien_dans_le_cache():
    from tools import feeds
    ioc = _ip("203.0.113.55")
    get_cache().invalidate(ioc.value)
    avant = get_cache().stats()["entries_total"]
    asyncio.run(feeds.FeodoFeedConnector().fetch(ioc))
    assert get_cache().stats()["entries_total"] == avant


def test_un_resultat_scrape_positif_est_garde_24_h_au_moins():
    """La regle existait dans config sans que rien ne l'applique : 6 h pour
    une adresse."""
    from tools.scrapers.cybercrimetracker import CyberCrimeTrackerConnector
    c = CyberCrimeTrackerConnector()
    ioc = _ip("203.0.113.9")
    positif = c.cache_ttl(ioc, SourceResult(
        source="cybercrimetracker", level=SourceLevel.SCRAPING,
        status=Status.OK, score=0.9))
    assert positif >= config.SCRAPE_CACHE_TTL


def test_un_inconnu_scrape_expire_vite_comme_les_autres():
    """Le plancher de 24 h pour TOUS les resultats ramenait le cache negatif a
    un jour sur les pages de bac a sable : un echantillon frais, inconnu pour
    quelques heures, passait pour sain toute une journee. La politesse envers
    le site tient au debit et a robots.txt, pas a ce cache."""
    from tools.scrapers.hybrid_analysis import HybridAnalysisConnector
    c = HybridAnalysisConnector()
    inconnu = c.cache_ttl(_hash(), SourceResult.clean(
        "hybrid_analysis", SourceLevel.SCRAPING))
    assert inconnu == config.NEGATIVE_CACHE_TTL_SECONDS[IOCType.HASH_SHA256]
    assert inconnu < config.SCRAPE_CACHE_TTL


# =====================================================================
# Les identifiants du cache ne se retrouvent pas par force brute
# =====================================================================
def test_le_condensat_d_un_indicateur_n_est_pas_un_sha256_nu(tmp_path):
    """Un SHA-256 d'IPv4 se retrouve en quelques secondes (2^32 candidats) :
    la base chiffree aurait quand meme revele les adresses investiguees."""
    from cache.database import ThreatCache
    cache = ThreatCache(path=tmp_path / "c.db")
    nu = hashlib.sha256(b"198.51.100.9").hexdigest()
    assert cache._ioc_hash("198.51.100.9") != nu
    assert cache._key("198.51.100.9", "src") != hashlib.sha256(
        b"src|198.51.100.9").hexdigest()


def test_deux_cles_de_chiffrement_donnent_deux_condensats(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet
    import cache.database as db
    monkeypatch.setattr(db, "_load_or_create_key", lambda: Fernet.generate_key())
    a = db.ThreatCache(path=tmp_path / "a.db")
    b = db.ThreatCache(path=tmp_path / "b.db")
    assert a._ioc_hash("198.51.100.9") != b._ioc_hash("198.51.100.9")


def test_l_invalidation_retrouve_toujours_les_entrees(tmp_path):
    from cache.database import ThreatCache
    cache = ThreatCache(path=tmp_path / "c.db")
    cache.set("198.51.100.9", "src", {"x": 1}, ioc_type=IOCType.IP)
    cache.set("198.51.100.9", "autre", {"x": 2}, ioc_type=IOCType.IP)
    assert cache.invalidate("198.51.100.9", "src") == 1
    assert cache.invalidate("198.51.100.9") == 1


def test_le_journal_d_audit_stocke_un_condensat_cle(tmp_path):
    from cache.database import ThreatCache
    cache = ThreatCache(path=tmp_path / "c.db")
    cache.log_query("198.51.100.9", IOCType.IP, "src", "TLP:CLEAR", "ok")
    ligne = cache._conn.execute("SELECT ioc_hash FROM audit_log").fetchone()
    assert ligne["ioc_hash"] == cache._ioc_hash("198.51.100.9")
    assert ligne["ioc_hash"] != hashlib.sha256(b"198.51.100.9").hexdigest()


# =====================================================================
# Arret anticipe : le silence de listes specialisees n'est pas un consensus
# =====================================================================
class _Cand:
    def __init__(self, name):
        self.name = name


def _muettes(*noms):
    return [SourceResult(source=n, level=SourceLevel.FREE_API,
                         status=Status.NOT_FOUND, score=0.0) for n in noms]


def test_cinq_listes_specialisees_muettes_ne_font_pas_un_verdict_sain():
    """EICAR : MalwareBazaar, ThreatFox, URLhaus, CAPE et Malpedia ne le
    connaissent pas — c'est leur role. Les compter comme « cinq sources
    propres » arretait la descente avant VirusTotal (66/68) : « Benin 0/100 »."""
    from core import source_manager
    noms = ("malwarebazaar", "threatfox", "urlhaus", "cape_sandbox", "malpedia")
    resultats = _muettes(*noms)
    assert all(r.narrow_miss for r in resultats)
    candidats = [_Cand(n) for n in noms] + [_Cand("virustotal")]
    assert source_manager._should_stop(resultats, candidats) is False


def test_un_signal_fort_isole_au_milieu_de_silences_ne_ferme_pas_la_descente():
    """Une seule source forte entouree de listes specialisees muettes n'est
    pas un faisceau concordant : on continue jusqu'a la source a quota."""
    from core import source_manager
    resultats = _muettes("malwarebazaar", "threatfox", "urlhaus", "cape_sandbox")
    resultats.append(_src("otx", 0.9, niveau=SourceLevel.KEYED_API))
    candidats = [_Cand(r.source) for r in resultats] + [_Cand("virustotal")]
    assert source_manager._should_stop(resultats, candidats) is False


def test_deux_verdicts_dont_un_fort_arretent_la_descente():
    from core import source_manager
    resultats = _muettes("urlhaus", "threatfox")
    resultats += [_src("feodo", 0.95, niveau=SourceLevel.LOCAL_FEED),
                  _src("dnsbl", 0.5)]
    candidats = [_Cand(r.source) for r in resultats]
    assert source_manager._should_stop(resultats, candidats) is True


def test_un_consensus_propre_avec_une_source_generaliste_arrete_toujours_la_descente():
    """L'economie de quota des IP et domaines propres est conservee : trois
    listes specialisees muettes ET une source generaliste propre suffisent."""
    from core import source_manager
    resultats = _muettes("feodo", "spamhaus", "urlhaus")
    resultats.append(SourceResult.clean("dnsbl", SourceLevel.FREE_API))
    assert not resultats[-1].narrow_miss
    candidats = [_Cand(r.source) for r in resultats]
    assert source_manager._should_stop(resultats, candidats) is True


# =====================================================================
# Quotas : deux processus, un seul compteur
# =====================================================================
@pytest.fixture
def quota_partage(tmp_path, monkeypatch):
    import core.rate_limiter as rl
    monkeypatch.setattr(rl, "_STATE_PATH", tmp_path / "quota.json")
    return rl


def _limiteur(rl, plafond=10):
    lim = rl.RateLimiter()
    lim._states["src"] = rl._SourceState(
        limit=config.RateLimit(per_day=plafond))
    return lim


def test_deux_processus_additionnent_leurs_requetes(quota_partage):
    """Serveur MCP et tableau de bord : deux processus, un meme fichier.

    Avant, chacun ecrasait le compteur de l'autre et voyait « la moitie » du
    forfait journalier."""
    rl = quota_partage
    serveur, tableau = _limiteur(rl), _limiteur(rl)
    for _ in range(4):
        asyncio.run(serveur.acquire("src"))
    for _ in range(3):
        asyncio.run(tableau.acquire("src"))
    # Le tableau de bord a vu les 4 requetes du serveur : 4 + 3 = 7
    assert tableau.remaining_today("src") == 3
    fichier = json.loads((quota_partage._STATE_PATH).read_text(encoding="utf-8"))
    assert fichier["sources"]["src"]["count"] == 7


def test_le_forfait_commun_est_bien_epuise(quota_partage):
    rl = quota_partage
    serveur, tableau = _limiteur(rl, 5), _limiteur(rl, 5)
    for _ in range(3):
        asyncio.run(serveur.acquire("src"))
    for _ in range(2):
        asyncio.run(tableau.acquire("src"))
    with pytest.raises(rl.QuotaExceeded):
        asyncio.run(serveur.acquire("src"))


def test_l_ecriture_du_quota_est_atomique(quota_partage):
    rl = quota_partage
    lim = _limiteur(rl)
    asyncio.run(lim.acquire("src"))
    assert not list(quota_partage._STATE_PATH.parent.glob("*.tmp"))
    assert json.loads(quota_partage._STATE_PATH.read_text(encoding="utf-8"))


# =====================================================================
# Quotas : ecritures concurrentes
# =====================================================================
def test_chaque_ecriture_a_son_fichier_temporaire(quota_partage, monkeypatch):
    """Un nom fixe faisait se marcher dessus deux processus qui ecrivent en
    meme temps : l'un tronquait ce que l'autre allait renommer."""
    import os
    noms = []
    reel = os.replace

    def espion(src, dst):
        noms.append(os.path.basename(src))
        return reel(src, dst)

    monkeypatch.setattr(os, "replace", espion)
    lim = _limiteur(quota_partage)
    for _ in range(3):
        asyncio.run(lim.acquire("src"))
    assert len(noms) == 3 and len(set(noms)) == 3
    assert all(str(os.getpid()) in n for n in noms)


def test_le_verrou_est_toujours_libere(quota_partage):
    lim = _limiteur(quota_partage)
    asyncio.run(lim.acquire("src"))
    assert not list(quota_partage._STATE_PATH.parent.glob("*.lock"))
    assert not list(quota_partage._STATE_PATH.parent.glob("*.tmp"))


def test_un_verrou_orphelin_ne_bloque_pas_les_quotas(quota_partage):
    """Un processus tue en pleine ecriture laisse son verrou : le suivant le
    reprend au lieu d'attendre indefiniment."""
    import os
    import time
    verrou = quota_partage._STATE_PATH.with_suffix(".lock")
    verrou.write_text("")
    vieux = time.time() - 60
    os.utime(verrou, (vieux, vieux))
    debut = time.perf_counter()
    asyncio.run(_limiteur(quota_partage).acquire("src"))
    assert time.perf_counter() - debut < 1.0
    assert json.loads(quota_partage._STATE_PATH.read_text(encoding="utf-8"))


def test_un_verrou_recent_retarde_sans_jamais_bloquer(quota_partage):
    import time
    verrou = quota_partage._STATE_PATH.with_suffix(".lock")
    verrou.write_text("")                       # pris, et tout frais
    debut = time.perf_counter()
    asyncio.run(_limiteur(quota_partage).acquire("src"))       # doit aboutir
    assert time.perf_counter() - debut < 1.5
    assert quota_partage._STATE_PATH.exists()
    verrou.unlink(missing_ok=True)
