"""Scoring deterministe — REQ-S-08 et REQ-NF-06.

Tests hors ligne : les verdicts de sources sont fabriques a la main, ce
qui permet de verifier la FORMULE elle-meme sans dependre du reseau ni
consommer de quota. C'est aussi ce qui rend la suite executable en
integration continue.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import config
from config import IOCType, SourceLevel
from core.models import IOC, SourceResult, Status
from core.tlp import TLPLevel
from tools import correlator


def _src(name, score, *, level=SourceLevel.FREE_API, status=Status.OK,
         observed_at=None, data=None, mitre=None) -> SourceResult:
    return SourceResult(source=name, level=level, status=status, score=score,
                        observed_at=observed_at, data=data or {},
                        mitre=mitre or [])


def _ioc(value="45.33.32.156", kind=IOCType.IP, tlp=TLPLevel.CLEAR) -> IOC:
    return IOC(value=value, type=kind, tlp=tlp)


# ---------------------------------------------------------------------
# La formule
# ---------------------------------------------------------------------
def test_formule_moyenne_ponderee():
    """100 x somme(wi.si.fi) / somme(wi), calcul refait a la main."""
    results = [
        _src("virustotal", 1.0),   # w=25
        _src("abuseipdb", 0.5),    # w=20
        _src("threatfox", 0.0),    # w=10
    ]
    analysis = correlator.correlate(_ioc(), results)

    attendu = 100 * (25 * 1.0 + 20 * 0.5 + 10 * 0.0) / (25 + 20 + 10)
    assert analysis.score == pytest.approx(attendu, abs=0.01)
    assert analysis.score == pytest.approx(63.64, abs=0.01)


def test_denominateur_ignore_les_sources_muettes():
    """Une source en panne ne doit pas diluer le verdict des autres."""
    vivantes = [_src("virustotal", 1.0), _src("abuseipdb", 1.0)]
    avec_panne = vivantes + [
        SourceResult.unavailable("otx", SourceLevel.KEYED_API, "timeout"),
        SourceResult.blocked("shodan", SourceLevel.QUOTA_API, "TLP"),
        SourceResult.no_key("greynoise", SourceLevel.KEYED_API),
    ]
    a1 = correlator.correlate(_ioc(), vivantes)
    a2 = correlator.correlate(_ioc(), avec_panne)
    assert a1.score == a2.score == pytest.approx(100.0)


def test_not_found_compte_comme_reponse():
    """« Inconnu de nos bases » est un indice de benignite, pas une panne.

    Pour une source a couverture LARGE, ce silence pese son poids plein.
    """
    results = [
        _src("virustotal", 1.0),                       # w=25
        _src("ipvoid", 0.0, status=Status.NOT_FOUND),  # w=8, couverture large
    ]
    analysis = correlator.correlate(_ioc(), results)
    attendu = 100 * (25 * 1.0) / (25 + 8)
    assert analysis.score == pytest.approx(attendu, abs=0.01)


def test_silence_dune_source_specialisee_pese_moins():
    """Feodo ne connait que des C2 : son silence ne prouve pas la benignite.

    Sans ce correctif, trois listes curees muettes suffiraient a diluer le
    verdict d'une quatrieme source qui, elle, a identifie la menace.
    """
    large = [_src("virustotal", 1.0), _src("ipvoid", 0.0, status=Status.NOT_FOUND)]
    etroite = [_src("virustotal", 1.0),
               _src("feodo", 0.0, status=Status.NOT_FOUND,
                    level=SourceLevel.LOCAL_FEED)]

    s_large = correlator.correlate(_ioc(), large).score
    s_etroite = correlator.correlate(_ioc(), etroite).score

    # Feodo pese 20 mais son silence ne compte que pour 20 x 0,25 = 5,
    # soit moins que les 8 d'IPVoid : le score reste donc plus haut.
    assert s_etroite > s_large
    attendu = 100 * (25 * 1.0) / (25 + 20 * config.NARROW_MISS_WEIGHT_FACTOR)
    assert s_etroite == pytest.approx(attendu, abs=0.01)


def test_hit_dune_source_probante_ne_se_dilue_pas():
    """Un C2 actif confirme ne redevient pas benin faute de confirmation."""
    results = [
        _src("feodo", 0.95, level=SourceLevel.LOCAL_FEED),   # hit probant
        _src("spamhaus", 0.0, status=Status.NOT_FOUND,
             level=SourceLevel.LOCAL_FEED),
        _src("shodan_internetdb", 0.0, status=Status.NOT_FOUND),
    ]
    analysis = correlator.correlate(_ioc(), results)

    assert analysis.score >= config.AUTHORITATIVE_SCORE_FLOOR
    adj = [a for a in analysis.adjustments
           if a["rule"] == "authoritative_source_floor"]
    assert adj and adj[0]["source"] == "feodo"


def test_allowlist_prime_sur_le_plancher_probant():
    """Le plafond anti-faux-positifs l'emporte sur le plancher probant."""
    results = [_src("feodo", 0.95, level=SourceLevel.LOCAL_FEED)]
    analysis = correlator.correlate(_ioc(value="8.8.8.8"), results)
    assert analysis.score <= config.ALLOWLIST_SCORE_CAP
    assert not any(a["rule"] == "authoritative_source_floor"
                   for a in analysis.adjustments)


def test_deduplication_une_source_une_voix():
    """MalwareBazaar existe en feed local ET en API : une seule voix.

    Sans deduplication, un « inconnu » compterait deux fois au
    denominateur et ecraserait le verdict des autres sources.
    """
    results = [
        _src("virustotal", 1.0),
        _src("malwarebazaar", 0.0, status=Status.NOT_FOUND,
             level=SourceLevel.LOCAL_FEED),
        _src("malwarebazaar", 0.0, status=Status.NOT_FOUND,
             level=SourceLevel.FREE_API),
    ]
    analysis = correlator.correlate(_ioc(), results)
    noms = [r.source for r in analysis.results]
    assert noms.count("malwarebazaar") == 1


def test_deduplication_retient_le_verdict_le_plus_informe():
    """Entre « connu » et « inconnu » pour la meme source, « connu » gagne."""
    results = [
        _src("malwarebazaar", 0.0, status=Status.NOT_FOUND,
             level=SourceLevel.LOCAL_FEED),
        _src("malwarebazaar", 0.92, status=Status.OK,
             level=SourceLevel.FREE_API),
    ]
    analysis = correlator.correlate(_ioc(value="a" * 64,
                                         kind=IOCType.HASH_SHA256), results)
    retenu = [r for r in analysis.results if r.source == "malwarebazaar"]
    assert len(retenu) == 1 and retenu[0].status == Status.OK


def test_aucune_source_ne_produit_pas_de_verdict():
    results = [SourceResult.unavailable("virustotal", SourceLevel.QUOTA_API, "down")]
    analysis = correlator.correlate(_ioc(), results)
    assert analysis.score == 0.0
    assert analysis.confidence == 0.0
    assert analysis.band == "indetermine"
    assert analysis.degraded is True
    assert "ne pas conclure" in analysis.recommended_action.lower()


# ---------------------------------------------------------------------
# Determinisme — REQ-NF-06
# ---------------------------------------------------------------------
def test_determinisme_strict():
    """Memes entrees, meme sortie. Repete plusieurs fois.

    Les verdicts sont non dates : le facteur de fraicheur vaut 1,0 et le
    score ne depend que de la formule. C'est la propriete a garantir —
    avec une date d'observation, l'horloge est une entree du calcul, et
    le determinisme s'entend alors « a instant donne » (voir le test
    suivant).
    """
    results = [
        _src("virustotal", 0.73),
        _src("abuseipdb", 0.41),
        _src("otx", 0.6),
    ]
    scores = {correlator.correlate(_ioc(), results).score for _ in range(50)}
    assert len(scores) == 1, "le score doit etre strictement reproductible"


def test_determinisme_a_instant_donne():
    """Avec une date d'observation, deux calculs rapproches concordent."""
    fixe = datetime(2026, 1, 1, tzinfo=timezone.utc)
    results = [_src("virustotal", 0.73, observed_at=fixe)]
    a = correlator.correlate(_ioc(), results).score
    b = correlator.correlate(_ioc(), results).score
    assert a == pytest.approx(b, abs=1e-6)


def test_ordre_des_sources_sans_effet():
    """La moyenne ponderee ne depend pas de l'ordre d'arrivee."""
    a = [_src("virustotal", 0.8), _src("abuseipdb", 0.2), _src("threatfox", 0.5)]
    b = list(reversed(a))
    assert (correlator.correlate(_ioc(), a).score
            == pytest.approx(correlator.correlate(_ioc(), b).score))


# ---------------------------------------------------------------------
# Fraicheur
# ---------------------------------------------------------------------
def test_facteur_fraicheur_demi_vie():
    maintenant = datetime.now(timezone.utc)
    assert correlator.freshness_factor(maintenant, 3) == pytest.approx(1.0, abs=0.01)
    assert correlator.freshness_factor(
        maintenant - timedelta(days=3), 3) == pytest.approx(0.5, abs=0.01)
    assert correlator.freshness_factor(
        maintenant - timedelta(days=6), 3) == pytest.approx(0.25, abs=0.01)
    assert correlator.freshness_factor(None, 3) == 1.0


def test_observation_ancienne_pese_moins():
    recent = _src("virustotal", 1.0, observed_at=datetime.now(timezone.utc))
    ancien = _src("virustotal", 1.0,
                  observed_at=datetime.now(timezone.utc) - timedelta(days=9))
    s_recent = correlator.correlate(_ioc(), [recent]).score
    s_ancien = correlator.correlate(_ioc(), [ancien]).score
    assert s_recent > s_ancien
    assert s_ancien == pytest.approx(12.5, abs=1.0)   # 3 demi-vies de 3 jours


def test_demi_vie_depend_du_type_dioc():
    """Un malware ne redevient pas sain ; une IP change de main vite."""
    vieux = datetime.now(timezone.utc) - timedelta(days=30)
    src_ip = _src("virustotal", 1.0, observed_at=vieux)
    s_ip = correlator.correlate(_ioc(kind=IOCType.IP), [src_ip]).score
    s_hash = correlator.correlate(
        _ioc(value="a" * 64, kind=IOCType.HASH_SHA256), [src_ip]).score
    assert s_hash > s_ip


# ---------------------------------------------------------------------
# Corrections — anti faux positifs
# ---------------------------------------------------------------------
def test_allowlist_plafonne_le_score():
    """8.8.8.8 cumule des signalements errones : il doit rester benin."""
    results = [_src("abuseipdb", 1.0), _src("ipvoid", 1.0)]
    analysis = correlator.correlate(_ioc(value="8.8.8.8"), results)
    assert analysis.score <= config.ALLOWLIST_SCORE_CAP
    assert analysis.band == "benin"
    assert any(a["rule"] == "allowlist_infrastructure" for a in analysis.adjustments)


def test_allowlist_domaine():
    results = [_src("urlvoid", 1.0)]
    analysis = correlator.correlate(
        _ioc(value="google.com", kind=IOCType.DOMAIN), results)
    assert analysis.score <= config.ALLOWLIST_SCORE_CAP


def test_correctif_greynoise_retire_quinze_points():
    base = [_src("abuseipdb", 0.8)]
    avec_gn = base + [_src("greynoise", 0.0, status=Status.NOT_FOUND,
                           data={"classification": "benign"})]

    s_base = correlator.correlate(_ioc(), base).score
    a_gn = correlator.correlate(_ioc(), avec_gn)

    assert a_gn.score < s_base
    adj = [a for a in a_gn.adjustments if a["rule"] == "greynoise_benign_mass_scanner"]
    assert adj, "l'ajustement GreyNoise doit etre trace"
    assert adj[0]["delta"] == config.GREYNOISE_BENIGN_ADJUSTMENT == -15


def test_greynoise_ne_rend_jamais_le_score_negatif():
    results = [
        _src("abuseipdb", 0.05),
        _src("greynoise", 0.0, status=Status.NOT_FOUND,
             data={"classification": "benign"}),
    ]
    analysis = correlator.correlate(_ioc(), results)
    assert 0.0 <= analysis.score <= 100.0


def test_score_toujours_borne():
    for score in (0.0, 0.5, 1.0):
        results = [_src(name, score) for name in config.SOURCE_WEIGHTS]
        analysis = correlator.correlate(_ioc(), results)
        assert 0.0 <= analysis.score <= 100.0


# ---------------------------------------------------------------------
# Confiance
# ---------------------------------------------------------------------
def test_confiance_augmente_avec_la_convergence():
    """Un score de 85 sur une source ne vaut pas 85 sur six sources."""
    une = [_src("virustotal", 0.9)]
    six = [_src(n, 0.9) for n in
           ("virustotal", "abuseipdb", "otx", "threatfox", "talos", "ipvoid")]
    c1 = correlator.correlate(_ioc(), une).confidence
    c6 = correlator.correlate(_ioc(), six).confidence
    assert c6 > c1


def test_confiance_baisse_si_les_sources_divergent():
    concordantes = [_src("virustotal", 0.9), _src("abuseipdb", 0.9),
                    _src("otx", 0.9)]
    divergentes = [_src("virustotal", 0.9), _src("abuseipdb", 0.0),
                   _src("otx", 0.9)]
    assert (correlator.correlate(_ioc(), concordantes).confidence
            > correlator.correlate(_ioc(), divergentes).confidence)


# ---------------------------------------------------------------------
# Classification et tracabilite
# ---------------------------------------------------------------------
@pytest.mark.parametrize("score,band", [
    (0, "benin"), (19, "benin"), (20, "suspect_faible"), (39, "suspect_faible"),
    (40, "suspect"), (59, "suspect"), (60, "probablement_malveillant"),
    (79, "probablement_malveillant"), (80, "malveillant_confirme"),
    (100, "malveillant_confirme"),
])
def test_bandes_de_classification(score, band):
    assert config.band_for_score(score)[0] == band


def test_tracabilite_complete():
    """REQ-S-08 : chaque point du score remonte a sa source."""
    results = [_src("virustotal", 0.8), _src("abuseipdb", 0.4)]
    analysis = correlator.correlate(_ioc(), results)
    comp = analysis.__dict__["_computation"]

    assert len(comp["contributions"]) == 2
    for c in comp["contributions"]:
        assert {"source", "weight", "normalized_score",
                "freshness", "contribution_points"} <= set(c)

    total = sum(c["contribution_points"] for c in comp["contributions"])
    assert total / comp["denominator"] == pytest.approx(comp["raw_score"], abs=0.01)


def test_explication_lisible():
    results = [_src("virustotal", 0.8), _src("feodo", 1.0,
                                             level=SourceLevel.LOCAL_FEED)]
    texte = correlator.explain(correlator.correlate(_ioc(), results))
    assert "Numerateur" in texte and "Denominateur" in texte
    assert "virustotal" in texte and "feodo" in texte


def test_mitre_conserve_sa_source():
    """Regle absolue : aucune technique sans source."""
    results = [
        _src("otx", 0.8, mitre=["T1071", "T1105"]),
        _src("feodo", 0.9, level=SourceLevel.LOCAL_FEED, mitre=["T1071"]),
    ]
    analysis = correlator.correlate(_ioc(), results)
    for technique in analysis.mitre_techniques:
        assert technique["sources"], "technique sans source : interdit"
    t1071 = next(t for t in analysis.mitre_techniques if t["id"] == "T1071")
    assert set(t1071["sources"]) == {"otx", "feodo"}
