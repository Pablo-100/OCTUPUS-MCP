"""Fraicheur : ce qu'on sait, ce qu'on declare, ce qu'on ignore.

Le moteur traitait toute reponse non datee comme parfaitement fraiche. Le
raisonnement — « un feed ne contient que des entrees vivantes » — est
juste POUR UN FEED, et il avait ete etendu a tout le reste.

Trois niveaux, testes ici dans cet ordre :

  1. extraire les dates qui existent deja ;
  2. declarer les cas ou 1.0 est exact, et seulement ceux-la ;
  3. faire porter le residu inconnu par la CONFIANCE, jamais par le score.
"""
from __future__ import annotations

import datetime
import inspect
from datetime import timedelta, timezone
from pathlib import Path

import pytest

import config
from config import IOCType, SourceLevel
from core.models import IOC, SourceResult, Status
from tools import correlator

MAINTENANT = datetime.datetime.now(timezone.utc)
RACINE = Path(__file__).resolve().parent.parent


def _src(nom, score, niveau, date=None, statut=Status.OK):
    return SourceResult(source=nom, level=niveau, status=statut,
                        score=score, observed_at=date)


def _hash():
    return IOC(value="e" * 64, type=IOCType.HASH_SHA256)


# =====================================================================
# Niveau 1 — les dates qui existent sont extraites
# =====================================================================
def test_le_feed_local_date_sa_reponse():
    """La date d'un feed est celle de son fichier, pas « maintenant »."""
    from tools.feeds import SPAMHAUS

    if not SPAMHAUS.available:
        pytest.skip("feed Spamhaus absent — lancer scripts/bootstrap.py")
    vu = SPAMHAUS.observed_at()
    assert vu is not None
    assert vu <= datetime.datetime.now(timezone.utc)


def test_spamhaus_transmet_la_date_du_feed():
    from tools.feeds import SpamhausFeedConnector

    source = inspect.getsource(SpamhausFeedConnector)
    assert "observed_at=SPAMHAUS.observed_at()" in source, \
        "une correspondance Spamhaus doit porter la date du fichier"


def test_openphish_remonte_l_age_du_flux():
    """Il suivait deja feed_age_minutes sans le transmettre au moteur."""
    source = (RACINE / "tools/apis/openphish.py").read_text(encoding="utf-8")
    assert source.count("observed_at=vu_le") >= 3, \
        "tous les verdicts d'OpenPhish doivent porter la date du flux"


def test_shodan_lit_last_update():
    source = (RACINE / "tools/apis/shodan_client.py").read_text(encoding="utf-8")
    assert 'parse_date(payload.get("last_update"))' in source


@pytest.mark.parametrize("texte, attendu", [
    ("Rapport analyse le 2026-09-10T14:22:00", "2026-09-10"),
    ("Soumis 2026-08-01, analyse 2026-09-12, base 2026-09-15", "2026-09-15"),
    ("Certificat valide jusqu au 2099-01-01", None),
    ("Analyse 2026-09-12, certificat valide 2099-01-01", "2026-09-12"),
    ("Nouvelle maquette sans horodatage", None),
])
def test_date_lue_dans_une_page_de_bac_a_sable(texte, attendu):
    """La plus recente est retenue ; une date future est une erreur de
    lecture, pas une observation."""
    from tools.scrapers.base import ScraperConnector

    d = ScraperConnector._date_de_page(texte)
    assert (d.date().isoformat() if d else None) == attendu


# =====================================================================
# Niveau 2 — la fraicheur exacte est declaree, pas subie
# =====================================================================
def test_la_fraicheur_exacte_reste_une_exception_justifiee():
    """Cette liste doit rester courte : c'est une derogation, pas un
    confort. Chaque membre doit pouvoir demontrer que 1.0 est un FAIT.

    Le test ne fige pas la composition — RDAP l'a rejointe legitimement
    apres coup — mais il interdit qu'elle enfle sans justification.
    """
    import logging
    logging.disable(logging.CRITICAL)
    from core.source_manager import registry

    assert len(config.FRESHNESS_EXACT_SOURCES) <= 5,         "trop de derogations : la fraicheur exacte redevient un defaut"

    # Chaque membre doit exister et declarer le drapeau dans son code.
    noms = {c.name for c in registry()}
    for nom in config.FRESHNESS_EXACT_SOURCES:
        assert nom in noms, f"{nom} declare exact mais absent du registre"
    declares = {c.name for c in registry()
                if getattr(c, "freshness_is_exact", False)}
    assert declares == config.FRESHNESS_EXACT_SOURCES


@pytest.mark.parametrize("chemin, classe", [
    ("tools.apis.dnsbl", "DNSBLConnector"),
    ("tools.scrapers.malpedia", "MalpediaConnector"),
])
def test_la_declaration_est_justifiee_dans_le_code(chemin, classe):
    """Un drapeau sans raison redeviendrait un defaut silencieux."""
    Classe = getattr(__import__(chemin, fromlist=[classe]), classe)
    assert Classe.freshness_is_exact is True
    source = Path(inspect.getfile(Classe)).read_text(encoding="utf-8")
    avant = source.split("freshness_is_exact")[0][-700:]
    assert "FRESHNESS_EXACT_SOURCES" in avant, \
        "la declaration doit renvoyer a la table de config"


def test_declaration_et_table_ne_divergent_pas():
    import logging
    logging.disable(logging.CRITICAL)
    from core.source_manager import registry

    declares = {c.name for c in registry()
                if getattr(c, "freshness_is_exact", False)}
    assert declares == config.FRESHNESS_EXACT_SOURCES


def test_une_source_exacte_n_est_pas_penalisee():
    a = correlator.correlate(IOC(value="1.2.3.4", type=IOCType.IP), [
        _src("dnsbl", 0.8, SourceLevel.FREE_API),
        _src("malpedia", 0.7, SourceLevel.SCRAPING),
    ])
    assert a.temporal_coverage == 1.0
    assert not a.undated_sources


# =====================================================================
# Niveau 3 — l'inconnu pese sur la confiance, jamais sur le score
# =====================================================================
def test_une_source_non_datee_ne_change_pas_le_score():
    """Ne pas connaitre la date d'une observation ne la rend pas fausse."""
    datee = correlator.correlate(_hash(), [
        _src("anyrun", 0.9, SourceLevel.SCRAPING, MAINTENANT),
        _src("joesandbox", 0.9, SourceLevel.SCRAPING, MAINTENANT),
    ])
    non_datee = correlator.correlate(_hash(), [
        _src("anyrun", 0.9, SourceLevel.SCRAPING),
        _src("joesandbox", 0.9, SourceLevel.SCRAPING),
    ])
    assert non_datee.score == pytest.approx(datee.score, abs=0.05)


def test_une_source_non_datee_fait_baisser_la_confiance():
    datee = correlator.correlate(_hash(), [
        _src("anyrun", 0.9, SourceLevel.SCRAPING, MAINTENANT),
        _src("joesandbox", 0.9, SourceLevel.SCRAPING, MAINTENANT),
    ])
    non_datee = correlator.correlate(_hash(), [
        _src("anyrun", 0.9, SourceLevel.SCRAPING),
        _src("joesandbox", 0.9, SourceLevel.SCRAPING),
    ])
    assert non_datee.confidence < datee.confidence
    assert non_datee.undated_sources == ["anyrun", "joesandbox"]


def test_la_baisse_de_confiance_est_bornee_par_le_plancher():
    """Un faisceau entierement non date garde 60 % de sa confiance."""
    a = correlator.correlate(_hash(), [
        _src("anyrun", 0.9, SourceLevel.SCRAPING),
        _src("joesandbox", 0.9, SourceLevel.SCRAPING),
        _src("urlvoid", 0.9, SourceLevel.SCRAPING),
    ])
    assert a.temporal_coverage == 0.0
    comp = a.__dict__["_computation"]
    assert comp["temporal_factor"] == pytest.approx(
        config.TEMPORAL_COVERAGE_FLOOR, abs=0.001)


def test_bloquant_bac_a_sable_seul_reste_au_dessus_de_30():
    """Test BLOQUANT. Un verdict de bac a sable est du comportement
    observe — le signal le plus probant dont on dispose. Le faire chuter
    parce qu'il ne porte pas de date serait une faute d'analyse."""
    a = correlator.correlate(_hash(), [
        _src("anyrun", 0.95, SourceLevel.SCRAPING),
        _src("joesandbox", 0.90, SourceLevel.SCRAPING),
        _src("virustotal", 0.0, SourceLevel.QUOTA_API,
             MAINTENANT - timedelta(hours=2), Status.NOT_FOUND),
    ])
    assert a.score >= 30.0, f"score tombe a {a.score} — regression inacceptable"


def test_le_jeu_de_reference_reste_conforme():
    """Les corrections de score protegent les cas de reference."""
    c2 = correlator.correlate(IOC(value="185.220.101.45", type=IOCType.IP), [
        _src("feodo", 1.0, SourceLevel.LOCAL_FEED),
    ])
    assert c2.score >= 70.0, "un C2 confirme doit rester au-dessus de 70"

    bon = correlator.correlate(IOC(value="8.8.8.8", type=IOCType.IP), [
        _src("abuseipdb", 0.4, SourceLevel.QUOTA_API, MAINTENANT),
        _src("dnsbl", 0.3, SourceLevel.FREE_API),
    ])
    assert bon.score < 20.0, "8.8.8.8 doit rester benin"


# =====================================================================
# Restitution : la baisse doit etre explicable, partout
# =====================================================================
def test_le_calcul_de_confiance_reste_refaisable_a_la_main():
    """REQ-S-08 : le produit publie doit correspondre aux facteurs."""
    a = correlator.correlate(_hash(), [
        _src("anyrun", 0.95, SourceLevel.SCRAPING),
        _src("virustotal", 0.8, SourceLevel.QUOTA_API,
             MAINTENANT - timedelta(hours=3)),
    ])
    comp = a.__dict__["_computation"]
    produit = (comp["coverage"] * comp["concordance"]
               * comp["breadth"] * comp["temporal_factor"])
    assert produit == pytest.approx(a.confidence, abs=0.002)

    texte = correlator.explain(a)
    assert "Temporel" in texte
    assert "x temporel" in texte, "la formule publiee doit citer le facteur"


def test_les_quatre_facteurs_figurent_dans_la_sortie():
    """Le produit doit etre refaisable depuis la SORTIE, pas seulement
    depuis l'etat interne du moteur.

    Le correlateur calculait bien le facteur temporel et le test
    precedent le verifiait — mais la couche d'exposition n'en recopiait
    que trois. Un lecteur du JSON qui multipliait couverture x
    concordance x ampleur obtenait un produit superieur a la confiance
    publiee, sans rien dans le bloc d'audit pour expliquer l'ecart : il
    lui fallait aller lire le texte de l'explication.
    """
    from core import pipeline

    a = correlator.correlate(_hash(), [
        _src("anyrun", 0.95, SourceLevel.SCRAPING),
        _src("virustotal", 0.8, SourceLevel.QUOTA_API,
             MAINTENANT - timedelta(hours=3)),
    ])
    audit = pipeline.render(a, verbose=True)["audit"]

    for cle in ("coverage", "concordance", "breadth", "temporal_factor"):
        assert audit.get(cle) is not None, "facteur absent du bloc audit : " + cle

    produit = (audit["coverage"] * audit["concordance"]
               * audit["breadth"] * audit["temporal_factor"])
    assert produit == pytest.approx(a.confidence, abs=0.002),         "les facteurs publies doivent redonner la confiance publiee"

    # Ce qui permet de comprendre le facteur, pas seulement de le constater.
    assert audit.get("temporal_coverage") is not None
    assert audit.get("temporal_floor") is not None
    assert "undated_sources" in audit,         "le lecteur doit pouvoir savoir QUELLES sources ne datent pas"


def test_le_rapport_pdf_nomme_la_fraicheur_inconnue():
    """Demande explicitement : pas seulement le tableau de bord.

    Sans cette mention, le lecteur du rapport verrait une confiance plus
    basse sans savoir pourquoi.
    """
    source = (RACINE / "tools/report.py").read_text(encoding="utf-8")
    assert "Fraicheur inconnue" in source
    avant, apres = source.split("Fraicheur inconnue", 1)
    assert "undated_sources" in avant[-500:], \
        "la mention doit etre conditionnee aux sources non datees"
    assert "temporal_coverage" in apres[:800], \
        "le rapport doit chiffrer la part datee"
    assert "ne la rend pas fausse" in apres[:800], \
        "le rapport doit dire que le score n'en depend pas"


def test_le_commentaire_du_moteur_ne_justifie_plus_tout():
    """« les feeds ne contiennent que des entrees vivantes » est vrai pour
    un feed. Il ne doit plus servir de justification par defaut."""
    doc = inspect.getdoc(correlator.freshness_factor)
    assert "FAUTE DE MIEUX" in doc
    assert "vrai POUR UN FEED" in doc
    assert "ne doit plus servir" in doc
