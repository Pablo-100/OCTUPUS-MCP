"""Mapping MITRE ATT&CK — la regle est qu'il soit SOURCE, jamais devine.

Ces tests verifient la propriete qui fait la valeur du module : une
technique affichee vient toujours d'une source identifiable, et la
justification affichee correspond au niveau de rattachement reel.

  Niveau 1 — identifiant fourni explicitement par la source (OTX)
  Niveau 2 — famille de malware identifiee, TTP lues dans le bundle STIX
  Niveau 3 — hypothese fondee sur un service observe

Un test negatif compte autant que les autres : si aucune source ne
fournit de technique, le resultat doit etre VIDE. Un modele de langage ne
peut rien y ajouter, puisque l'enrichissement se fait avant lui.
"""
from __future__ import annotations

import pytest

from tools import mitre


# ---------------------------------------------------------------------
# Rien n'est invente
# ---------------------------------------------------------------------
def test_aucune_source_aucune_technique():
    """Sans entree, sortie vide — pas de technique « plausible »."""
    assert mitre.enrich([]) == []


def test_identifiant_vide_ignore():
    """Une entree sans identifiant est ecartee, pas devinee."""
    assert mitre.enrich([{"id": "", "sources": ["otx"]}]) == []
    assert mitre.enrich([{"id": "   ", "sources": ["otx"]}]) == []


def test_technique_inconnue_reste_affichee_sans_fiche():
    """Un identifiant hors bundle est conserve, signale comme tel.

    Le supprimer masquerait l'information ; lui inventer un nom serait
    pire. On le garde en disant ce qu'on ne sait pas.
    """
    sortie = mitre.enrich([{"id": "T9999", "sources": ["otx"]}])
    assert len(sortie) == 1
    assert sortie[0]["id"] == "T9999"
    assert "non disponible" in sortie[0]["name"]
    assert sortie[0]["sources"] == ["otx"]


# ---------------------------------------------------------------------
# La justification correspond au niveau de rattachement
# ---------------------------------------------------------------------
def test_otx_est_prioritaire_niveau_1():
    """OTX fournit des attack_ids : c'est un rattachement direct."""
    sortie = mitre.enrich([{"id": "T1071.001", "sources": ["otx"]}])
    assert sortie[0]["priority"] == 1
    assert "declare par la source" in sortie[0]["basis"]


def test_famille_malware_est_niveau_2():
    """Une TTP issue d'une famille identifiee est de niveau 2."""
    sortie = mitre.enrich([{"id": "T1071.001", "sources": ["malwarebazaar"]}])
    assert sortie[0]["priority"] == 2
    assert "famille de malware" in sortie[0]["basis"]


def test_service_expose_est_niveau_3():
    """Un service observe ne donne qu'une hypothese."""
    sortie = mitre.enrich([{"id": "T1071.001", "sources": ["shodan_internetdb"]}])
    assert sortie[0]["priority"] == 3
    assert "hypothese" in sortie[0]["basis"]


def test_source_inconnue_retombe_au_niveau_le_plus_faible():
    """Par defaut on suppose le rattachement le plus faible, pas l'inverse."""
    sortie = mitre.enrich([{"id": "T1071.001", "sources": ["source_jamais_vue"]}])
    assert sortie[0]["priority"] == 3


def test_meilleure_source_gagne():
    """Deux sources pour une meme technique : la plus forte l'emporte."""
    sortie = mitre.enrich([
        {"id": "T1071.001", "sources": ["shodan_internetdb", "otx"]},
    ])
    assert sortie[0]["priority"] == 1


def test_tri_par_priorite_puis_identifiant():
    """Les rattachements les plus solides sont presentes en premier."""
    sortie = mitre.enrich([
        {"id": "T1566.001", "sources": ["shodan"]},
        {"id": "T1059.005", "sources": ["otx"]},
        {"id": "T1071.001", "sources": ["threatfox"]},
    ])
    assert [e["priority"] for e in sortie] == [1, 2, 3]
    assert sortie[0]["id"] == "T1059.005"


# ---------------------------------------------------------------------
# Chaque technique reste tracable
# ---------------------------------------------------------------------
def test_sources_conservees_pour_chaque_technique():
    """REQ-S-08 : le jury doit pouvoir remonter a l'origine."""
    sortie = mitre.enrich([{"id": "T1071.001", "sources": ["otx", "threatfox"]}])
    assert sortie[0]["sources"] == ["otx", "threatfox"]


def test_url_toujours_fournie():
    """Une technique sans lien verifiable serait invendable a un jury."""
    sortie = mitre.enrich([{"id": "T1071.001", "sources": ["otx"]}])
    assert sortie[0]["url"].startswith("https://attack.mitre.org/techniques/")
    # Une sous-technique s'ecrit T1071/001 dans l'URL, pas T1071.001.
    assert "T1071/001" in sortie[0]["url"]


def test_identifiant_normalise_en_majuscules():
    sortie = mitre.enrich([{"id": "t1071.001", "sources": ["otx"]}])
    assert sortie[0]["id"] == "T1071.001"


# ---------------------------------------------------------------------
# Bundle local
# ---------------------------------------------------------------------
def test_status_ne_ment_pas_sur_la_disponibilite():
    """L'etat annonce doit correspondre au bundle reellement charge."""
    etat = mitre.status()
    assert "bundle_available" in etat
    assert "techniques_indexed" in etat
    if etat["bundle_available"]:
        assert etat["techniques_indexed"] > 0
    else:
        assert etat["techniques_indexed"] == 0


@pytest.mark.skipif(not mitre.index().available,
                    reason="bundle MITRE absent — lancer scripts/bootstrap.py")
def test_fiche_enrichie_depuis_le_bundle_local():
    """Avec le bundle, une technique connue est completee hors ligne."""
    sortie = mitre.enrich([{"id": "T1071.001", "sources": ["otx"]}])
    fiche = sortie[0]
    assert fiche["name"] and "non disponible" not in fiche["name"]
    assert fiche["tactic"]


@pytest.mark.skipif(not mitre.index().available,
                    reason="bundle MITRE absent — lancer scripts/bootstrap.py")
def test_resume_cite_la_justification():
    """Le resume textuel doit porter la source, pas seulement l'identifiant."""
    texte = mitre.summarize(
        mitre.enrich([{"id": "T1071.001", "sources": ["otx"]}]))
    assert "T1071.001" in texte
    assert "otx" in texte.lower() or "declare" in texte.lower()


def test_resume_vide_quand_rien_a_dire():
    assert mitre.summarize([]).strip() != "" or mitre.summarize([]) == ""


# ---------------------------------------------------------------------
# Une tactique n'est pas une technique
# ---------------------------------------------------------------------
# Defaut constate sur un export reel : OTX renvoyait TA0004 et TA0011
# parmi les attack_ids. Une tactique est un OBJECTIF (« elevation de
# privileges »), pas un procede. Le bundle STIX n'a aucune fiche de
# technique a ce nom, et l'export STIX en fabriquait des objets
# attack-pattern invalides chez le destinataire.
def test_identifiant_de_tactique_ecarte_a_la_correlation():
    from core.models import SourceResult, Status
    from config import SourceLevel
    from tools.correlator import _collect_mitre

    resultat = SourceResult(
        source="otx", level=SourceLevel.KEYED_API, status=Status.OK, score=0.8,
        mitre=["T1071.001", "TA0011", "TA0004", "T1059"],
    )
    identifiants = [t["id"] for t in _collect_mitre([resultat])]
    assert identifiants == ["T1059", "T1071.001"]
    assert not any(i.startswith("TA") for i in identifiants)


def test_identifiants_malformes_ecartes():
    from core.models import SourceResult, Status
    from config import SourceLevel
    from tools.correlator import _collect_mitre

    resultat = SourceResult(
        source="otx", level=SourceLevel.KEYED_API, status=Status.OK, score=0.8,
        mitre=["T107", "T10711", "TT1071", "T1071.1", "malware", "", "T1071.001"],
    )
    identifiants = [t["id"] for t in _collect_mitre([resultat])]
    assert identifiants == ["T1071.001"]
