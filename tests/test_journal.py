"""Journal quotidien et rapports — ce qui survit a un redemarrage.

La session vit en memoire et disparait. Le journal d'audit du cache ne
garde volontairement que des condensats (REQ-S-02). Produire « le rapport
de toutes les analyses du jour » demandait donc une persistance dediee,
qui contient des indicateurs EN CLAIR — d'ou les tests de confinement.
"""
from __future__ import annotations

import datetime
import re
from datetime import timedelta, timezone
from pathlib import Path

import pytest

import config
from config import IOCType, SourceLevel
from core import journal
from core.models import IOC, SourceResult, Status
from tools import correlator

RACINE = Path(__file__).resolve().parent.parent


@pytest.fixture
def journal_isole(tmp_path, monkeypatch):
    """Un journal a soi : les tests ne doivent pas ecrire dans le vrai."""
    monkeypatch.setattr(journal, "DOSSIER", tmp_path / "journal")
    return tmp_path / "journal"


def _analyse(valeur="1.2.3.4", score=0.8, tlp=None):
    from core.tlp import TLPLevel

    ioc = IOC(value=valeur, type=IOCType.IP, tlp=tlp or TLPLevel.CLEAR)
    return correlator.correlate(ioc, [
        SourceResult(source="virustotal", level=SourceLevel.QUOTA_API,
                     status=Status.OK, score=score,
                     observed_at=datetime.datetime.now(timezone.utc),
                     evidence=["preuve de test"]),
    ])


# =====================================================================
# Persistance
# =====================================================================
def test_une_analyse_survit_a_la_session(journal_isole):
    """C'est toute la raison d'etre du journal."""
    assert journal.enregistrer([_analyse()]) == 1
    entrees = journal.lire()
    assert len(entrees) == 1
    assert entrees[0]["ioc"] == "1.2.3.4"
    assert entrees[0]["score"] > 0


def test_le_journal_n_echoue_jamais(monkeypatch, tmp_path):
    """Un registre indisponible ne doit pas faire perdre une analyse."""
    fichier = tmp_path / "pas-un-dossier"
    fichier.write_text("", encoding="utf-8")
    monkeypatch.setattr(journal, "DOSSIER", fichier / "journal")
    assert journal.enregistrer([_analyse()]) == 0      # ne leve pas


def test_une_ligne_corrompue_n_empeche_pas_le_rapport(journal_isole):
    journal.enregistrer([_analyse()])
    fichier = next(journal_isole.glob("*.jsonl"))
    with open(fichier, "a", encoding="utf-8") as fh:
        fh.write("ceci n'est pas du JSON\n")
    journal.enregistrer([_analyse("5.6.7.8")])

    entrees = journal.lire()
    assert len(entrees) == 2, \
        "un journal partiellement corrompu vaut mieux qu'un rapport impossible"


def test_le_bilan_resume_la_journee(journal_isole):
    journal.enregistrer([_analyse("1.1.1.1", 0.9), _analyse("2.2.2.2", 0.0)])
    b = journal.resume()
    assert b["count"] == 2
    assert sum(b["distribution"].values()) == 2
    assert b["by_type"]["ip"] == 2
    assert len(b["notable"]) == 2
    # Les plus menacants d'abord : c'est l'ordre utile dans un rapport.
    assert b["notable"][0]["score"] >= b["notable"][-1]["score"]


def test_un_indicateur_repasse_ne_prend_qu_une_ligne(journal_isole):
    """Dix lignes de classement ne montraient que quatre indicateurs.

    Analyser trois fois la meme adresse dans la journee — ce qui arrive
    des qu'on verifie une correction — la faisait occuper trois lignes
    des « plus menacants ». Elle n'est pas trois fois plus menacante.
    """
    journal.enregistrer([_analyse("8.8.8.8", 0.3), _analyse("8.8.8.8", 0.9),
                         _analyse("8.8.8.8", 0.1), _analyse("1.1.1.1", 0.5)])
    notables = journal.resume()["notable"]

    assert [e["ioc"] for e in notables] == ["8.8.8.8", "1.1.1.1"],         "un indicateur ne doit apparaitre qu'une fois, le plus menacant devant"
    fort = notables[0]
    assert fort["analyses"] == 3, "le nombre de passages doit rester lisible"
    assert fort["score"] == max(
        e["score"] for e in journal.lire() if e["ioc"] == "8.8.8.8"),         "c'est l'analyse la plus forte qui represente l'indicateur"
    # Le detail du jour, lui, garde bien les quatre analyses.
    assert journal.resume()["count"] == 4


# =====================================================================
# Confinement — le journal contient des indicateurs en clair
# =====================================================================
def test_le_journal_vit_dans_un_dossier_exclu_de_git():
    """C'est la difference avec le journal d'audit, et elle est assumee :
    un rapport qui ne nommerait pas les indicateurs ne servirait a rien."""
    assert journal.DOSSIER.parent == config.REPORTS_DIR
    gitignore = (RACINE / ".gitignore").read_text(encoding="utf-8")
    assert "reports/" in gitignore, \
        "le journal contient des IOC en clair : il ne doit jamais partir en depot"


def test_la_retention_suit_celle_du_cache(journal_isole):
    """Une adresse IP est une donnee a caractere personnel (RGPD)."""
    journal_isole.mkdir(parents=True, exist_ok=True)
    vieux = datetime.date.today() - timedelta(days=config.CACHE_RETENTION_DAYS + 5)
    recent = datetime.date.today() - timedelta(days=2)
    for jour in (vieux, recent):
        (journal_isole / (jour.isoformat() + ".jsonl")).write_text(
            "{}\n", encoding="utf-8")

    assert journal.purger() == 1
    assert not (journal_isole / (vieux.isoformat() + ".jsonl")).exists()
    assert (journal_isole / (recent.isoformat() + ".jsonl")).exists()


def test_les_analyses_restreintes_sont_journalisees(journal_isole):
    """Elles sont LOCALES par nature. Les exclure priverait l'analyste du
    compte rendu des cas les plus sensibles : le cloisonnement interdit la
    sortie vers un tiers, pas la tenue d'un registre local."""
    from core.tlp import TLPLevel

    journal.enregistrer([_analyse("9.9.9.9", 0.5, TLPLevel.AMBER)])
    assert journal.lire()[0]["tlp"] == "TLP:AMBER"


# =====================================================================
# Rapport journalier
# =====================================================================
def test_le_tlp_le_plus_restrictif_marque_le_rapport():
    """Un rapport contenant un seul indicateur AMBER est un document
    AMBER. Le marquer CLEAR parce que la majorite l'est serait une faute
    de classification."""
    from tools.report_journal import _tlp_du_jour

    assert _tlp_du_jour([{"tlp": "TLP:CLEAR"}] * 5) == "TLP:CLEAR"
    assert _tlp_du_jour([{"tlp": "TLP:CLEAR"}] * 9
                        + [{"tlp": "TLP:AMBER"}]) == "TLP:AMBER"
    assert _tlp_du_jour([{"tlp": "TLP:GREEN"},
                         {"tlp": "TLP:RED"}]) == "TLP:RED"
    assert _tlp_du_jour([]) == "TLP:CLEAR"


def test_le_rapport_journalier_se_genere(journal_isole, tmp_path):
    pytest.importorskip("reportlab")
    from tools import report_journal

    journal.enregistrer([_analyse("1.1.1.1", 0.9), _analyse("2.2.2.2", 0.1)])
    chemin = report_journal.generer(journal.resume(),
                                    out_path=tmp_path / "jour.pdf")
    assert chemin.exists() and chemin.stat().st_size > 1000


def test_le_rapport_porte_le_logo_du_projet():
    source = (RACINE / "tools/report_journal.py").read_text(encoding="utf-8")
    assert "config.LOGO_PATH" in source
    assert config.LOGO_PATH.name == "octupus-mark.png"
    # Le logo reste un ornement : son absence ne doit pas bloquer le rapport.
    assert "try:" in source.split("config.LOGO_PATH.exists()")[0][-400:]


def test_le_rapport_rappelle_que_le_score_est_hors_llm():
    """Un lecteur du rapport doit savoir d'ou vient le chiffre."""
    source = (RACINE / "tools/report_journal.py").read_text(encoding="utf-8")
    # Le texte est coupe entre deux litteraux Python : on retire les
    # jointures avant de chercher, sinon le test dependrait de l'endroit
    # ou la ligne casse.
    recolle = re.sub(r'"\s+"', "", source)
    assert "correlator.py" in recolle
    assert "modele de langage" in recolle, \
        "le rapport doit rappeler que le score ne depend d'aucun LLM"
    assert "empreintes" in recolle, \
        "et que rien du contenu des fichiers n'a quitte le poste"


# =====================================================================
# Routes d'export
# =====================================================================
def test_les_routes_d_export_sont_enregistrees():
    source = (RACINE / "dashboard/routes_pro.py").read_text(encoding="utf-8")
    for route in ("/api/export-analysis/{format}", "/api/journal",
                  "/api/journal/{format}"):
        assert route in source, "route " + route + " absente"


def test_l_export_d_une_analyse_ne_prend_que_celle_la():
    """Un analyste qui transmet un verdict ne doit pas avoir a envoyer les
    quarante autres, dont certains ne regardent pas son destinataire."""
    source = (RACINE / "dashboard/routes_pro.py").read_text(encoding="utf-8")
    bloc = source.split("async def api_export_analyse")[1].split("\nasync def ")[0]
    assert "a.ioc.value == valeur" in bloc, \
        "l'analyse doit etre choisie par son indicateur"
    assert "[trouvee]" in bloc, "une seule analyse doit partir"


# =====================================================================
# Suivi en direct : deux sources de meme nom ne doivent plus se superposer
# =====================================================================
def test_deux_sources_de_meme_nom_sont_distinguees():
    """Bug constate a l'ecran : urlhaus existe en feed local ET en API.
    Le suivi indexait ses lignes par NOM : les deux se superposaient, le
    verdict de l'une effacait l'autre, et une source disparaissait —
    7 lignes affichees pour 8 sources annoncees.
    """
    app = (RACINE / "dashboard/static/app.js").read_text(encoding="utf-8")
    bloc = app.split("function suivreAnalyse")[1].split("\n  }\n")[0]
    assert 'nom + "@"' in bloc, \
        "les lignes doivent etre indexees par source ET niveau"
    assert "ligne(e.source, e.level)" in bloc, \
        "l'evenement source doit retrouver sa ligne par son niveau"


def test_le_flux_transmet_le_niveau_de_chaque_source():
    """Sans le niveau, le client ne peut pas distinguer deux homonymes."""
    source = (RACINE / "core/source_manager.py").read_text(encoding="utf-8")
    bloc = source.split("async def _observe")[1].split("\n        gathered")[0]
    assert "level=connector.level.name" in bloc
