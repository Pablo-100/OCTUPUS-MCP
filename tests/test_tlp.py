"""Cloisonnement TLP — REQ-S-03 et contrainte absolue n.7.

Exigence verifiee ici : un IOC classifie AMBER ou RED ne genere AUCUNE
requete externe. Pas « moins de requetes » : zero.
"""
from __future__ import annotations

import pytest

from config import SourceLevel
from core.tlp import TLPGate, TLPLevel, TLPViolation, marking_for_report


# ---------------------------------------------------------------------
# Analyse des niveaux
# ---------------------------------------------------------------------
@pytest.mark.parametrize("entree,attendu", [
    ("CLEAR", TLPLevel.CLEAR), ("clear", TLPLevel.CLEAR),
    ("TLP:AMBER", TLPLevel.AMBER), ("tlp-amber", TLPLevel.AMBER),
    ("amber", TLPLevel.AMBER), ("RED", TLPLevel.RED),
    ("GREEN", TLPLevel.GREEN), ("WHITE", TLPLevel.CLEAR),
    (None, TLPLevel.CLEAR), (TLPLevel.RED, TLPLevel.RED),
])
def test_parse_des_niveaux(entree, attendu):
    assert TLPLevel.parse(entree) == attendu


def test_niveau_inconnu_refuse():
    with pytest.raises(ValueError, match="TLP"):
        TLPLevel.parse("VIOLET")


def test_defaut_est_clear():
    assert TLPLevel.parse(None) == TLPLevel.CLEAR


def test_hierarchie_des_rangs():
    assert (TLPLevel.CLEAR.rank < TLPLevel.GREEN.rank
            < TLPLevel.AMBER.rank < TLPLevel.RED.rank)


# ---------------------------------------------------------------------
# Autorisations
# ---------------------------------------------------------------------
@pytest.mark.parametrize("niveau,externe_autorise", [
    (TLPLevel.CLEAR, True), (TLPLevel.GREEN, True),
    (TLPLevel.AMBER, False), (TLPLevel.RED, False),
])
def test_sorties_externes_selon_le_niveau(niveau, externe_autorise):
    assert niveau.allows_external is externe_autorise


@pytest.mark.parametrize("niveau", [TLPLevel.AMBER, TLPLevel.RED])
@pytest.mark.parametrize("level", [
    SourceLevel.SCRAPING, SourceLevel.FREE_API,
    SourceLevel.KEYED_API, SourceLevel.QUOTA_API,
])
def test_amber_et_red_bloquent_toute_source_externe(niveau, level):
    gate = TLPGate(level=niveau)
    assert gate.permits("virustotal", level) is False
    assert len(gate.blocked) == 1


@pytest.mark.parametrize("niveau", list(TLPLevel))
def test_sources_locales_toujours_autorisees(niveau):
    """Cache et feeds locaux ne sortent pas du poste : jamais bloques."""
    gate = TLPGate(level=niveau)
    assert gate.permits("cache", SourceLevel.CACHE) is True
    assert gate.permits("feodo", SourceLevel.LOCAL_FEED) is True
    assert gate.blocked == []


def test_clear_autorise_tout():
    gate = TLPGate(level=TLPLevel.CLEAR)
    for level in SourceLevel:
        assert gate.permits("source", level) is True
    assert gate.blocked == []


# ---------------------------------------------------------------------
# Barriere stricte : derniere ligne avant la socket
# ---------------------------------------------------------------------
def test_assert_permits_leve_sur_amber():
    gate = TLPGate(level=TLPLevel.AMBER)
    with pytest.raises(TLPViolation, match="AMBER"):
        gate.assert_permits("virustotal", SourceLevel.QUOTA_API)


def test_assert_permits_leve_sur_red():
    gate = TLPGate(level=TLPLevel.RED)
    with pytest.raises(TLPViolation):
        gate.assert_permits("threatfox", SourceLevel.FREE_API)


def test_assert_permits_silencieux_sur_local():
    gate = TLPGate(level=TLPLevel.RED)
    gate.assert_permits("feodo", SourceLevel.LOCAL_FEED)   # ne doit pas lever


# ---------------------------------------------------------------------
# Restitution
# ---------------------------------------------------------------------
def test_resume_enumere_les_sources_non_consultees():
    """Le rapport doit dire ce qui n'a PAS ete consulte, et pourquoi."""
    gate = TLPGate(level=TLPLevel.AMBER)
    for name in ("virustotal", "abuseipdb", "otx"):
        gate.permits(name, SourceLevel.QUOTA_API)

    resume = gate.summary()
    assert resume["tlp"] == "TLP:AMBER"
    assert resume["external_allowed"] is False
    assert resume["sources_blocked"] == 3
    notice = resume["restriction_notice"]
    assert notice and "virustotal" in notice and "restreinte" in notice.lower()


def test_pas_de_notice_si_rien_bloque():
    gate = TLPGate(level=TLPLevel.CLEAR)
    gate.permits("virustotal", SourceLevel.QUOTA_API)
    assert gate.summary()["restriction_notice"] is None


def test_marquage_des_rapports():
    assert "TLP:RED" in marking_for_report(TLPLevel.RED)
    assert "rediffuser" in marking_for_report(TLPLevel.RED).lower()
    assert "publique" in marking_for_report(TLPLevel.CLEAR).lower()


def test_exportabilite():
    assert TLPLevel.CLEAR.exportable and TLPLevel.GREEN.exportable
    assert not TLPLevel.AMBER.exportable and not TLPLevel.RED.exportable


# ---------------------------------------------------------------------
# Test d'integration : zero requete externe sur AMBER
# ---------------------------------------------------------------------
@pytest.mark.asyncio
async def test_amber_ne_genere_aucune_requete_reseau(monkeypatch):
    """Verification de bout en bout : le reseau n'est jamais touche."""
    from core import http_client

    appels: list[str] = []

    async def _interdit(*args, **kwargs):
        appels.append(kwargs.get("source", "?"))
        raise AssertionError(
            "Une requete reseau a ete emise pour un IOC TLP:AMBER — "
            "violation de REQ-S-03."
        )

    monkeypatch.setattr(http_client.SecureHTTPClient, "_send", _interdit)

    from core import source_manager
    from core.models import IOC
    from config import IOCType

    ioc = IOC(value="45.33.32.156", type=IOCType.IP, tlp=TLPLevel.AMBER)
    gate = TLPGate(level=TLPLevel.AMBER)
    report = await source_manager.collect(ioc, gate=gate)

    assert appels == [], f"requetes emises malgre TLP:AMBER : {appels}"
    externes = [r for r in report.results if int(r.level) >= 2]
    assert all(r.status in ("blocked", "no_key") for r in externes), \
        "toute source externe doit etre bloquee ou non configuree"


# =====================================================================
# Banniere TLP permanente — exigence d'interface, verifiee statiquement
# =====================================================================
# Le selecteur TLP vivait dans le formulaire d'analyse : invisible depuis
# les cinq autres vues. Un analyste pouvait consulter une session ou
# exporter un bundle STIX sans avoir le niveau de classification sous les
# yeux. La banniere corrige cela et ne doit jamais repartir.
from pathlib import Path

_STATIQUE = Path(__file__).resolve().parent.parent / "dashboard" / "static"


def test_banniere_tlp_presente_hors_zone_defilante():
    """La banniere est dans le squelette, pas dans une vue.

    Si elle se retrouvait dans .scene, elle disparaitrait au defilement ;
    dans une vue, elle disparaitrait en changeant d'onglet.
    """
    page = (_STATIQUE / "index.html").read_text(encoding="utf-8")
    assert 'id="bandeau-tlp"' in page
    for element in ("marque-tlp", "portee-tlp", "egress-tlp"):
        assert f'id="{element}"' in page, f"{element} absent de la banniere"

    avant_coque = page.split('<div class="coque">')[0]
    assert 'id="bandeau-tlp"' in avant_coque, \
        "la banniere doit preceder .coque, sinon elle defile avec le contenu"


def test_banniere_utilise_les_couleurs_officielles_du_first():
    """TLP est une norme : ces teintes se reconnaissent, elles ne se
    redecorent pas aux couleurs de la charte du projet."""
    import re
    css = (_STATIQUE / "app.css").read_text(encoding="utf-8").lower()
    for niveau, couleur in (("green", "#33ff00"), ("amber", "#ffc000"),
                            ("red", "#ff2b2b"), ("clear", "#ffffff")):
        # L'espacement du selecteur est de la mise en forme, pas du
        # comportement : le test ne doit pas casser sur un alignement.
        motif = (r'\.bandeau-tlp\[data-niveau="%s"\]\s+\.marque-tlp\s*\{[^}]*%s'
                 % (niveau, re.escape(couleur)))
        assert re.search(motif, css),             f"TLP:{niveau.upper()} n'est pas rendu dans sa couleur officielle {couleur}"


def test_niveaux_restreints_signales_visuellement():
    """AMBER et RED ne doivent pas pouvoir etre manques."""
    css = (_STATIQUE / "app.css").read_text(encoding="utf-8")
    for niveau in ("AMBER", "RED"):
        assert f'.bandeau-tlp[data-niveau="{niveau}"]{{box-shadow' in css, \
            f"TLP:{niveau} n'a aucun marquage visuel renforce"


def test_banniere_suit_le_selecteur_et_la_langue():
    """Une banniere figee mentirait des le premier changement de niveau."""
    app = (_STATIQUE / "app.js").read_text(encoding="utf-8")
    assert "function majBandeauTlp" in app
    # Appelee au demarrage, au changement de TLP, au changement de langue.
    assert app.count("majBandeauTlp()") >= 3, \
        "la banniere doit etre rafraichie a l'init, au TLP et a la langue"


def test_libelles_de_banniere_traduits_dans_les_deux_langues():
    import re
    src = (_STATIQUE / "i18n.js").read_text(encoding="utf-8")
    debut_fr = src.index("\n    fr: {")
    en, fr = src[:debut_fr], src[debut_fr:]
    for cle in ("tlp.egressOn", "tlp.egressOff", "tlp.scope"):
        assert en.count(f'"{cle}":') == 1, f"{cle} : definition EN manquante ou dupliquee"
        assert fr.count(f'"{cle}":') == 1, f"{cle} : definition FR manquante ou dupliquee"
