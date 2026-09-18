"""Proprietes d'interface du tableau de bord, verifiees statiquement.

Le tableau de bord est du DOM natif sans chaine de build : il n'y a pas
de test unitaire JavaScript dans ce projet, et en introduire une suffirait
a casser la propriete « zero bibliotheque externe » defendue en
soutenance.

Ces tests verifient donc les proprietes qui se lisent dans le source :
qu'une regle existe, qu'un champ est cite, qu'une garantie n'a pas
disparu. Le rendu reel est verifie a la main, par capture du DOM rendu,
et le constat est consigne dans le message de commit.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

STATIQUE = Path(__file__).resolve().parent.parent / "dashboard" / "static"


@pytest.fixture(scope="module")
def detail() -> str:
    return (STATIQUE / "detail.js").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def app_js() -> str:
    return (STATIQUE / "app.js").read_text(encoding="utf-8")


# =====================================================================
# Carte contexte
# =====================================================================
def test_carte_contexte_existe_et_est_exportee(detail):
    assert "function contexte(" in detail
    assert re.search(r"global\.OctupusDetail\s*=\s*\{[^}]*\bcontexte\b", detail, re.S)


def test_chaque_valeur_de_contexte_cite_sa_source(detail):
    """REQ-S-08 : une donnee affichee sans origine est une affirmation.

    Le contexte ne participe pas au score, mais il oriente l'analyste :
    « heberge chez Linode » doit pouvoir etre remonte a la source qui
    l'affirme.
    """
    bloc = detail.split("function contexte(")[1].split("function memeFait")[0]
    assert "origine-champ" in bloc, "aucune citation de source dans la carte"
    assert "l.source" in bloc


def test_etiquettes_otx_exclues_du_contexte(detail):
    """Piege evite : `tags` n'a pas le meme sens selon la source.

    Chez Shodan c'est une etiquette d'INFRASTRUCTURE (« cloud ») ; chez
    OTX c'est une etiquette de PUBLICATION de menace (« trojan »). Les
    afficher sur la meme ligne confondrait deux notions differentes.
    """
    bloc = detail.split("const SOURCES_TAGS")[1].split("\n")[0]
    assert "shodan" in bloc
    assert "otx" not in bloc, "les etiquettes OTX ne decrivent pas une infrastructure"


def test_ports_cumules_et_non_choisis(detail):
    """Un port vu par une seule source est un port ouvert : on additionne."""
    assert re.search(r"const CUMULES\s*=\s*\[[^\]]*\"ports\"", detail)
    assert re.search(r"const CUMULES\s*=\s*\[[^\]]*\"hostnames\"", detail)


def test_divergence_entre_sources_montree_pas_masquee(detail):
    """Deux sources qui se contredisent sur un ASN : c'est un signal."""
    assert "divergent" in detail
    assert "ctx.differs" in detail


def test_contexte_place_apres_les_sources(app_js):
    """Le contexte situe, il ne conclut pas : il ne precede pas le verdict."""
    i_sources = app_js.index('T("s.title"')
    i_contexte = app_js.index("D.contexte(")
    assert i_contexte > i_sources, \
        "la carte contexte ne doit pas preceder le bloc des sources"


def test_contexte_visuellement_secondaire():
    """Assume comme secondaire : fond plus sombre, texte en retrait."""
    css = (STATIQUE / "app.css").read_text(encoding="utf-8")
    assert ".bloc.contexte{" in css
    bloc = css.split(".bloc.contexte{")[1].split("}")[0]
    assert "background" in bloc, "la carte doit se distinguer d'un bloc normal"


def test_libelles_contexte_traduits_dans_les_deux_langues():
    src = (STATIQUE / "i18n.js").read_text(encoding="utf-8")
    debut_fr = src.index("\n    fr: {")
    en, fr = src[:debut_fr], src[debut_fr:]
    for cle in ("ctx.title", "ctx.note", "ctx.differs"):
        assert en.count(f'"{cle}":') == 1, f"{cle} : EN manquante ou dupliquee"
        assert fr.count(f'"{cle}":') == 1, f"{cle} : FR manquante ou dupliquee"


# =====================================================================
# Garantie d'architecture : le dashboard n'invente aucun score
# =====================================================================
def test_aucun_recalcul_de_score_cote_client(app_js):
    """Contrainte absolue : le score vient de correlator.py, point.

    La seule arithmetique toleree sur un score est l'interpolation
    d'animation de la jauge, qui part de 0 pour atteindre la valeur du
    moteur sans jamais la modifier.
    """
    suspects = []
    for n, ligne in enumerate(app_js.splitlines(), 1):
        if "score" not in ligne:
            continue
        if re.search(r"score\s*[*/+-]\s*[0-9]", ligne) or \
           re.search(r"[0-9]\s*[*/+-]\s*score\b", ligne):
            suspects.append((n, ligne.strip()))

    # L'easing de la jauge est le seul cas legitime, et il est commente.
    restants = [(n, l) for n, l in suspects if "sortie cubique" not in l]
    assert not restants, f"calcul de score cote client : {restants}"


# =====================================================================
# Vue En masse : tri et filtre
# =====================================================================
def test_colonnes_triables_declarees(app_js):
    """Quatre colonnes triables, le score numeriquement."""
    for cle in ("ioc", "type", "score", "band"):
        assert f'data-tri="{cle}"' in app_js, f"colonne {cle} non triable"
    assert 'data-tri="score" data-num="1"' in app_js, \
        "le score doit etre trie comme un nombre, pas comme du texte"


def test_tri_lit_les_donnees_pas_le_texte_affiche(app_js):
    """Le libelle d'une bande depend de la langue : trier dessus
    donnerait un ordre different en anglais et en francais."""
    bloc = app_js.split("function brancherTableau")[1].split("\n  }")[0]
    assert "dataset[cle]" in bloc, "le tri doit lire les attributs data-*"
    assert "textContent" not in bloc.split("function trier")[1].split("}")[0], \
        "le tri ne doit jamais lire le texte rendu"


def test_filtre_couvre_indicateur_type_et_preuve(app_js):
    """Chercher « phishing » doit trouver la ligne par sa preuve."""
    assert "data-cherche=" in app_js
    ligne = [l for l in app_js.splitlines() if "data-cherche=" in l][0]
    for champ in ("r.ioc", "r.type", "top_evidence"):
        assert champ in ligne, f"{champ} absent de l'index de recherche"


def test_filtres_de_bande_limites_aux_bandes_presentes(app_js):
    """Proposer « malveillant confirme » sur un lot qui n'en contient
    aucun serait un bouton qui ne fait rien."""
    assert "const presentes" in app_js
    bloc = app_js.split("const presentes")[1].split("html +=")[0]
    assert "indexOf(r.band)" in bloc


def test_tri_et_filtre_ne_rappellent_jamais_le_serveur(app_js):
    """Tout se fait sur le DOM en place : un lot de 200 indicateurs ne
    doit pas etre reanalyse parce qu'on clique sur une colonne."""
    bloc = app_js.split("function brancherTableau")[1].split("\n  }\n")[0]
    for interdit in ("appel(", "fetch(", "requestSubmit"):
        assert interdit not in bloc, \
            f"le tri/filtre declenche {interdit} — il doit rester local"


def test_liens_profonds_ioc_et_liste(app_js):
    """Un analyste partage le lot qu'il vient de traiter, pas sa recette."""
    assert 'params.get("ioc")' in app_js
    assert 'params.get("list")' in app_js


def test_libelles_de_filtre_traduits():
    src = (STATIQUE / "i18n.js").read_text(encoding="utf-8")
    debut_fr = src.index("\n    fr: {")
    en, fr = src[:debut_fr], src[debut_fr:]
    for cle in ("bu.filter", "bu.allBands", "bu.shownAll", "bu.shownSome"):
        assert en.count(f'"{cle}":') == 1, f"{cle} : EN manquante ou dupliquee"
        assert fr.count(f'"{cle}":') == 1, f"{cle} : FR manquante ou dupliquee"


# =====================================================================
# Fraicheur des preuves
# =====================================================================
# La frise first seen / last seen visee au depart n'avait pas de donnees :
# 2 sources sur 12 portent une date, aucune ne renvoie first_seen ni
# last_seen. L'avoir construite aurait produit un widget qui fait semblant.
# Ce que les donnees portent vraiment, c'est la decroissance du poids.
def test_vue_fraicheur_existe_et_est_exportee(detail):
    assert "function fraicheur(" in detail
    assert re.search(r"global\.OctupusDetail\s*=\s*\{[^}]*\bfraicheur\b", detail, re.S)


def test_demi_vie_expliquee_pas_seulement_affichee():
    """« 90 » ne veut rien dire seul. L'ecart 3 jours / 90 jours entre une
    IP et une empreinte est considerable et etait enterre dans l'audit."""
    src = (STATIQUE / "i18n.js").read_text(encoding="utf-8")
    assert '"fr.halfLife"' in src
    bloc = src.split('"fr.halfLife":')[1].split("\n")[0]
    assert "{n}" in bloc and "{k}" in bloc, \
        "la demi-vie doit etre dite avec le type d'indicateur concerne"
    assert "half" in bloc.lower() or "moiti" in bloc.lower(), \
        "le sens de la demi-vie doit etre explicite, pas suppose connu"


def test_sources_sans_date_signalees_comme_hypothese(detail):
    """Une source non datee est traitee comme parfaitement fraiche.

    C'est une hypothese du moteur de score, pas une observation, et elle
    etait totalement invisible. La masquer serait presenter une
    supposition comme un fait.
    """
    assert "fr.undated" in detail
    src = (STATIQUE / "i18n.js").read_text(encoding="utf-8")
    bloc = src.split('"fr.undated":')[1].split('\n"')[0].lower()
    assert "hypoth" in bloc or "assumption" in bloc, \
        "le caractere suppose de la fraicheur doit etre dit"


def test_fraicheur_ne_recalcule_rien(detail):
    """La fraicheur et les poids viennent du moteur : on convertit un
    facteur en barre, on ne refait pas le calcul."""
    bloc = detail.split("function fraicheur(")[1].split("function _jours")[0]
    assert "c.freshness" in bloc, "la fraicheur doit etre lue, pas calculee"
    for interdit in ("Math.pow", "Math.exp", "Math.log"):
        assert interdit not in bloc, \
            f"{interdit} dans la vue : la decroissance se calcule dans correlator.py"


def test_fraicheur_placee_avant_l_audit(app_js):
    """Elle explique une partie de ce que l'audit chiffre."""
    i_fr = app_js.index("D.fraicheur(")
    i_audit = app_js.index('T("b.audit")')
    assert i_fr < i_audit


def test_libelles_fraicheur_traduits():
    src = (STATIQUE / "i18n.js").read_text(encoding="utf-8")
    debut_fr = src.index("\n    fr: {")
    en, fr = src[:debut_fr], src[debut_fr:]
    for cle in ("fr.title", "fr.halfLife", "fr.ago", "fr.undated",
                "fr.type.ip", "fr.type.sha256"):
        assert en.count(f'"{cle}":') == 1, f"{cle} : EN manquante ou dupliquee"
        assert fr.count(f'"{cle}":') == 1, f"{cle} : FR manquante ou dupliquee"


# =====================================================================
# Hygiene des assets
# =====================================================================
def test_aucun_favicon_ambigu():
    """Trois declarations concurrentes laissaient le navigateur choisir,
    et le resultat variait de l'un a l'autre — ce qu'une icone de marque
    ne doit precisement pas faire.

    Plusieurs PNG de TAILLES differentes sont en revanche la maniere
    normale de declarer un favicon : le navigateur prend celui qui lui
    convient. Ce qu'il ne faut pas, c'est deux declarations que rien ne
    distingue.
    """
    page = (STATIQUE / "index.html").read_text(encoding="utf-8")
    declarations = re.findall(r'<link rel="icon"[^>]*>', page)
    assert declarations, "aucun favicon declare"

    empreintes = []
    for d in declarations:
        t = re.search(r'type="([^"]+)"', d)
        taille = re.search(r'sizes="([^"]+)"', d)
        empreintes.append((t.group(1) if t else "",
                           taille.group(1) if taille else ""))
    assert len(empreintes) == len(set(empreintes)), \
        f"deux favicons que rien ne distingue : {declarations}"


def test_le_favicon_est_la_marque_du_projet():
    """L'onglet doit porter le logo du projet, pas un dessin approchant."""
    page = (STATIQUE / "index.html").read_text(encoding="utf-8")
    for d in re.findall(r'<link rel="icon"[^>]*href="/static/([^"]+)"', page):
        assert d.startswith("octupus"), \
            f"favicon {d} : ce n'est pas la marque du projet"
        assert (STATIQUE / d).exists()


def test_aucun_asset_reference_est_absent():
    """Un asset declare mais absent produit un 404 silencieux."""
    page = (STATIQUE / "index.html").read_text(encoding="utf-8")
    for ref in set(re.findall(r'(?:href|src)="/static/([^"?]+)"', page)):
        assert (STATIQUE / ref).exists(), f"{ref} est reference mais absent"


def test_aucun_asset_present_est_orphelin():
    """Un fichier que rien ne reference finit par mentir sur son role."""
    page = (STATIQUE / "index.html").read_text(encoding="utf-8")
    css = (STATIQUE / "app.css").read_text(encoding="utf-8")
    references = set(re.findall(r'(?:href|src)="/static/([^"?]+)"', page))
    references |= set(re.findall(r'url\(["\']?([^"\')]+)', css))

    orphelins = [f.name for f in STATIQUE.iterdir()
                 if f.suffix in {".png", ".svg"} and f.name not in references]
    assert not orphelins, f"assets orphelins : {orphelins}"


# =====================================================================
# Analyse statique : chaque fait dit une fois, et une seule
# =====================================================================
@pytest.fixture(scope="module")
def fichiers_js() -> str:
    return (STATIQUE / "fichiers.js").read_text(encoding="utf-8")


def test_la_non_execution_est_un_fait_affiche_pas_une_note(fichiers_js):
    """Contrainte absolue n.3 : le fichier n'est jamais execute.

    Le serveur la publie comme un champ (`executed: false`) ; elle etait
    noyee dans un paragraphe en bas de bloc. Un lecteur doit la voir
    avant de croire quoi que ce soit du rapport.
    """
    bloc = fichiers_js.split("if (d.static_analysis)")[1]
    assert "s.executed === false" in bloc,         "la garantie doit venir du champ, pas d'une phrase"
    assert "garantie-forte" in bloc


def test_la_garantie_n_est_pas_dite_deux_fois(fichiers_js):
    """Le serveur redit la garantie en texte libre — il le doit, ses
    clients MCP n'ont que du texte. L'ecran, lui, l'affiche deja."""
    bloc = fichiers_js.split("if (d.static_analysis)")[1]
    assert 's.executed !== false' in bloc,         "le paragraphe du serveur doit s'effacer quand le fait est affiche"
    assert bloc.count("analysis_note") == 1


def test_la_couverture_est_montree_et_non_repetee(fichiers_js):
    """Sur un gros fichier la dissection ne porte que sur une fenetre :
    le chiffre se lit d'un coup d'oeil, et une seule fois."""
    bloc = fichiers_js.split("if (d.static_analysis)")[1]
    assert "coverage_percent" in bloc and "couverture-barre" in bloc
    assert "DEEP_SCAN_WINDOW_MB" in bloc,         "l'avertissement equivalent du serveur doit etre reconnu et filtre"


def test_les_tailles_affichees_viennent_du_meme_formateur(fichiers_js):
    """Deux arrondis pour une meme taille, c'est une contradiction a
    l'ecran : 8 Mo sous la barre, 7.6 Mo dans la phrase du serveur."""
    bloc = fichiers_js.split("coverage_percent < 100")[1][:600]
    assert "OctupusPro.taille" in bloc,         "les octets doivent passer par le formateur commun"
    assert "1048576" not in bloc, "pas d'arrondi maison a cote du serveur"


def test_libelles_statiques_traduits():
    src = (STATIQUE / "i18n.js").read_text(encoding="utf-8")
    debut_fr = src.index("\n    fr: {")
    en, fr = src[:debut_fr], src[debut_fr:]
    for cle in ("f.neverExecuted", "f.coverage", "f.coverageNote"):
        assert en.count(f'"{cle}":') == 1, f"{cle} : EN manquante ou dupliquee"
        assert fr.count(f'"{cle}":') == 1, f"{cle} : FR manquante ou dupliquee"


def test_la_garantie_et_la_couverture_sont_habillees():
    """Une classe sans regle CSS s'affiche comme du texte nu.

    La recherche exige une fin de selecteur : sans cela, `.couverture`
    serait satisfaite par la regle de `.couverture-tete`, et le test ne
    prouverait rien.
    """
    css = (STATIQUE / "app.css").read_text(encoding="utf-8")
    for classe in ("garantie-forte", "couverture", "couverture-tete",
                   "couverture-barre"):
        assert re.search(r"\." + classe + r"(?![\w-])", css), \
            f".{classe} n'a aucune regle"

# =====================================================================
# Changement de langue : ce qui est a l'ecran doit suivre
# =====================================================================
def test_les_resultats_affiches_suivent_la_langue(app_js):
    """Le branchement de la langue le promet en commentaire depuis le
    debut ; seules Session et Sources le tenaient. Un verdict, un
    rapport de fichier, un lot ou un diagnostic restaient dans la langue
    de leur fabrication."""
    assert "function rejouerRendus()" in app_js
    for surface in ("aRefaire.analyse", "aRefaire.fichier",
                    "aRefaire.masse", "aRefaire.diagnostic"):
        assert surface in app_js, f"{surface} : cette vue ne se refait pas"

    rappel = app_js.split("P().brancherLangue(")[1].split("});")[0]
    assert "rejouerRendus()" in rappel,         "le rejeu doit etre declenche par le changement de langue"


def test_le_rejeu_ne_relance_aucune_analyse(app_js):
    """Changer de langue n'est pas relancer le travail : le diagnostic
    sort du reseau, le verdict interroge vingt-six sources."""
    peindre = app_js.split("function peindre()")[1].split("\n    }")[0]
    for interdit in ("appel(", "fetch(", "await "):
        assert interdit not in peindre,             f"peindre() ne doit rien demander au serveur ({interdit})"

    rejeu = app_js.split("aRefaire.analyse = ")[1].split("};")[0]
    assert "annonce(" not in rejeu and "scrollIntoView" not in rejeu,         "le rejeu ne reannonce pas et ne fait pas defiler la page"
