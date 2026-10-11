"""Cloisonnement TLP — les coutures que les tests unitaires ne traversaient pas.

Chaque composant du cloisonnement etait teste isole : TLPGate bloque, parse()
lit les niveaux, le narrateur refuse AMBER. Pourtant quatre defauts
traversaient le systeme, tous AUX JOINTURES entre ces composants :

  * la couche MCP transmet « AMBER », le constructeur de l'enum attend
    « TLP:AMBER » — l'erreur etait avalee et le niveau retombait sur CLEAR ;
  * la couche MCP transmet toujours « CLEAR » par defaut, et le traitement en
    lot s'en servait pour ECRASER le niveau propre a chaque ligne ;
  * la validation d'une URL resolvait son nom (sortie reseau) avant que le
    cloisonnement n'ait son mot a dire ;
  * la sonde de connectivite ouvrait des connexions vers des resolveurs
    publics sous TLP:RED, qui promet zero sortie.

Ces tests rejouent le CHEMIN REEL — les memes formes d'entree que celles du
client MCP — au lieu d'inspecter le code source.
"""
from __future__ import annotations

import asyncio
import socket

import pytest

import server
from core import narrator, pipeline, validators
from core.tlp import TLPLevel
from tools import bulk, ioc_detector


# =====================================================================
# 1. La narration recoit le bon niveau, sous la forme que le client envoie
# =====================================================================
@pytest.fixture
def narration_espionnee(monkeypatch):
    vus = {}

    async def faux(kind, report, tlp=None, gate=None):
        vus["tlp"] = tlp
        vus["gate"] = gate.level if gate else None
        return "texte"

    monkeypatch.setattr(narrator, "is_enabled", lambda: True)
    monkeypatch.setattr(narrator, "narrate_report", faux)
    return vus


@pytest.mark.parametrize("envoye, attendu", [
    ("CLEAR", TLPLevel.CLEAR),
    ("GREEN", TLPLevel.GREEN),
    ("AMBER", TLPLevel.AMBER),        # la forme que la couche MCP envoie
    ("RED", TLPLevel.RED),
    ("TLP:AMBER", TLPLevel.AMBER),
    ("tlp-red", TLPLevel.RED),
    (None, TLPLevel.CLEAR),
])
async def test_le_narrateur_recoit_le_niveau_envoye(narration_espionnee,
                                                    envoye, attendu):
    await server._raconter("file", {}, {"tlp": envoye})
    assert narration_espionnee["tlp"] == attendu
    assert narration_espionnee["gate"] == attendu


async def test_un_niveau_illisible_se_traite_comme_le_plus_restrictif(
        narration_espionnee):
    """Dans le doute, RED — jamais CLEAR."""
    await server._raconter("file", {}, {"tlp": "VIOLET"})
    assert narration_espionnee["tlp"] == TLPLevel.RED


async def test_amber_et_red_ne_partent_pas_vers_le_narrateur(monkeypatch):
    """De bout en bout : aucun appel reseau n'est emis, la phrase de refus
    est rendue a la place."""
    appels = []

    async def espion(*a, **k):
        appels.append(a)
        raise AssertionError("sortie reseau sous AMBER")

    monkeypatch.setattr(narrator, "is_enabled", lambda: True)
    monkeypatch.setenv("NARRATOR_BASE_URL", "https://narrateur.example.org/v1")
    monkeypatch.setenv("NARRATOR_MODEL", "m")
    monkeypatch.setenv("NARRATOR_API_KEY", "cle-de-test-suffisamment-longue")
    monkeypatch.setattr(narrator.client, "post", espion)

    for niveau in ("AMBER", "RED"):
        sortie: dict = {}
        await server._raconter("file", sortie, {"tlp": niveau})
        assert appels == []
        assert "non effectuee" in sortie["narrative"]["text"]


async def test_un_niveau_invalide_est_rendu_comme_tel_par_l_outil():
    reponse = await server.dispatch(
        "threat_intel_analyze_file", {"path": __file__, "tlp": "VIOLET"})
    assert reponse["error"] == "Niveau TLP invalide."


# =====================================================================
# 2. Le lot ne declasse jamais une ligne
# =====================================================================
CSV_MIXTE = (
    "type,valeur,tlp\n"
    "ip,45.33.32.156,RED\n"
    "domain,interne-corp.example.org,AMBER\n"
    "ip,8.8.4.4,CLEAR\n"
    "ip,45.33.32.157,\n"
)


@pytest.fixture
def lot_espionne(monkeypatch, tmp_path):
    recu = {}

    async def faux(raw, **kw):
        from core.models import Analysis
        recu[kw["prebuilt"].value] = kw["prebuilt"].tlp
        return Analysis(ioc=kw["prebuilt"])

    monkeypatch.setattr(pipeline, "analyze_ioc", faux)
    chemin = tmp_path / "lot.csv"
    chemin.write_text(CSV_MIXTE, encoding="utf-8")
    return recu, chemin


async def test_le_niveau_par_defaut_de_la_couche_mcp_n_ecrase_pas_les_lignes(
        lot_espionne):
    """La couche MCP envoie toujours tlp='CLEAR'. Cela ne doit pas declasser
    une ligne marquee RED."""
    recu, chemin = lot_espionne
    await bulk.process(str(chemin), tlp="CLEAR")
    assert recu["45.33.32.156"] == TLPLevel.RED
    assert recu["interne-corp.example.org"] == TLPLevel.AMBER
    assert recu["8.8.4.4"] == TLPLevel.CLEAR
    assert recu["45.33.32.157"] == TLPLevel.CLEAR


async def test_le_niveau_demande_releve_les_lignes_moins_classifiees(
        lot_espionne):
    recu, chemin = lot_espionne
    await bulk.process(str(chemin), tlp="AMBER")
    assert recu["8.8.4.4"] == TLPLevel.AMBER           # releve
    assert recu["45.33.32.156"] == TLPLevel.RED        # conserve, pas abaisse


async def test_un_niveau_de_ligne_illisible_se_traite_comme_red(monkeypatch,
                                                                tmp_path):
    recu = {}

    async def faux(raw, **kw):
        from core.models import Analysis
        recu[kw["prebuilt"].value] = kw["prebuilt"].tlp
        return Analysis(ioc=kw["prebuilt"])

    monkeypatch.setattr(pipeline, "analyze_ioc", faux)
    chemin = tmp_path / "lot.csv"
    chemin.write_text("type,valeur,tlp\nip,45.33.32.156,VIOLET\n",
                      encoding="utf-8")
    await bulk.process(str(chemin), tlp="CLEAR")
    assert recu["45.33.32.156"] == TLPLevel.RED


# =====================================================================
# 3. TLP:RED = zero sortie reseau, au sens strict
# =====================================================================
@pytest.fixture
def sorties_reseau(monkeypatch):
    """Enregistre toute tentative de sortie : DNS et connexions TCP."""
    evenements: list[tuple] = []

    def dns(hote, *a, **k):
        evenements.append(("dns", hote))
        raise socket.gaierror("bloque par le test")

    async def tcp(hote, port, *a, **k):
        evenements.append(("tcp", f"{hote}:{port}"))
        raise OSError("bloque par le test")

    monkeypatch.setattr(socket, "getaddrinfo", dns)
    monkeypatch.setattr(asyncio, "open_connection", tcp)
    from core import degraded_mode
    monkeypatch.setattr(degraded_mode, "_last_state", None)
    return evenements


@pytest.mark.parametrize("niveau", ["RED", "AMBER"])
async def test_aucune_sortie_reseau_sous_tlp_restrictif(sorties_reseau, niveau):
    """Ni resolution de l'hote analyse, ni sonde de connectivite."""
    analyse = await pipeline.analyze_ioc(
        "http://hote-confidentiel.corp-example.org/payload.exe", tlp=niveau)
    assert sorties_reseau == [], f"sortie observee : {sorties_reseau}"
    assert analyse.ioc.tlp.value == f"TLP:{niveau}"


@pytest.mark.parametrize("niveau", ["RED", "AMBER"])
async def test_aucune_sortie_non_plus_pour_une_adresse_ou_un_domaine(
        sorties_reseau, niveau):
    for valeur in ("45.33.32.156", "domaine-confidentiel.example.org",
                   "a" * 64):
        await pipeline.analyze_ioc(valeur, tlp=niveau)
    assert sorties_reseau == []


async def test_sous_clear_la_sonde_de_connectivite_reste_active(sorties_reseau):
    """Le garde-fou ne doit pas supprimer la fonction : hors restriction, la
    sonde fonctionne toujours (et bascule en mode degrade si elle echoue)."""
    analyse = await pipeline.analyze_ioc("45.33.32.156", tlp="CLEAR")
    assert any(e[0] == "tcp" for e in sorties_reseau)
    assert analyse.degraded is True


# =====================================================================
# 4. Une URL est un indicateur, pas une cible a joindre
# =====================================================================
def test_un_domaine_mort_n_est_pas_un_indicateur_invalide(monkeypatch):
    """Un malware demantele ne resout plus : c'est le cas courant."""
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: (_ for _ in ()).throw(
        socket.gaierror("NXDOMAIN")))
    ioc = ioc_detector.build("http://c2-demantele-zzqx.invalid/gate.php")
    assert ioc.type.value == "url"


def test_la_validation_d_un_indicateur_ne_resout_jamais_le_nom(monkeypatch):
    appels = []
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: appels.append(a) or [])
    validators.validate_url_ioc("http://exemple.org/a?b=c")
    ioc_detector.build("http://exemple.org/a?b=c", tlp="RED")
    assert appels == []


@pytest.mark.parametrize("url", [
    "http://10.0.0.5/payload.exe", "http://192.168.1.50/x",
    "http://127.0.0.1:8080/", "http://169.254.169.254/latest/meta-data/",
    "http://localhost/admin",
])
def test_un_hote_interne_reste_refuse_tant_que_l_indicateur_peut_sortir(url):
    with pytest.raises(validators.SSRFBlocked) as exc:
        ioc_detector.build(url, tlp="CLEAR")
    assert "TLP:AMBER" in str(exc.value), "le message doit dire quoi faire"


@pytest.mark.parametrize("url", [
    "http://10.0.0.5/payload.exe", "http://192.168.1.50/x",
    "http://localhost/admin",
])
@pytest.mark.parametrize("niveau", ["AMBER", "RED"])
def test_un_hote_interne_s_analyse_localement_sous_amber_et_red(url, niveau):
    """C'est exactement le cas d'usage de ces niveaux : un journal de proxy
    interne ne doit ni etre refuse ni quitter le poste."""
    assert ioc_detector.build(url, tlp=niveau).value.startswith("http")


async def test_l_outil_check_url_applique_la_meme_regle():
    refuse = await server.dispatch(
        "threat_intel_check_url", {"url": "http://10.0.0.5/x", "tlp": "CLEAR"})
    assert refuse["requirement"] == "REQ-S-05"
    accepte = await server.dispatch(
        "threat_intel_check_url", {"url": "http://10.0.0.5/x", "tlp": "RED"})
    assert "error" not in accepte
    assert accepte["verdict"]["tlp"] == "TLP:RED"


def test_la_garde_complete_reste_en_place_pour_les_requetes_sortantes():
    """validate_url (avec resolution) protege toujours les URL que NOUS
    emettons : seule la validation des INDICATEURS a change."""
    with pytest.raises(validators.SSRFBlocked):
        validators.validate_url("http://169.254.169.254/latest/meta-data/")


# =====================================================================
# Un niveau « non fourni » est le niveau par defaut, pas un niveau inconnu
# =====================================================================
@pytest.mark.parametrize("vide", ["", "   ", None])
def test_un_niveau_vide_vaut_le_defaut(vide):
    assert TLPLevel.parse(vide) == TLPLevel.CLEAR


async def test_un_niveau_vide_ne_supprime_pas_la_narration(narration_espionnee):
    """Un client qui laisse le champ en blanc a mene l'analyse au niveau par
    defaut : la narration ne doit pas disparaitre en silence."""
    await server._raconter("file", {}, {"tlp": ""})
    assert narration_espionnee["tlp"] == TLPLevel.CLEAR


async def test_l_outil_check_url_accepte_un_niveau_vide():
    reponse = await server.dispatch(
        "threat_intel_check_url", {"url": "http://exemple.org/x", "tlp": ""})
    assert "error" not in reponse
    assert reponse["verdict"]["tlp"] == "TLP:CLEAR"


# =====================================================================
# La divergence des empreintes compare ce qui est comparable
# =====================================================================
@pytest.fixture
def fichier_a_hacher(tmp_path):
    chemin = tmp_path / "echantillon.bin"
    chemin.write_bytes(b"contenu de test" * 100)
    return chemin


def _faux_pipeline(monkeypatch, scores):
    """scores : (longueur de l'empreinte, portee) -> score 0-100."""
    from core.models import Analysis
    from config import SourceLevel

    async def faux(raw, **kw):
        complete = kw.get("max_level") in (None, SourceLevel.QUOTA_API)
        a = Analysis(ioc=ioc_detector.build(raw))
        a.score = scores[(len(raw), "complete" if complete else "cle")]
        return a

    monkeypatch.setattr(pipeline, "analyze_ioc", faux)
    monkeypatch.setattr(server, "_remember", lambda analyses: None)


async def test_un_fichier_connu_de_virustotal_seul_ne_declenche_pas_de_fausse_collision(
        fichier_a_hacher, monkeypatch):
    """SHA-256 interroge tous les niveaux (VirusTotal compris), MD5 et SHA-1
    s'arretent avant. Comparer ces deux ensembles declenchait un
    « DIVERGENCE ... attaque par collision » pour tout fichier que seul
    VirusTotal connait."""
    _faux_pipeline(monkeypatch, {
        (64, "complete"): 95.0,       # sha256 + VirusTotal : malveillant
        (64, "cle"): 0.0,             # sha256 sans VirusTotal : inconnu
        (32, "cle"): 0.0, (40, "cle"): 0.0,
    })
    sortie = await server._tool_analyze_file(
        {"path": str(fichier_a_hacher), "static_analysis": False})
    assert "collision_warning" not in sortie
    assert sortie["final_verdict"]["score"] == 95.0     # le pire est retenu


async def test_une_vraie_divergence_a_meme_portee_est_toujours_signalee(
        fichier_a_hacher, monkeypatch):
    """REQ-S-06 : le MD5 dit « malveillant », le SHA-256 (memes sources) dit
    « inconnu » — c'est le signe possible d'une collision."""
    _faux_pipeline(monkeypatch, {
        (64, "complete"): 0.0, (64, "cle"): 0.0,
        (32, "cle"): 90.0, (40, "cle"): 0.0,
    })
    sortie = await server._tool_analyze_file(
        {"path": str(fichier_a_hacher), "static_analysis": False})
    assert "DIVERGENCE" in sortie["collision_warning"]
    assert sortie["final_verdict"]["score"] == 90.0


async def test_seul_le_sha256_interroge_les_api_a_quota(fichier_a_hacher, monkeypatch):
    """Trois requetes VirusTotal par fichier contre un forfait de quatre par
    minute : le deuxieme fichier de la minute trouvait la source epuisee."""
    from config import SourceLevel
    from core.models import Analysis
    niveaux: dict[int, list] = {}

    async def faux(raw, **kw):
        niveaux.setdefault(len(raw), []).append(kw.get("max_level"))
        return Analysis(ioc=ioc_detector.build(raw))

    monkeypatch.setattr(pipeline, "analyze_ioc", faux)
    monkeypatch.setattr(server, "_remember", lambda analyses: None)
    await server._tool_analyze_file(
        {"path": str(fichier_a_hacher), "static_analysis": False})
    assert SourceLevel.QUOTA_API in niveaux[64]
    assert niveaux[32] == [SourceLevel.KEYED_API]
    assert niveaux[40] == [SourceLevel.KEYED_API]


# =====================================================================
# Capture : le budget ne laisse aucune categorie sans representant
# =====================================================================
def test_entrelacer_repartit_les_categories():
    from tools.pcap_analyzer import entrelacer
    ips = [f"1.1.1.{i}" for i in range(1, 31)]
    assert entrelacer(ips, ["a.example.org"], ["http://u/"])[:3] == [
        "1.1.1.1", "a.example.org", "http://u/"]
    assert entrelacer([], []) == []
    assert entrelacer(["x", "y"], ["y", "z"]) == ["x", "y", "z"]      # sans doublon


async def test_un_budget_serre_garde_domaines_urls_et_attaquants(monkeypatch):
    """Capture contactant 30 adresses : avant, les 25 premiers indicateurs
    etaient toutes des adresses, et ni domaine, ni URL, ni attaquant en amont
    n'etaient jamais analyses."""
    from tools import pcap_analyzer
    from tools.pcap_analyzer import PcapExtraction
    destinations = [f"93.184.{i}.10" for i in range(30)]
    extraction = PcapExtraction(
        path="x.pcap", size_bytes=1, destination_ips=destinations,
        source_ips=["185.220.101.46"], dns_queries=["c2.example.org"],
        http_urls=["http://c2.example.org/gate.php"])
    monkeypatch.setattr(pcap_analyzer, "extract", lambda *a, **k: extraction)
    vus = []

    async def faux(raw, **kw):
        from core.models import Analysis
        vus.append(raw)
        return Analysis(ioc=ioc_detector.build(raw))

    monkeypatch.setattr(pipeline, "analyze_ioc", faux)
    monkeypatch.setattr(server, "_remember", lambda analyses: None)
    await server._tool_analyze_pcap({"path": "x.pcap", "max_iocs": 6})
    assert "185.220.101.46" in vus, "l'attaquant en amont n'est pas analyse"
    assert "c2.example.org" in vus
    assert "http://c2.example.org/gate.php" in vus
    assert len(vus) == 6


# =====================================================================
# Un numero de version est ecarte, une adresse voisine du mot ne l'est pas
# =====================================================================
@pytest.mark.parametrize("texte, ip", [
    ("server_version=2;c2=185.220.101.5", "185.220.101.5"),
    ("version 3 c2: 185.220.101.5", "185.220.101.5"),
    ("version=185.220.101.5", None),                 # colle au mot : une version
    ('version="5.1.0.0"', None),
    ("FileVersion: 6.0.0.0", None),
    ("ProductVersion 10.0.1.2", None),
    ("config {version: 7, host: 185.220.101.6}", "185.220.101.6"),
])
def test_le_filtre_de_version_ne_perd_pas_d_adresse_reelle(texte, ip):
    trouvees = ioc_detector.extract_from_text(texte)["ips"]
    assert (ip in trouvees) if ip else (trouvees == [])
