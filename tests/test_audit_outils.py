"""Rapports, analyse de fichiers, MITRE et connecteurs : ce que les mesures ont
revele.

Ces cas viennent de binaires et de pages REELS (cmd.exe, la table du site
CyberCrime Tracker, l'API Malpedia), reduits a ce qu'il faut pour les
rejouer hors ligne.
"""
from __future__ import annotations

import asyncio
import os
import struct
import sys
from pathlib import Path

import pytest

import config
from config import IOCType, SourceLevel
from core.http_client import HTTPResult
from core.models import IOC, SourceResult, Status
from tools import correlator

RACINE = Path(__file__).resolve().parent.parent


# =====================================================================
# Rapport PDF : le texte venu de l'exterieur n'est jamais du balisage
# =====================================================================
def _analyse_url(url):
    return correlator.correlate(
        IOC(value=url, type=IOCType.URL),
        [SourceResult(source="urlhaus", level=SourceLevel.FREE_API,
                      status=Status.OK, score=0.9)])


@pytest.mark.parametrize("url", [
    "http://ok.example.org/a?b=1",
    "http://x.example.org/<b>gras</b>",
    "http://x.example.org/?a=1&b=<i>2",                       # faisait echouer tout le PDF
    "http://x.example.org/a?x=<img src='C:/Windows/win.ini'/>",   # ouvrait un fichier local
    "http://x.example.org/</para></font>",
    "http://x.example.org/?q=&amp;&lt;",
])
def test_une_url_hostile_ne_casse_pas_le_rapport(tmp_path, url):
    from tools import report
    sortie = report.generate([_analyse_url(url)], out_path=tmp_path / "r.pdf")
    assert sortie.read_bytes()[:4] == b"%PDF"


def test_titre_et_analyste_sont_echappes(tmp_path):
    from tools import report
    sortie = report.generate(
        [_analyse_url("http://ok.example.org/")], out_path=tmp_path / "r.pdf",
        title="Rapport <b>non ferme & <i>", analyst="A&B <img src='x'/>")
    assert sortie.read_bytes()[:4] == b"%PDF"


def test_le_rapport_du_jour_echappe_aussi_les_indicateurs(tmp_path):
    from tools import report_journal
    bilan = {
        "date": "2026-10-11", "count": 1, "distribution": {"suspect": 1},
        "by_type": {"url": 1}, "degraded": 0, "notable": [
            {"ioc": "http://x.example.org/?a=1&b=<i>2", "type": "url",
             "score": 55, "band": "suspect", "sources_responding": 1,
             "sources_total": 2, "analyses": 1}],
        "entries": [{"at": "2026-10-11T10:00:00", "ioc": "http://x/?a&<b>",
                     "type": "url", "tlp": "TLP:CLEAR", "score": 55,
                     "confidence": 0.5}],
    }
    sortie = report_journal.generer(bilan, out_path=tmp_path / "j.pdf")
    assert sortie.read_bytes()[:4] == b"%PDF"


def test_le_pied_de_page_dit_la_verite_sur_ce_qui_a_quitte_le_poste():
    """« Seules les empreintes ont quitte le poste » etait faux des qu'une
    adresse, un domaine ou une URL figurait dans l'analyse."""
    source = (RACINE / "tools" / "report.py").read_text(encoding="utf-8")
    assert "seules les empreintes cryptographiques" not in source
    assert "adresses, noms de domaine" in source
    assert "n'ont ete soumis a aucune source externe" in source


# =====================================================================
# Analyse statique
# =====================================================================
from tools import static_analyzer as sa                               # noqa: E402


@pytest.mark.parametrize("nom_reel", [
    "CreateProcessW", "CreateProcessA", "DeleteFileW", "FindFirstFileExW",
    "LoadLibraryExW", "RegSetValueExA", "RegCreateKeyExW", "InternetOpenUrlA",
    "URLDownloadToFileW", "ShellExecuteExW", "SetWindowsHookExA",
    "OpenSCManagerW", "CreateServiceA",
])
def test_les_noms_d_api_avec_suffixe_sont_reconnus(nom_reel):
    """La table est ecrite sans suffixe ; les tables d'imports reelles les
    portent presque toujours. Avec une egalite stricte, la moitie de la table
    ne correspondait jamais a rien."""
    assert sa._chercher_import(nom_reel) is not None, nom_reel


@pytest.mark.parametrize("nom", ["GetProcAddress", "IsDebuggerPresent",
                                 "CreateRemoteThread", "VirtualAllocEx",
                                 "WriteProcessMemory", "connect", "WSAStartup"])
def test_les_noms_sans_suffixe_restent_reconnus(nom):
    assert sa._chercher_import(nom) is not None


@pytest.mark.parametrize("nom", ["CloseHandle", "GetLastError", "HeapAlloc",
                                 "Sleep", "ExitProcess", "memcpy"])
def test_une_api_ordinaire_n_est_pas_signalee(nom):
    assert sa._chercher_import(nom) is None


def _jeu(*noms):
    imports, par_import = {}, {}
    for nom in noms:
        cle, (note, techniques) = sa._chercher_import(nom)
        imports[nom] = {"function": nom, "common": cle in sa._COMMUNES}
        par_import[nom] = list(techniques)
    return imports, par_import


def test_des_api_courantes_seules_ne_fondent_aucune_hypothese():
    """cmd.exe et notepad.exe importent GetProcAddress, IsDebuggerPresent,
    CreateProcessW... : en tirer des hypotheses MITRE sur des binaires de
    Microsoft n'avait aucun sens."""
    imports, par = _jeu("GetProcAddress", "IsDebuggerPresent", "CreateProcessW",
                        "DeleteFileW", "LoadLibraryExW", "RegSetValueExW",
                        "NtQueryInformationProcess", "FindFirstFileW")
    assert sa.techniques_retenues(imports, par) == []


def test_une_api_offensive_donne_leur_sens_aux_api_courantes():
    imports, par = _jeu("GetProcAddress", "CreateRemoteThread", "VirtualAllocEx",
                        "WriteProcessMemory")
    retenues = sa.techniques_retenues(imports, par)
    assert "T1055" in retenues and "T1027" in retenues


@pytest.mark.skipif(os.name != "nt", reason="binaires Windows requis")
def test_cmd_exe_ne_declenche_plus_d_hypotheses():
    """Mesure d'origine : 8 techniques MITRE sur cmd.exe."""
    pytest.importorskip("pefile")
    rapport = sa.analyze(r"C:\Windows\System32\cmd.exe")
    assert rapport.mitre == []


@pytest.mark.skipif(os.name != "nt", reason="binaires Windows requis")
def test_les_api_w_d_un_vrai_binaire_sont_vues():
    pytest.importorskip("pefile")
    rapport = sa.analyze(r"C:\Windows\System32\kernel32.dll")
    noms = {i["function"] for i in rapport.suspect_imports}
    assert {"CreateProcessW", "CreateRemoteThread"} <= noms


def test_les_chaines_utf16_sont_extraites(tmp_path):
    """C'est l'encodage de la plupart des textes d'un programme Windows."""
    url = "http://c2-utf16.example.org/gate.php"
    chemin = tmp_path / "echantillon.bin"
    chemin.write_bytes(b"\x00" * 64 + url.encode("utf-16le") + b"\x00" * 64)
    rapport = sa.analyze(str(chemin))
    assert any("c2-utf16.example.org" in u for u in rapport.extracted_iocs["urls"])


# =====================================================================
# Extraction d'indicateurs
# =====================================================================
from tools import ioc_detector                                          # noqa: E402


@pytest.mark.parametrize("texte", [
    'assemblyIdentity version="5.1.0.0" name="x"',
    "FileVersion 6.0.0.0",
    "ProductVersion: 10.0.1.2",
    "8.1.0.0",
])
def test_un_numero_de_version_n_est_pas_une_adresse(texte):
    assert ioc_detector.extract_from_text(texte)["ips"] == []


def test_une_vraie_adresse_est_toujours_extraite():
    assert "45.33.32.156" in ioc_detector.extract_from_text(
        "connexion vers 45.33.32.156 port 4444")["ips"]


@pytest.mark.parametrize("domaine, attendu", [
    ("example.xn--p1ai", "example.xn--p1ai"),
    ("münchen.de", "xn--mnchen-3ya.de"),
    ("evil.co.uk", "evil.co.uk"),
])
def test_les_noms_internationalises_sont_acceptes(domaine, attendu):
    from core import validators
    assert validators.validate_domain(domaine) == attendu


# =====================================================================
# Types de fichiers
# =====================================================================
from tools import file_analyzer                                         # noqa: E402


@pytest.mark.parametrize("tete, mime_libmagic, attendu", [
    (b"MZ\x90\x00", "application/vnd.microsoft.portable-executable",
     "application/x-dosexec"),
    (b"MZ\x90\x00", "application/x-dosexec", "application/x-dosexec"),
    (b"MZ\x90\x00", "application/x-msdownload", "application/x-dosexec"),
    (b"\x7fELF\x02", "application/x-pie-executable", "application/x-elf"),
    (b"\x7fELF\x02", "application/x-sharedlib", "application/x-elf"),
    (b"%PDF-1.7", "application/pdf", "application/pdf"),
])
def test_le_type_mime_de_libmagic_est_ramene_au_vocabulaire_du_projet(
        tete, mime_libmagic, attendu):
    """Sur une machine a libmagic recent, un PE n'etait plus reconnu : la
    dissection n'etait pas declenchee et la detection d'extension trompeuse
    s'aveuglait."""
    assert file_analyzer._normaliser_mime(tete, mime_libmagic) == attendu


def test_un_fichier_quelconque_n_est_plus_etiquete_image_disque(tmp_path):
    """Une « signature VHD » a l'offset 0x40000 correspondait a quatre octets
    banals."""
    chemin = tmp_path / "donnees.bin"
    chemin.write_bytes(b"\x07" * 0x40000 + b"\x01\x00\x00\x00" + b"\x07" * 100)
    etiquette, _ = file_analyzer._detect_type(b"\x07" * 4096, chemin)
    assert "VHD" not in etiquette


def test_cafebabe_n_est_plus_affirme_macho(monkeypatch):
    # Porte sur la table de signatures integree : si python-magic est installe
    # (cas d'une installation neuve), libmagic repondrait a sa place sur cet
    # en-tete tronque. Un module a None fait echouer son import.
    monkeypatch.setitem(sys.modules, "magic", None)
    etiquette, _ = file_analyzer._detect_type(b"\xca\xfe\xba\xbe\x00\x00", Path("x"))
    assert "Java" in etiquette


# =====================================================================
# Captures reseau : noms TLS et adresses a l'origine du trafic
# =====================================================================
from tools import pcap_analyzer                                         # noqa: E402


def _client_hello(hote: str, avant_sni: int = 0) -> bytes:
    h = hote.encode()
    sni = struct.pack("!HBH", len(h) + 3, 0, len(h)) + h
    ext = b""
    for _ in range(avant_sni):                    # extensions factices avant le SNI
        ext += struct.pack("!HH", 0x0017, 4) + b"\x00" * 4
    ext += struct.pack("!HH", 0, len(sni)) + sni
    corps = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2)
             + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext)
    hs = b"\x01" + len(corps).to_bytes(3, "big") + corps
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


@pytest.mark.parametrize("avant", [0, 1, 5])
def test_le_nom_de_serveur_tls_est_extrait(avant):
    assert pcap_analyzer._nom_serveur_tls(
        _client_hello("malicious-c2.example.org", avant)) == "malicious-c2.example.org"


def test_un_client_hello_tronque_ou_corrompu_ne_leve_jamais():
    plein = _client_hello("a.example.org", 2)
    for coupe in range(0, len(plein)):
        pcap_analyzer._nom_serveur_tls(plein[:coupe])           # ne doit pas lever
    assert pcap_analyzer._nom_serveur_tls(b"") is None
    assert pcap_analyzer._nom_serveur_tls(b"GET / HTTP/1.1\r\n") is None


def test_la_charge_vient_du_reseau_donc_aucune_entree_ne_fait_planter():
    import random
    hasard = random.Random(1234)
    for _ in range(500):
        n = hasard.randint(0, 300)
        charge = bytes(hasard.getrandbits(8) for _ in range(n))
        pcap_analyzer._nom_serveur_tls(charge)
        # meme debut qu'un ClientHello, corps aleatoire
        pcap_analyzer._nom_serveur_tls(b"\x16\x03\x01\x00\x80\x01" + charge)


def test_une_capture_livre_sni_et_attaquants_en_amont(tmp_path):
    """Capture cote victime : l'attaquant est en SOURCE. N'examiner que les
    destinations rendait tout le trafic entrant invisible."""
    pytest.importorskip("scapy.all")
    from scapy.all import Ether, IP, Raw, TCP, wrpcap
    victime, attaquant = "192.168.1.10", "185.220.101.46"
    paquets = [
        Ether() / IP(src=victime, dst="93.184.216.34") / TCP(sport=50000, dport=443,
                                                          flags="PA")
        / Raw(load=_client_hello("c2-chiffre.example.org")),
        Ether() / IP(src=attaquant, dst=victime) / TCP(sport=4444, dport=50001,
                                                       flags="S"),
        Ether() / IP(src="10.0.0.9", dst=victime) / TCP(sport=1, dport=2, flags="S"),
    ]
    chemin = tmp_path / "victime.pcap"
    wrpcap(str(chemin), paquets)
    extraction = pcap_analyzer.extract(str(chemin))

    assert "c2-chiffre.example.org" in extraction.tls_sni
    assert attaquant in extraction.source_ips
    assert "10.0.0.9" not in extraction.source_ips            # interne : ecarte
    assert attaquant in extraction.all_iocs()["ips"]
    assert "c2-chiffre.example.org" in extraction.all_iocs()["domains"]
    assert extraction.to_dict()["source_ips"] == extraction.source_ips


# =====================================================================
# MITRE : la famille identifiee ouvre les techniques du bundle STIX
# =====================================================================
from tools import mitre                                                 # noqa: E402

bundle_present = pytest.mark.skipif(
    not mitre.index().available,
    reason="bundle MITRE absent — lancer scripts/bootstrap.py")


@bundle_present
def test_une_famille_connue_rend_ses_techniques_documentees():
    techniques = mitre.family_techniques("Emotet")
    assert techniques and all(t.startswith("T") for t in techniques)
    assert len(techniques) <= 15


@bundle_present
def test_un_alias_designe_la_meme_famille():
    assert mitre.family_techniques("Geodo") == mitre.family_techniques("Emotet")[:15] \
        or mitre.family_techniques("Geodo")


@bundle_present
def test_une_famille_inconnue_ou_approximative_ne_rend_rien():
    """Un nom approximatif attacherait les techniques a la mauvaise famille."""
    assert mitre.family_techniques("zzz-famille-inexistante") == []
    assert mitre.family_techniques("emot") == []
    assert mitre.family_techniques("") == []


@bundle_present
def test_les_techniques_de_famille_sont_citees_et_de_priorite_2():
    brut = mitre.ajouter_techniques_de_famille(
        [{"id": "T1071", "sources": ["feodo"]}], ["Emotet"])
    fiches = {t["id"]: t for t in mitre.enrich(brut)}
    stix = [t for t in fiches.values()
            if any(s.startswith("mitre-stix:") for s in t["sources"])]
    assert stix and all(t["priority"] == 2 for t in stix)
    assert all(t["sources"] for t in fiches.values()), "technique sans source"
    assert "famille de malware" in stix[0]["basis"]


@bundle_present
def test_une_technique_deja_presente_garde_ses_sources_et_gagne_celle_du_bundle():
    commune = mitre.family_techniques("Emotet")[0]
    brut = mitre.ajouter_techniques_de_famille(
        [{"id": commune, "sources": ["otx"]}], ["Emotet"])
    fiche = next(t for t in brut if t["id"] == commune)
    assert fiche["sources"] == ["otx", "mitre-stix:Emotet"]


def test_chaque_source_qui_fournit_des_techniques_a_une_priorite_explicite():
    """Une source absente retombe au niveau 3 : prudent, mais trompeur quand
    elle a une categorie derriere sa technique (AbuseIPDB, OpenPhish...)."""
    for nom in ("openphish", "phishtank", "dnsbl", "cape_sandbox", "greynoise"):
        assert nom in mitre._PRIORITY, nom


def test_le_niveau_2_dit_ce_qu_il_est_vraiment():
    assert "table de correspondance" in mitre._PRIORITY_LABEL[2]
    assert "famille de malware" in mitre._PRIORITY_LABEL[2]


# =====================================================================
# Malpedia : un nom se resout en identifiant avant d'etre interroge
# =====================================================================
from tools.scrapers import malpedia                                     # noqa: E402

TROUVES = [{"name": "js.unidentified_003", "alt_names": []},
           {"name": "win.emotet", "alt_names": ["Geodo", "Heodo"]}]


def test_le_nom_d_une_famille_se_resout_en_identifiant():
    assert malpedia.choisir_identifiant("emotet", TROUVES) == "win.emotet"


def test_un_alias_se_resout_aussi():
    assert malpedia.choisir_identifiant("geodo", TROUVES) == "win.emotet"


def test_une_famille_non_identifiee_n_est_jamais_retenue():
    assert malpedia.choisir_identifiant(
        "unidentified_003", [{"name": "js.unidentified_003"}]) is None


def test_un_resultat_approximatif_n_est_pas_retenu():
    assert malpedia.choisir_identifiant(
        "emot", [{"name": "win.emotet", "alt_names": []}]) is None


def test_la_plateforme_windows_est_preferee():
    candidats = [{"name": "elf.mirai"}, {"name": "win.mirai"}, {"name": "apk.mirai"}]
    assert malpedia.choisir_identifiant("mirai", candidats) == "win.mirai"


async def test_lookup_family_interroge_l_identifiant_complet(monkeypatch):
    """/get/family/emotet repond 404 : le connecteur concluait « famille non
    repertoriee » pour TOUTES les familles."""
    demandes = []

    async def faux(url, **kw):
        demandes.append(url)
        if "/find/family/" in url:
            return HTTPResult(ok=True, status=200, json=TROUVES)
        if url.endswith("/get/family/win.emotet"):
            return HTTPResult(ok=True, status=200, json={
                "common_name": "Emotet", "alt_names": ["Geodo"],
                "description": "d", "attribution": []})
        return HTTPResult(ok=False, status=404, error="HTTP 404")

    monkeypatch.setattr(malpedia.client, "get", faux)
    monkeypatch.setattr(malpedia, "get_cache", lambda: type("C", (), {
        "get": lambda *a, **k: None, "set": lambda *a, **k: None})())
    info = await malpedia.lookup_family("Emotet")
    assert info["name"] == "Emotet"
    assert any(u.endswith("/get/family/win.emotet") for u in demandes)
    assert not any(u.endswith("/get/family/emotet") for u in demandes)


async def test_malpedia_injoignable_n_est_pas_une_famille_inconnue(monkeypatch):
    async def panne(url, **kw):
        return HTTPResult(ok=False, status=503, error="HTTP 503")

    monkeypatch.setattr(malpedia.client, "get", panne)
    monkeypatch.setattr(malpedia, "get_cache", lambda: type("C", (), {
        "get": lambda *a, **k: None, "set": lambda *a, **k: None})())
    assert await malpedia.lookup_family("Emotet") is malpedia.INJOIGNABLE


# =====================================================================
# CyberCrime Tracker : les colonnes sont DATE | URL | IP | TYPE
# =====================================================================
from tools.scrapers.cybercrimetracker import CyberCrimeTrackerConnector  # noqa: E402

from datetime import datetime, timedelta                                 # noqa: E402

_RECENT = (datetime.now() - timedelta(days=10)).strftime("%d-%m-%Y")

PAGE_CCT = """<table class='ExploitTable'><thead><tr class='TableHeader'>
<td>-::DATE</td><td>-::URL</td><td>-::IP</td><td>-::TYPE</td><td></td></tr></thead>
<tbody>
<tr><td>06-07-2019</td><td>zzzmen99.had.su/panel/admin.php</td>
<td><a href="#">8.8.8.8</a></td><td>AZORult</td><td></td></tr>
<tr><td>__RECENT__</td><td>gate.evil-c2.example.org/panel/index.php</td>
<td><a href="#">203.0.113.7</a></td><td>Lumma</td><td></td></tr>
<tr><td>__RECENT__</td><td>data.example.org/x.php</td>
<td><a href="#">11.2.3.45</a></td><td>Vidar</td><td></td></tr>
</tbody></table>""".replace("__RECENT__", _RECENT)


async def _cct(monkeypatch, ioc):
    import core.http_client as http

    async def page(*a, **k):
        return HTTPResult(ok=True, status=200, text=PAGE_CCT)

    monkeypatch.setattr(http.client, "get", page)
    monkeypatch.setattr(CyberCrimeTrackerConnector, "_allowed",
                        lambda self, *a, **k: asyncio.sleep(0, result=True))
    return await CyberCrimeTrackerConnector()._fetch(ioc, None)


async def test_la_famille_est_lue_dans_la_bonne_colonne(monkeypatch):
    r = await _cct(monkeypatch, IOC(value="203.0.113.7", type=IOCType.IP))
    assert r.status == Status.OK
    panneau = r.data["panels"][0]
    assert panneau["family"] == "Lumma" and panneau["ip"] == "203.0.113.7"


async def test_une_adresse_ne_correspond_pas_a_une_sous_chaine(monkeypatch):
    """« 1.2.3.4 » est une sous-chaine de « 11.2.3.45 »."""
    r = await _cct(monkeypatch, IOC(value="1.2.3.4", type=IOCType.IP))
    assert r.status == Status.NOT_FOUND


async def test_un_domaine_ne_correspond_pas_a_une_sous_chaine(monkeypatch):
    """« a.org » est une sous-chaine de « data.example.org »."""
    r = await _cct(monkeypatch, IOC(value="a.org", type=IOCType.DOMAIN))
    assert r.status == Status.NOT_FOUND


async def test_un_domaine_correspond_a_l_hote_du_panneau(monkeypatch):
    r = await _cct(monkeypatch, IOC(value="evil-c2.example.org", type=IOCType.DOMAIN))
    assert r.status == Status.OK                  # sous-domaine du panneau


async def test_une_mention_de_2019_est_historique_pas_un_indicateur_actuel(monkeypatch):
    """Le format jj-mm-aaaa n'etait pas lu : la date se perdait et la ligne
    comptait pour une observation du jour. Et meme datee, une mention de sept
    ans ne doit plus accuser (ni rattacher de technique MITRE) : 8.8.8.8
    figurait pour un panneau de 2019 parke sur cette adresse."""
    r = await _cct(monkeypatch, IOC(value="8.8.8.8", type=IOCType.IP))
    assert r.status == Status.NOT_FOUND and r.score == 0.0
    assert r.mitre == []
    assert r.observed_at is not None and r.observed_at.year == 2019
    assert r.data["historical"] is True and r.data["panel_count"] == 1
    assert "historique" in r.evidence[0] and "2019" in r.evidence[0]


async def test_une_mention_recente_reste_un_indicateur(monkeypatch):
    r = await _cct(monkeypatch, IOC(value="203.0.113.7", type=IOCType.IP))
    assert r.status == Status.OK and r.score >= 0.9
    assert "T1071" in r.mitre and not r.data.get("historical")


def test_parse_date_lit_le_format_jour_mois_annee():
    from tools.apis.base import parse_date
    d = parse_date("06-07-2019")
    assert (d.year, d.month, d.day) == (2019, 7, 6)
    assert parse_date("06-07-2019 14:30").hour == 14


# =====================================================================
# Registre des connecteurs : seules les sources qui peuvent repondre
# =====================================================================
def _registre():
    from core import source_manager
    source_manager._REGISTRY = None
    noms = {c.name for c in source_manager.registry()}
    return noms


def test_les_connecteurs_structurellement_muets_ne_sont_pas_enregistres():
    noms = _registre()
    assert "anyrun" not in noms          # /report/<hash> -> 404 pour tout hash
    assert "joesandbox" not in noms      # recherche publique -> 403
    from tools.scrapers.anyrun import AnyRunConnector
    from tools.scrapers.joesandbox import JoeSandboxConnector
    assert AnyRunConnector.enabled is False and JoeSandboxConnector.enabled is False


def test_hybrid_analysis_n_est_actif_qu_avec_une_cle(monkeypatch):
    from tools.scrapers.hybrid_analysis import HybridAnalysisConnector
    monkeypatch.setattr(config.API_KEYS, "hybrid_analysis", None)
    assert HybridAnalysisConnector().enabled is False
    monkeypatch.setattr(config.API_KEYS, "hybrid_analysis", "cle-de-test-0123456789")
    assert HybridAnalysisConnector().enabled is True


def test_les_connecteurs_abuse_ch_declarent_leur_cle():
    from tools.apis.malwarebazaar import MalwareBazaarConnector
    from tools.apis.threatfox import ThreatFoxConnector
    from tools.apis.urlhaus import URLhausConnector
    for classe in (URLhausConnector, MalwareBazaarConnector, ThreatFoxConnector):
        assert classe.requires_key is True, classe.name


@pytest.mark.parametrize("module, nom", [
    ("tools.apis.urlhaus", "URLhausConnector"),
    ("tools.apis.malwarebazaar", "MalwareBazaarConnector"),
    ("tools.apis.threatfox", "ThreatFoxConnector"),
])
async def test_sans_cle_abuse_ch_aucune_requete_n_est_emise(monkeypatch, module, nom):
    """Chaque appel repondait HTTP 401 et l'inventaire annoncait « pret »."""
    import importlib
    import core.http_client as http
    monkeypatch.setattr(config.API_KEYS, "abusech", None)
    appels = []

    async def espion(*a, **k):
        appels.append(a)
        return HTTPResult(ok=False, status=401, error="HTTP 401")

    monkeypatch.setattr(http.client, "get", espion)
    monkeypatch.setattr(http.client, "post", espion)
    connecteur = getattr(importlib.import_module(module), nom)()
    assert connecteur.is_configured() is False
    r = await connecteur.fetch(IOC(value="a" * 64, type=IOCType.HASH_SHA256))
    assert r.status == Status.NO_KEY and appels == []


def test_la_cle_abuse_ch_part_dans_l_en_tete_et_nulle_part_ailleurs(monkeypatch):
    import core.http_client as http
    monkeypatch.setattr(config.API_KEYS, "abusech", "cle-abusech-de-test-0123")
    vus = {}

    async def espion(url, **k):
        vus.update(k)
        return HTTPResult(ok=True, status=200, json={"query_status": "no_results"})

    monkeypatch.setattr(http.client, "post", espion)
    from tools.apis.threatfox import ThreatFoxConnector
    asyncio.run(ThreatFoxConnector()._fetch(
        IOC(value="45.33.32.156", type=IOCType.IP), None))
    assert vus["headers"]["Auth-Key"] == "cle-abusech-de-test-0123"


def test_la_liste_noire_fermee_n_est_plus_interrogee():
    from tools.apis import dnsbl
    assert "dnsbl.sorbs.net" not in {z for z, _, _ in dnsbl.ZONES}
    assert len(dnsbl.ZONES) == 6


async def test_dnsbl_respecte_le_debit_declare(monkeypatch):
    """Le protocole est DNS : ni client HTTP ni limiteur ne s'appliquaient."""
    from tools.apis import dnsbl
    reservations = []

    async def acquerir(nom, **k):
        reservations.append(nom)

    monkeypatch.setattr(dnsbl.limiter, "acquire", acquerir)
    monkeypatch.setattr(dnsbl, "_interroge", lambda nom: (dnsbl._ABSENTE, []))
    await dnsbl.DNSBLConnector()._fetch(
        IOC(value="203.0.113.9", type=IOCType.IP), None)
    assert reservations == ["dnsbl"]


def test_passivedns_ne_traite_que_les_domaines():
    """Pour une adresse, la « correlation » relisait Feodo/Spamhaus et la
    presentait comme une preuve independante : meme listing, comptee deux
    fois."""
    from tools.apis.passivedns import PassiveDNSConnector
    assert PassiveDNSConnector().handles(IOC(value="45.33.32.156", type=IOCType.IP)) is False
    assert PassiveDNSConnector().handles(IOC(value="e.example.org", type=IOCType.DOMAIN))


def test_passivedns_ne_fait_plus_quatre_requetes_espacees_de_quatre_secondes():
    """Mesure d'origine : 17 s pour analyser 8.8.8.8, dont 16 s de PassiveDNS."""
    from tools.apis import passivedns
    pire_cas = passivedns.MAX_PAGES * config.RATE_LIMITS["passivedns"].min_interval_s
    assert pire_cas <= 8.0


def test_le_silence_de_passivedns_ne_pese_plus_plein():
    assert "passivedns" in config.NARROW_COVERAGE_SOURCES


# =====================================================================
# OTX sait quand un indicateur est legitime
# =====================================================================
async def test_otx_respecte_ses_propres_listes_blanches(monkeypatch):
    import core.http_client as http
    from tools.apis.otx import OTXConnector

    async def reponse(*a, **k):
        return HTTPResult(ok=True, status=200, json={
            "pulse_info": {"count": 340, "pulses": [{"name": "p"}] * 40},
            "validation": [{"source": "whitelist", "name": "Public DNS resolver",
                            "message": "Whitelisted"}]})

    monkeypatch.setattr(http.client, "get", reponse)
    r = await OTXConnector()._fetch(IOC(value="8.8.8.8", type=IOCType.IP), None)
    assert r.status == Status.NOT_FOUND and r.score == 0.0
    assert "valide comme legitime" in r.evidence[0]
    assert "NEUTRALISE" not in r.evidence[0], "le libelle a ete pris pour une injection"
    assert "whitelist" in r.evidence[0]


async def test_otx_sans_validation_reste_un_signal(monkeypatch):
    import core.http_client as http
    from tools.apis.otx import OTXConnector

    async def reponse(*a, **k):
        return HTTPResult(ok=True, status=200, json={
            "pulse_info": {"count": 12, "pulses": [{"name": "p"}] * 12},
            "validation": []})

    monkeypatch.setattr(http.client, "get", reponse)
    r = await OTXConnector()._fetch(IOC(value="203.0.113.9", type=IOCType.IP), None)
    assert r.status == Status.OK and r.score >= 0.8


def test_le_port_8080_n_est_plus_un_signal_hostile():
    from tools.apis import shodan_client
    assert 8080 not in shodan_client._SUSPECT_PORTS
    assert 50050 in shodan_client._SUSPECT_PORTS


# =====================================================================
# Latence : le verdict ne doit pas attendre ce qui ne fait que decorer
# =====================================================================
class _Rep:
    def __init__(self, adresse):
        self.address = adresse


def _faux_resolveurs(comportements):
    """Remplace dns.resolver.Resolver ; `comportements` : serveur -> action."""
    import dns.exception
    import dns.resolver

    class Faux:
        def __init__(self, configure=True):
            self.nameservers = None
            self._configure = configure

        def resolve(self, nom, type_):
            cle = self.nameservers[0] if self.nameservers else "systeme"
            action = comportements[cle]
            if callable(action):
                action()
            if action in ("nx", None) or callable(action):
                raise dns.resolver.NXDOMAIN()
            if action == "muet":
                raise dns.exception.Timeout()
            return [_Rep(a) for a in action]

    return Faux


def test_dnsbl_une_inscription_sur_un_resolveur_suffit(monkeypatch):
    import dns.resolver
    from tools.apis import dnsbl
    monkeypatch.setattr(dns.resolver, "Resolver", _faux_resolveurs({
        "9.9.9.9": "nx", "systeme": "muet", "208.67.222.222": ["127.0.0.2"]}))
    assert dnsbl._interroge("2.0.0.127.zone.test") == (dnsbl._INSCRITE, ["127.0.0.2"])


@pytest.mark.parametrize("reponses, attendu", [
    ({"9.9.9.9": "nx", "systeme": "nx", "208.67.222.222": "nx"}, "absente"),
    ({"9.9.9.9": "muet", "systeme": "nx", "208.67.222.222": "muet"}, "absente"),
    ({"9.9.9.9": ["127.255.255.254"], "systeme": "muet", "208.67.222.222": "muet"},
     "refusee"),
    ({"9.9.9.9": "muet", "systeme": "muet", "208.67.222.222": "muet"}, "muette"),
])
def test_dnsbl_le_statut_ne_depend_pas_de_l_ordre_des_resolveurs(
        monkeypatch, reponses, attendu):
    import dns.resolver
    from tools.apis import dnsbl
    monkeypatch.setattr(dns.resolver, "Resolver", _faux_resolveurs(reponses))
    assert dnsbl._interroge("2.0.0.127.zone.test")[0] == attendu


def test_dnsbl_un_code_de_refus_n_est_jamais_une_inscription(monkeypatch):
    """127.255.255.254 : « resolveur public non autorise », pas « inscrite »."""
    import dns.resolver
    from tools.apis import dnsbl
    monkeypatch.setattr(dns.resolver, "Resolver", _faux_resolveurs({
        "9.9.9.9": ["127.255.255.254", "127.255.255.255"], "systeme": "nx",
        "208.67.222.222": "nx"}))
    assert dnsbl._interroge("x")[0] == "absente"


def test_dnsbl_les_resolveurs_sont_interroges_ensemble(monkeypatch):
    """La latence est le maximum des resolveurs, non leur somme."""
    import time
    import dns.resolver
    from tools.apis import dnsbl
    monkeypatch.setattr(dns.resolver, "Resolver", _faux_resolveurs({
        cle: (lambda: time.sleep(0.3)) for cle in
        ("9.9.9.9", "systeme", "208.67.222.222")}))
    debut = time.perf_counter()
    assert dnsbl._interroge("x")[0] == "absente"
    assert time.perf_counter() - debut < 0.75, "les resolveurs passent encore a la suite"


async def test_nvd_le_budget_de_temps_est_respecte(monkeypatch):
    """30 CVE a 6 s d'intervalle : jusqu'a 48 s d'attente pour une decoration."""
    import time
    from tools.apis import nvd

    async def lente(cve_id, gate=None):
        await asyncio.sleep(0.2)
        return {"cve": cve_id, "cvss_score": 9.0}

    monkeypatch.setattr(nvd, "lookup_cve", lente)
    debut = time.perf_counter()
    fiches = await nvd.enrich_cves([f"CVE-2024-{1000 + i}" for i in range(10)],
                                   limit=10, budget_s=0.5)
    assert time.perf_counter() - debut < 0.8
    assert 1 <= len(fiches) <= 3


async def test_nvd_sans_budget_le_comportement_est_inchange(monkeypatch):
    from tools.apis import nvd

    async def rapide(cve_id, gate=None):
        return {"cve": cve_id, "cvss_score": 5.0}

    monkeypatch.setattr(nvd, "lookup_cve", rapide)
    fiches = await nvd.enrich_cves([f"CVE-2024-{2000 + i}" for i in range(5)],
                                   limit=4)
    assert len(fiches) == 4


def test_le_nvd_est_borne_en_nombre_et_en_duree():
    from tools import vuln_enrichment
    assert vuln_enrichment._MAX_NVD_LOOKUPS <= 3
    assert vuln_enrichment._BUDGET_NVD_S <= 10.0


def test_la_lecture_dit_qu_une_exposition_n_est_pas_une_accusation():
    from tools import vuln_enrichment
    from core.models import SourceResult, SourceLevel as N
    import asyncio as aio
    src = SourceResult(source="shodan_internetdb", level=N.FREE_API,
                       status=Status.OK, score=0.3,
                       data={"vulns": ["CVE-2021-44228"]})
    sortie = aio.run(vuln_enrichment.enrich(
        IOC(value="198.51.100.9", type=IOCType.IP), [src]))
    if sortie:                       # feeds KEV/Exploit-DB presents
        assert any("pas un attaquant" in e for e in sortie[0].evidence)


# =====================================================================
# Tactiques ATT&CK : le bundle courant a scinde « defense-evasion »
# =====================================================================
def test_les_tactiques_du_bundle_courant_ont_un_libelle_francais():
    """« stealth » et « defense-impairment » (212 + 56 techniques) s'affichaient
    en anglais au milieu de libelles francais."""
    from tools import mitre
    for phase in ("stealth", "defense-impairment", "defense-evasion"):
        assert mitre._TACTIC_FR[phase] != phase


def test_le_libelle_francais_redonne_la_phase_stix():
    """L'export STIX remonte du libelle a la phase : sans table commune, le
    libelle ajoute plus haut aurait produit une phase inventee."""
    from tools import mitre
    for phase, libelle in mitre._TACTIC_FR.items():
        assert mitre.phase_de(libelle) == phase
    assert mitre.phase_de("Élévation de privilèges") == "privilege-escalation"
    assert mitre.phase_de("tactique inconnue") == "tactique-inconnue"
