"""Analyse de capture reseau et analyse statique — outils MCP n.6 et n.7.

Ces deux outils partagent une garantie : le fichier est lu LOCALEMENT et
ne quitte jamais le poste. Pour une capture, l'enjeu est particulierement
sensible — elle contient des donnees de session, parfois des identifiants
en clair.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import PCAP_EXPECTED
from tools import pcap_analyzer, static_analyzer
from tools.file_analyzer import FileAnalysisError


# ---------------------------------------------------------------------
# Extraction depuis une capture
# ---------------------------------------------------------------------
def test_capture_lue_sans_erreur(pcap_fixture: Path):
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    assert extraction.packet_count > 0
    assert extraction.parser in ("scapy", "pyshark")


def test_adresses_publiques_extraites(pcap_fixture: Path):
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    for ip in PCAP_EXPECTED["public_ips"]:
        assert ip in extraction.destination_ips, f"{ip} non extraite"


def test_adresses_internes_ecartees(pcap_fixture: Path):
    """Le trafic interne n'est pas un indicateur de compromission.

    Le remonter polluerait le rapport et, pire, ferait sortir des
    adresses du systeme d'information vers des plateformes publiques.
    """
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    for ip in PCAP_EXPECTED["internal_ips"] + ["192.168.1.1"]:
        assert ip not in extraction.destination_ips, (
            f"{ip} est une adresse interne et ne doit pas ressortir"
        )


def test_requetes_dns_extraites(pcap_fixture: Path):
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    for domaine in PCAP_EXPECTED["domains"]:
        assert domaine in extraction.dns_queries, f"{domaine} non extrait"


def test_hote_http_extrait(pcap_fixture: Path):
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    assert PCAP_EXPECTED["http_host"] in extraction.http_hosts


def test_url_http_reconstituee(pcap_fixture: Path):
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    assert any("gate.php" in url for url in extraction.http_urls), (
        f"URL non reconstituee : {extraction.http_urls}"
    )


def test_port_inhabituel_signale(pcap_fixture: Path):
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    ports = {entry["port"] for entry in extraction.notable_ports}
    assert PCAP_EXPECTED["notable_port"] in ports
    note = next(e["note"] for e in extraction.notable_ports
                if e["port"] == PCAP_EXPECTED["notable_port"])
    assert "metasploit" in note.lower()


def test_ports_courants_non_signales(pcap_fixture: Path):
    """443 et 53 sont du trafic normal : les signaler serait du bruit."""
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    ports = {entry["port"] for entry in extraction.notable_ports}
    assert 443 not in ports and 53 not in ports


def test_aucun_contenu_de_capture_dans_la_sortie(pcap_fixture: Path):
    """REQ-S-01 : la capture ne quitte pas le poste."""
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    sortie = extraction.to_dict()
    assert sortie["content_transmitted"] is False
    assert "User-Agent: Mozilla" not in str(sortie), (
        "du contenu de paquet a fuite dans la sortie"
    )


def test_regroupement_des_iocs(pcap_fixture: Path):
    extraction = pcap_analyzer.extract(str(pcap_fixture))
    iocs = extraction.all_iocs()
    assert set(iocs) == {"ips", "domains", "urls"}
    assert iocs["ips"] and iocs["domains"]


# ---------------------------------------------------------------------
# Refus des entrees invalides
# ---------------------------------------------------------------------
def test_fichier_non_pcap_refuse(tmp_path: Path):
    faux = tmp_path / "pas_une_capture.pcap"
    faux.write_bytes(b"ceci n'est pas une capture reseau du tout")
    with pytest.raises(FileAnalysisError, match="PCAP"):
        pcap_analyzer.extract(str(faux))


def test_capture_absente_refusee():
    with pytest.raises(FileAnalysisError):
        pcap_analyzer.extract("/chemin/inexistant/capture.pcap")


def test_traversee_de_repertoire_refusee():
    with pytest.raises(FileAnalysisError):
        pcap_analyzer.extract("../../etc/passwd")


# ---------------------------------------------------------------------
# Analyse statique — sans aucune execution
# ---------------------------------------------------------------------
def test_pe_reconnu(pe_fixture: Path):
    rapport = static_analyzer.analyze(str(pe_fixture))
    assert rapport.is_pe is True
    assert rapport.sha256


def test_iocs_codes_en_dur_extraits(pe_fixture: Path):
    rapport = static_analyzer.analyze(str(pe_fixture))
    iocs = rapport.extracted_iocs
    assert "185.220.101.47" in iocs["ips"]
    assert "evil-c2.example.org" in iocs["domains"]
    assert any("gate.php" in u for u in iocs["urls"])


def test_cle_de_persistance_detectee(pe_fixture: Path):
    """Une cle Run du registre est un indice classique de persistance."""
    rapport = static_analyzer.analyze(str(pe_fixture))
    assert rapport.persistence_hints, "cle de persistance non detectee"
    assert any("CurrentVersion\\Run" in k for k in rapport.persistence_hints)
    assert "T1547.001" in rapport.mitre


def test_fichier_jamais_execute(pe_fixture: Path):
    rapport = static_analyzer.analyze(str(pe_fixture))
    sortie = rapport.to_dict()
    assert sortie["executed"] is False
    assert "jamais ete execute" in sortie["analysis_note"]


def test_module_sans_appel_dexecution():
    """Contrainte absolue n.3, verifiee sur le code source lui-meme."""
    source = Path(static_analyzer.__file__).read_text(encoding="utf-8")
    for interdit in ("subprocess", "os.system", "os.popen", "os.exec"):
        assert interdit not in source, (
            f"{interdit!r} present dans static_analyzer : "
            "une execution serait possible."
        )


def test_archive_non_decompressee(tmp_path: Path):
    """Aucune decompression automatique : parade aux bombes zip."""
    import zipfile
    archive = tmp_path / "archive.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("charge.txt", "A" * 100_000)

    rapport = static_analyzer.analyze(str(archive))
    assert rapport.is_pe is False
    source = Path(static_analyzer.__file__).read_text(encoding="utf-8")
    assert "extractall" not in source and "ZipFile" not in source


def test_hypotheses_marquees_comme_telles(pe_fixture: Path):
    """Les indices comportementaux ne sont pas des preuves."""
    resume = static_analyzer.behavioural_summary(
        static_analyzer.analyze(str(pe_fixture))
    )
    assert "Hypotheses MITRE" in resume or "hypothes" in resume.lower()
    assert "jamais ete execute" in resume
