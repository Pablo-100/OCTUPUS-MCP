"""Fixtures partagees.

La capture de test est FABRIQUEE, pas telechargee : un fichier .pcap reel
contiendrait du trafic tiers, donc des donnees personnelles, et n'aurait
pas sa place dans un depot. La capture synthetique est reproductible,
legere, et contient exactement les indicateurs que l'on veut voir extraits.
"""
from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path

import pytest

# ---------------------------------------------------------------------
# Isolation de l'environnement — AVANT tout import du projet
# ---------------------------------------------------------------------
# Ce bloc doit s'executer avant que `config` ne soit importe : config lit
# l'environnement a l'import. Il garantit deux choses.
#
# 1. La suite n'ecrit JAMAIS dans l'etat reel de l'analyste. Auparavant, une
#    execution des tests modifiait cache/*.db (le cache chiffre reel) et les
#    sous-processus du protocole MCP ecrivaient dans reports/journal. Tout
#    ce que le programme ecrit vit desormais dans un dossier jetable.
#
# 2. La suite ne depend plus du .env de la machine. Plusieurs tests de
#    connecteurs ne passaient que parce que le poste de developpement
#    possedait de vraies cles API : sur une machine neuve ou en integration
#    continue, ces connecteurs se declaraient « sans cle » et les tests
#    echouaient. Des cles factices rendent les resultats identiques partout —
#    et comme load_dotenv() n'ecrase pas l'environnement existant, un .env
#    reel ne peut plus fausser un test ni etre consomme par erreur.
_ETAT = tempfile.mkdtemp(prefix="threat-intel-tests-")
atexit.register(shutil.rmtree, _ETAT, ignore_errors=True)
os.environ["THREAT_INTEL_STATE_DIR"] = _ETAT

try:
    from cryptography.fernet import Fernet
    os.environ["CACHE_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
except ImportError:                                   # pragma: no cover
    pass

for _nom in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY",
             "OTX_API_KEY", "GREYNOISE_API_KEY", "MALSHARE_API_KEY",
             "ABUSECH_AUTH_KEY", "PHISHTANK_APP_KEY",
             "HYBRID_ANALYSIS_API_KEY"):
    os.environ[_nom] = f"cle-factice-de-test-{_nom.lower()}"

# Le narrateur externe est toujours coupe, quelle que soit la machine.
os.environ["NARRATOR_ENABLED"] = "false"
for _nom in ("NARRATOR_BASE_URL", "NARRATOR_MODEL", "NARRATOR_API_KEY"):
    os.environ[_nom] = ""

FIXTURES = Path(__file__).parent / "fixtures"

# Indicateurs volontairement places dans la capture, pour verifier
# ensuite qu'ils sont bien tous retrouves.
PCAP_EXPECTED = {
    "public_ips": ["45.33.32.156", "93.184.216.34"],
    "internal_ips": ["192.168.1.10", "10.0.0.5"],   # ne doivent PAS ressortir
    "domains": ["malicious-c2.example.org", "cdn.example.com"],
    "http_host": "malicious-c2.example.org",
    "notable_port": 4444,
}


def _build_pcap(path: Path) -> None:
    from scapy.all import DNS, DNSQR, DNSRR, IP, Raw, TCP, UDP, Ether, wrpcap

    src = "192.168.1.10"
    paquets = []

    # 1. Requetes DNS vers deux domaines
    for domaine in PCAP_EXPECTED["domains"]:
        paquets.append(
            Ether() / IP(src=src, dst="8.8.8.8")
            / UDP(sport=51000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domaine))
        )
        paquets.append(
            Ether() / IP(src="8.8.8.8", dst=src)
            / UDP(sport=53, dport=51000)
            / DNS(qr=1, qd=DNSQR(qname=domaine),
                  an=DNSRR(rrname=domaine, rdata="45.33.32.156"))
        )

    # 2. Requete HTTP en clair vers le domaine hostile
    requete = (
        f"GET /panel/gate.php HTTP/1.1\r\n"
        f"Host: {PCAP_EXPECTED['http_host']}\r\n"
        f"User-Agent: Mozilla/5.0\r\n\r\n"
    ).encode()
    paquets.append(
        Ether() / IP(src=src, dst="45.33.32.156")
        / TCP(sport=49500, dport=80, flags="PA") / Raw(load=requete)
    )

    # 3. Connexion vers un port inhabituel (4444, Metasploit)
    for i in range(6):
        paquets.append(
            Ether() / IP(src=src, dst="45.33.32.156")
            / TCP(sport=49600 + i, dport=PCAP_EXPECTED["notable_port"], flags="S")
        )

    # 4. Trafic legitime vers une autre adresse publique
    paquets.append(
        Ether() / IP(src=src, dst="93.184.216.34")
        / TCP(sport=49700, dport=443, flags="S")
    )

    # 5. Trafic strictement interne — ne doit jamais ressortir comme IOC
    paquets.append(
        Ether() / IP(src=src, dst="10.0.0.5") / TCP(sport=49800, dport=445, flags="S")
    )
    paquets.append(
        Ether() / IP(src=src, dst="192.168.1.1") / TCP(sport=49801, dport=80, flags="S")
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(path), paquets)


@pytest.fixture(scope="session")
def pcap_fixture() -> Path:
    """Capture synthetique, generee une fois par session de tests."""
    pytest.importorskip("scapy", reason="scapy requis pour l'analyse de capture")
    path = FIXTURES / "pcap" / "trafic_test.pcap"
    if not path.exists() or path.stat().st_size == 0:
        _build_pcap(path)
    return path


@pytest.fixture
def pe_fixture(tmp_path: Path) -> Path:
    """Faux executable PE minimal, avec des IOC codes en dur."""
    contenu = (
        b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56 + b"\x80\x00\x00\x00"
        + b"\x00" * 64
        + b"PE\x00\x00"
        + b"\x00" * 200
        + b"http://evil-c2.example.org/panel/gate.php\x00"
        + b"185.220.101.47\x00"
        + b"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
        + b"CreateRemoteThread\x00VirtualAllocEx\x00RegSetValueExA\x00"
        + b"\x00" * 300
    )
    path = tmp_path / "echantillon.exe"
    path.write_bytes(contenu)
    return path
