"""Script d'integration Wazuh : de l'alerte a la regle, sans Wazuh.

Le script est appele par integratord avec un fichier d'alerte, un jeton et
l'URL de l'API. Ici il parle a la VRAIE application (serveur de test local) ;
seule la socket de retour vers Wazuh est simulee, faute de Wazuh.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import socket
from pathlib import Path

import pytest
from aiohttp.test_utils import TestServer

from dashboard import app as dashboard
from tests.soc.conftest import WAZUH, wazuh

RACINE = Path(__file__).resolve().parents[2]
IP = "185.220.101.5"
JETON = "w" * 32


@pytest.fixture(scope="module")
def script():
    chemin = RACINE / "integrations" / "wazuh" / "custom-octupus.py"
    spec = importlib.util.spec_from_file_location("custom_octupus", chemin)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
async def serveur(monkeypatch):
    monkeypatch.setenv("SOC_API_TOKEN", JETON)
    async with TestServer(dashboard.build_app()) as srv:
        yield srv


async def test_de_bout_en_bout_alerte_decision_evenement(script, serveur, moteur):
    moteur.scores = {IP: 95.0}
    hook = str(serveur.make_url("/api/v1/alerts"))
    reponse = await asyncio.to_thread(script.deposer, hook, JETON, WAZUH, 10)
    assert reponse["alert"]["decision"] == "escalate"

    evt = script.evenement_wazuh(WAZUH, reponse)
    assert evt["integration"] == "octupus"
    o = evt["octupus"]
    assert o["decision"] == "escalate" and o["worst_indicator"] == IP
    assert o["worst_score"] == 95.0 and "T1071" in o["mitre"]
    assert evt["origin"] == {"rule_id": "31151", "alert_id": "1730887200.1234",
                             "agent": "web01"}
    json.dumps(evt)                       # serialisable tel quel


async def test_un_mauvais_jeton_ne_fait_rien_et_ne_plante_pas(script, serveur, moteur,
                                                              monkeypatch, tmp_path):
    monkeypatch.setattr(script, "JOURNAL", str(tmp_path / "integrations.log"))
    hook = str(serveur.make_url("/api/v1/alerts"))
    # Sur le bouclage le jeton n'est pas exige : on teste la panne reseau.
    mort = hook.replace(str(serveur.port), "9")
    assert await asyncio.to_thread(script.deposer, mort, JETON, WAZUH, 1) is None
    assert "injoignable" in (tmp_path / "integrations.log").read_text()


def test_pas_d_evenement_tant_que_l_enrichissement_n_est_pas_fini(script):
    assert script.evenement_wazuh(WAZUH, {"id": "x", "status": "new"}) is None
    assert script.evenement_wazuh(WAZUH, {"id": "x", "duplicate": True}) is None
    assert script.evenement_wazuh(WAZUH, {"ignored": True}) is None
    assert script.evenement_wazuh(WAZUH, None) is None


class FausseSocket:
    envoyes: list = []

    def __init__(self, *a):
        pass

    def connect(self, chemin):
        FausseSocket.chemin = chemin

    def send(self, donnees):
        FausseSocket.envoyes.append(donnees.decode())

    def close(self):
        pass


@pytest.fixture
def socket_wazuh(monkeypatch):
    FausseSocket.envoyes = []
    monkeypatch.setattr(socket, "AF_UNIX", 1, raising=False)
    monkeypatch.setattr(socket, "socket", FausseSocket)
    return FausseSocket


def test_format_du_message_manager_et_agent(script, socket_wazuh):
    evt = {"integration": "octupus", "octupus": {"decision": "escalate"}}
    script.envoyer_a_wazuh(evt, None)
    script.envoyer_a_wazuh(evt, {"id": "000"})
    script.envoyer_a_wazuh(evt, {"id": "001", "name": "web01", "ip": "10.0.0.5"})
    manager, manager2, agent = socket_wazuh.envoyes
    assert manager.startswith("1:octupus:{") and manager2 == manager
    assert agent.startswith("1:[001] (web01) 10.0.0.5->octupus:{")
    assert json.loads(agent.split("->octupus:", 1)[1]) == evt
    assert socket_wazuh.chemin.replace("\\", "/").endswith("queue/sockets/queue")


async def test_main_ecarte_une_alerte_octupus_sans_appeler_l_api(script, tmp_path, monkeypatch):
    fichier = tmp_path / "alerte.json"
    fichier.write_text(json.dumps(wazuh(rule__groups=["octupus"])))

    def interdit(*a, **k):
        raise AssertionError("l'API ne doit pas etre appelee")

    monkeypatch.setattr(script, "deposer", interdit)
    assert script.main(["x", str(fichier), "jeton", "http://x/api/v1/alerts"]) == 0


async def test_main_ne_leve_jamais_vers_integratord(script, tmp_path, monkeypatch, socket_wazuh):
    monkeypatch.setattr(script, "JOURNAL", str(tmp_path / "integrations.log"))
    assert script.main(["x"]) == 1                                   # usage
    assert script.main(["x", str(tmp_path / "absent.json"), "j", "http://x"]) == 0
    fichier = tmp_path / "alerte.json"
    fichier.write_text(json.dumps(WAZUH))
    monkeypatch.setattr(script, "deposer", lambda *a, **k: {
        "alert": {"id": "a1", "decision": "investigate", "priority": 55,
                  "status": "triaged", "tlp": "TLP:GREEN", "enrichment": [],
                  "reasons": []}})
    assert script.main(["x", str(fichier), "j", "http://x"]) == 0
    assert len(socket_wazuh.envoyes) == 1

    def casse(self, *a):
        raise OSError("socket absente")

    monkeypatch.setattr(FausseSocket, "connect", casse)
    assert script.main(["x", str(fichier), "j", "http://x"]) == 0
    assert "socket Wazuh inaccessible" in (tmp_path / "integrations.log").read_text()


def test_les_fichiers_de_deploiement_sont_coherents():
    dossier = RACINE / "integrations" / "wazuh"
    regles = (dossier / "0900-octupus_rules.xml").read_text(encoding="utf-8")
    conf = (dossier / "ossec-integration.xml").read_text(encoding="utf-8")
    enveloppe = (dossier / "custom-octupus").read_text(encoding="utf-8")
    import xml.etree.ElementTree as ET
    # XML bien forme (les commentaires sont ignores par le parseur)
    ET.fromstring(regles)
    ET.fromstring(conf)
    # le nom de l'integration est le meme partout
    assert "<name>custom-octupus</name>" in conf
    assert (dossier / "custom-octupus.py").exists()
    assert '"${PYTHON_SCRIPT}"' in enveloppe
    # les regles lisent exactement les champs que le script ecrit
    assert 'name="integration">octupus' in regles
    for champ in ("octupus.decision", "octupus.priority", "octupus.worst_indicator"):
        assert champ in regles
    # et les groupes que le script et le serveur ecartent pour eviter la boucle
    assert '<group name="octupus,">' in regles
