"""Entree des alertes : ce qui est extrait, et surtout ce qui ne l'est pas."""
from __future__ import annotations

import pytest

from soc import ingest
from tests.soc.conftest import WAZUH, wazuh


def _valeurs(doc):
    return {i["value"] for i in doc["indicators"]}


def test_une_alerte_wazuh_livre_ip_domaine_et_url():
    doc = ingest.normaliser(WAZUH)
    assert doc["source"] == "wazuh"
    assert doc["external_id"] == "1730887200.1234"
    assert doc["title"].startswith("Multiple web server 400")
    assert doc["rule"] == {"id": "31151", "level": 10,
                           "groups": ["web", "accesslog", "attack"],
                           "mitre": ["T1190"]}
    assert doc["asset"]["name"] == "web01"
    valeurs = _valeurs(doc)
    assert "185.220.101.5" in valeurs
    assert "evil-c2.example.org" in valeurs
    assert "http://evil-c2.example.org/gate.php" in valeurs
    # L'adresse de l'agent est l'actif, pas un indicateur.
    assert "10.0.0.5" not in valeurs


def test_la_source_passe_avant_le_reste():
    doc = ingest.normaliser(WAZUH)
    assert doc["indicators"][0]["value"] == "185.220.101.5"
    assert doc["indicators"][0]["role"] == "src"


def test_une_adresse_interne_est_du_contexte_jamais_une_cible():
    a = wazuh(data__srcip="10.1.2.3")
    a["data"]["dstip"] = "192.168.0.9"
    doc = ingest.normaliser(a)
    assert "10.1.2.3" not in _valeurs(doc)
    assert "192.168.0.9" not in _valeurs(doc)
    contexte = {c["value"] for c in doc["internal_context"]}
    assert {"10.1.2.3", "192.168.0.9"} <= contexte


def test_les_plages_internes_de_l_organisation_sont_respectees(monkeypatch):
    monkeypatch.setenv("SOC_INTERNAL_NETWORKS", "185.220.101.0/24")
    doc = ingest.normaliser(WAZUH)
    assert "185.220.101.5" not in _valeurs(doc)
    assert any(c["value"] == "185.220.101.5" for c in doc["internal_context"])


def test_un_domaine_du_si_n_est_jamais_envoye(monkeypatch):
    monkeypatch.setenv("SOC_INTERNAL_DOMAINS", "corp.example")
    a = wazuh(data__srcip="45.9.148.7")
    a["data"]["http"] = {"hostname": "intranet.corp.example", "url": "/login"}
    doc = ingest.normaliser(a)
    assert "intranet.corp.example" not in _valeurs(doc)
    assert any(c["value"] == "intranet.corp.example" for c in doc["internal_context"])


@pytest.mark.parametrize("nom", ["fileserver", "host.local", "nas.lan"])
def test_les_noms_internes_courants_sont_ecartes(nom):
    c = ingest._Collecte()
    c.ajouter(nom, "dns")
    # Un nom sans point n'est meme pas un domaine valide ; les autres sont internes.
    assert all(i["internal"] for i in c.liste())


def test_une_alerte_produite_par_octupus_est_ecartee():
    with pytest.raises(ingest.AlerteIgnoree):
        ingest.normaliser(wazuh(rule__groups=["octupus", "octupus_escalate"]))
    boucle = wazuh()
    boucle["data"]["integration"] = "octupus"
    with pytest.raises(ingest.AlerteIgnoree):
        ingest.normaliser(boucle)


def test_les_empreintes_sysmon_sont_lues():
    a = wazuh()
    a["data"] = {"win": {"eventdata": {
        "hashes": "SHA256=" + "AB" * 32 + ",MD5=" + "cd" * 16}}}
    a["full_log"] = ""
    valeurs = _valeurs(ingest.normaliser(a))
    assert ("ab" * 32) in valeurs and ("cd" * 16) in valeurs


def test_syscheck_donne_les_empreintes_du_fichier():
    a = wazuh()
    a["full_log"] = ""
    a["data"] = {}
    a["syscheck"] = {"sha256_after": "0f" * 32, "md5_after": "1e" * 16,
                     "path": "/tmp/x"}
    assert ("0f" * 32) in _valeurs(ingest.normaliser(a))


def test_un_chemin_de_fichier_existant_n_est_pas_un_indicateur(tmp_path):
    """Un champ de journal est ecrit par l'attaquant : il ne doit pas pouvoir
    designer un fichier local a analyser."""
    secret = tmp_path / "notes.txt"
    secret.write_text("contenu prive")
    a = wazuh(data__srcip=str(secret))
    a["full_log"] = ""
    doc = ingest.normaliser(a)
    assert str(secret) not in _valeurs(doc)
    assert all(i["type"] != "file" for i in doc["indicators"])


def test_texte_libre_et_defang():
    doc = ingest.normaliser(
        "Callback vers hxxp://bad-actor.example.net/x et 45.9.148.9")
    valeurs = _valeurs(doc)
    assert any("bad-actor.example.net" in v for v in valeurs)
    assert "45.9.148.9" in valeurs
    assert doc["source"] == "api"


def test_format_generique_et_gravite_textuelle():
    doc = ingest.normaliser({
        "source": "Proofpoint", "alert_id": "pp-1", "title": "Phishing click",
        "severity": "high", "asset": "laptop-7",
        "indicators": ["45.9.148.9", {"value": "evil.example.net", "role": "dns"}],
    })
    assert doc["source"] == "proofpoint"
    assert doc["rule"]["level"] == 10
    assert doc["asset"]["name"] == "laptop-7"
    assert _valeurs(doc) == {"45.9.148.9", "evil.example.net"}


def test_gravite_sur_cent_ramenee_sur_quinze():
    doc = ingest.normaliser({"title": "x", "severity": 100,
                             "indicators": ["45.9.148.9"]})
    assert doc["rule"]["level"] == 15


def test_le_budget_d_indicateurs_borne_le_travail(monkeypatch):
    monkeypatch.setenv("SOC_MAX_IOCS_PER_ALERT", "5")
    doc = ingest.normaliser(
        {"title": "x", "indicators": [f"45.9.148.{i}" for i in range(1, 21)]})
    assert len(doc["indicators"]) == 5
    assert doc["indicators_dropped"] == 15


def test_une_alerte_vide_est_refusee():
    with pytest.raises(ValueError):
        ingest.normaliser({})
    with pytest.raises(ValueError):
        ingest.normaliser(42)


def test_le_niveau_tlp_demande_est_conserve():
    doc = ingest.normaliser(
        {"title": "x", "tlp": "AMBER", "indicators": ["45.9.148.9"]})
    assert doc["tlp"] == "TLP:AMBER"
    # illisible : le plus strict
    doc = ingest.normaliser(
        {"title": "x", "tlp": "pourpre", "indicators": ["45.9.148.9"]})
    assert doc["tlp"] == "TLP:RED"


def test_l_empreinte_d_alerte_ne_depend_pas_de_l_ordre():
    a = ingest.normaliser({"title": "x", "rule_id": "1",
                           "indicators": ["45.9.148.9", "45.9.148.8"]})
    b = ingest.normaliser({"title": "x", "rule_id": "1",
                           "indicators": ["45.9.148.8", "45.9.148.9"]})
    assert a["fingerprint"] == b["fingerprint"]


def test_le_brut_n_est_garde_que_sur_demande(monkeypatch):
    assert "raw" not in ingest.normaliser(WAZUH)
    monkeypatch.setenv("SOC_STORE_RAW", "true")
    assert "raw" in ingest.normaliser(WAZUH)
