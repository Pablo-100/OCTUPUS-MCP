"""Retour vers le SOC : ce qui part, vers ou, et ce qui ne part jamais."""
from __future__ import annotations

import json
import socket
import types

import pytest

from soc import sinks, triage
from soc.store import get_store
from tests.soc.conftest import WAZUH, wazuh

IP = "185.220.101.5"


async def enrichie(**kw):
    sortie = await triage.runtime.soumettre(kw.pop("payload", WAZUH), attendre=10)
    await sinks.vider()
    return get_store().get_alert(sortie["id"])


@pytest.fixture
def poste(monkeypatch):
    """Remplace le client HTTP : capture ce qui serait emis."""
    envoyes = []

    async def post(url, **kw):
        envoyes.append({"url": url, **kw})
        return types.SimpleNamespace(ok=True, status=200, error=None)

    monkeypatch.setattr(sinks.client, "post", post)
    return envoyes


async def test_aucun_canal_configure_aucune_ecriture(moteur, tmp_path):
    await enrichie()
    assert list(tmp_path.glob("*.json")) == []


async def test_ndjson_une_ligne_par_evenement(moteur, tmp_path, monkeypatch):
    chemin = tmp_path / "logs" / "octupus.json"
    monkeypatch.setenv("SOC_SINK_NDJSON", str(chemin))
    moteur.scores = {IP: 95.0}
    doc = await enrichie()
    await triage.rendre_verdict(doc["id"], "alice", "true_positive")
    await sinks.vider()
    lignes = [json.loads(l) for l in chemin.read_text(encoding="utf-8").splitlines()]
    assert [l["event"] for l in lignes] == ["enriched", "verdict"]
    e = lignes[0]
    assert e["integration"] == "octupus" and e["alert_id"] == doc["id"]
    assert e["decision"] == "escalate" and "T1071" in e["mitre"]
    assert any(i["value"] == IP and i["score"] == 95.0 for i in e["indicators"])
    assert lignes[1]["analyst_verdict"] == "true_positive"


async def test_un_evenement_au_dessus_du_plafond_ne_part_pas(moteur, tmp_path, monkeypatch):
    chemin = tmp_path / "octupus.json"
    monkeypatch.setenv("SOC_SINK_NDJSON", str(chemin))
    # plafond par defaut AMBER : une alerte RED reste dans la base locale
    doc = await enrichie(payload={**wazuh(), "tlp": "RED"})
    assert doc["tlp"] == "TLP:RED"
    assert not chemin.exists()


async def test_amber_part_par_defaut_red_jamais(moteur, tmp_path, monkeypatch):
    chemin = tmp_path / "octupus.json"
    monkeypatch.setenv("SOC_SINK_NDJSON", str(chemin))
    await enrichie(payload={**wazuh(), "tlp": "AMBER"})
    assert chemin.exists()
    monkeypatch.setenv("SOC_SINK_MAX_TLP", "GREEN")
    chemin.unlink()
    await enrichie(payload={**wazuh(id="zz"), "tlp": "AMBER",
                            "rule": {**WAZUH["rule"], "id": "1"}})
    assert not chemin.exists()


def test_cef_echappe_ce_qui_casserait_le_format():
    cef = sinks.vers_cef({
        "event": "enriched", "title": "a|b\\c", "priority": 84.2,
        "alert_id": "id=1", "decision": "escalate", "tlp": "TLP:GREEN",
        "mitre": ["T1071"], "asset": {"name": "web01"}, "status": "triaged",
        "indicators": [{"value": "x=y", "score": 91}]})
    assert cef.startswith("CEF:0|OCTUPUS|MCP|1.0|enriched|a\\|b\\\\c|8|")
    assert "externalId=id\\=1" in cef and "cs4=x\\=y" in cef
    assert "cn1=84" in cef and "dvchost=web01" in cef


async def test_syslog_udp_recoit_du_cef(moteur, monkeypatch):
    ecoute = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ecoute.bind(("127.0.0.1", 0))
    ecoute.settimeout(3)
    monkeypatch.setenv("SOC_SINK_SYSLOG", f"127.0.0.1:{ecoute.getsockname()[1]}")
    moteur.scores = {IP: 95.0}
    try:
        await enrichie()
        donnees, _ = ecoute.recvfrom(9000)
    finally:
        ecoute.close()
    texte = donnees.decode()
    assert texte.startswith("<134>") and "octupus: CEF:0|OCTUPUS|MCP|1.0|enriched|" in texte


def test_cible_syslog():
    import os
    os.environ["SOC_SINK_SYSLOG"] = "siem.example.net:6514/tcp"
    try:
        assert sinks._cible_syslog() == ("siem.example.net", 6514, "tcp")
        os.environ["SOC_SINK_SYSLOG"] = "siem.example.net"
        assert sinks._cible_syslog() == ("siem.example.net", 514, "udp")
    finally:
        del os.environ["SOC_SINK_SYSLOG"]


async def test_le_webhook_est_signe_sur_les_octets_exacts(moteur, poste, monkeypatch):
    monkeypatch.setenv("SOC_SINK_WEBHOOK", "https://soar.example.net/hook")
    monkeypatch.setenv("SOC_SINK_WEBHOOK_SECRET", "secret-partage")
    await enrichie()
    assert len(poste) == 1
    req = poste[0]
    assert req["url"] == "https://soar.example.net/hook"
    attendu = sinks.signer(req["data"], "secret-partage")
    assert req["headers"]["X-Octupus-Signature"] == attendu
    assert json.loads(req["data"])["event"] == "enriched"
    # Canal de l'exploitant : adresse privee admise, mais la garde reste active.
    assert req["trusted_endpoint"] is True and req["gate"] is not None


async def test_sans_secret_pas_de_signature(moteur, poste, monkeypatch):
    monkeypatch.setenv("SOC_SINK_WEBHOOK", "https://soar.example.net/hook")
    await enrichie()
    assert "X-Octupus-Signature" not in poste[0]["headers"]


def test_la_signature_change_avec_le_corps():
    assert sinks.signer(b"a", "k") != sinks.signer(b"b", "k")
    assert sinks.signer(b"a", "k") != sinks.signer(b"a", "autre")


async def test_une_panne_de_canal_ne_casse_ni_le_triage_ni_les_autres(moteur, monkeypatch, tmp_path):
    chemin = tmp_path / "octupus.json"
    monkeypatch.setenv("SOC_SINK_NDJSON", str(chemin))
    monkeypatch.setenv("SOC_SINK_WEBHOOK", "https://soar.example.net/hook")

    async def explose(url, **kw):
        raise RuntimeError("SOAR injoignable")

    monkeypatch.setattr(sinks.client, "post", explose)
    doc = await enrichie()
    assert doc["status"] == "triaged"
    assert chemin.exists()           # l'autre canal a bien recu l'evenement


async def test_thehive_recoit_une_alerte_avec_ses_observables(moteur, poste, monkeypatch):
    monkeypatch.setenv("SOC_THEHIVE_URL", "https://thehive.example.net/")
    monkeypatch.setenv("SOC_THEHIVE_KEY", "cle-thehive")
    moteur.scores = {IP: 95.0}
    doc = await enrichie()
    assert len(poste) == 1
    req = poste[0]
    assert req["url"] == "https://thehive.example.net/api/v1/alert"
    assert req["headers"]["Authorization"] == "Bearer cle-thehive"
    corps = json.loads(req["data"])
    assert corps["sourceRef"] == doc["id"] and corps["severity"] == 4
    assert corps["title"].startswith("[ESCALATE]")
    ip = next(o for o in corps["observables"] if o["data"] == IP)
    assert ip["dataType"] == "ip" and ip["ioc"] is True
    assert "mitre:T1071" in corps["tags"]
    assert "Priority" in corps["description"]


async def test_thehive_ignore_le_bruit(moteur, poste, monkeypatch):
    monkeypatch.setenv("SOC_THEHIVE_URL", "https://thehive.example.net")
    monkeypatch.setenv("SOC_THEHIVE_KEY", "k")
    moteur.confiance = 0.9
    await enrichie(payload=wazuh(rule__level=3))
    assert poste == []


async def test_thehive_alerte_deja_connue_n_est_pas_une_erreur(moteur, monkeypatch):
    monkeypatch.setenv("SOC_THEHIVE_URL", "https://thehive.example.net")
    monkeypatch.setenv("SOC_THEHIVE_KEY", "k")

    async def doublon(url, **kw):
        return types.SimpleNamespace(ok=False, status=409, error="HTTP 409")

    monkeypatch.setattr(sinks.client, "post", doublon)
    moteur.scores = {IP: 95.0}
    await enrichie()                      # ne leve pas


async def test_blocage_approuve_notifie_le_repondeur(moteur, poste, monkeypatch):
    monkeypatch.setenv("SOC_RESPONDER_WEBHOOK", "https://fw-automation.example.net/block")
    moteur.scores = {IP: 95.0}
    doc = await enrichie()
    action = get_store().list_actions(alert_id=doc["id"])[0]
    res = await triage.decider_action(action["id"], "alice", True)
    assert res["status"] == "executed"
    envoi = [p for p in poste if p["url"].endswith("/block")][0]
    corps = json.loads(envoi["data"])
    assert corps["action"] == "block_ip" and corps["target"] == IP
    assert corps["approved_by"] == "alice"


async def test_blocage_en_echec_si_le_repondeur_refuse(moteur, monkeypatch):
    monkeypatch.setenv("SOC_RESPONDER_WEBHOOK", "https://fw-automation.example.net/block")

    async def refuse(url, **kw):
        return types.SimpleNamespace(ok=False, status=500, error="HTTP 500")

    monkeypatch.setattr(sinks.client, "post", refuse)
    moteur.scores = {IP: 95.0}
    doc = await enrichie()
    action = get_store().list_actions(alert_id=doc["id"])[0]
    res = await triage.decider_action(action["id"], "alice", True)
    assert res["status"] == "failed"
