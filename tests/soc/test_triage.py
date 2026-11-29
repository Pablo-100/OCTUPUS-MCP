"""Triage : de l'alerte brute a la decision, et ce que l'analyste lui apprend."""
from __future__ import annotations

import asyncio
import sqlite3

import pytest

from config import SourceLevel
from soc import settings, sinks, triage
from soc.store import get_store
from soc.triage import GesteRefuse, runtime
from tests.soc.conftest import WAZUH, wazuh

IP = "185.220.101.5"


async def deposer(payload=None, **kw):
    sortie = await runtime.soumettre(payload or WAZUH, attendre=10, **kw)
    return sortie, get_store().get_alert(sortie["id"]) if "id" in sortie else None


async def test_une_alerte_est_enrichie_classee_et_expliquee(moteur):
    moteur.scores = {IP: 95.0}
    sortie, doc = await deposer()
    assert sortie["status"] == "triaged"
    assert doc["decision"] == "escalate"
    assert doc["priority"] >= 75
    pire = max(doc["enrichment"], key=lambda e: e["score"])
    assert pire["value"] == IP and pire["score"] == 95.0
    assert pire["evidence"] and pire["mitre"] == ["T1071"]
    assert {r["code"] for r in doc["reasons"]} >= {"ioc_score", "formula"}


async def test_un_c2_liste_par_une_source_curee_escalade(moteur):
    moteur.scores = {IP: 76.0}
    moteur.confiance = 0.3
    moteur.autoritaires = {IP}
    _, doc = await deposer()
    assert doc["decision"] == "escalate"
    assert next(e for e in doc["enrichment"] if e["value"] == IP)["authoritative"]
    # ... et le blocage est propose, malgre un score < 80 et une confiance < 50 %.
    actions = get_store().list_actions(alert_id=doc["id"])
    assert [(x["kind"], x["target"]) for x in actions] == [("block_ip", IP)]


async def test_les_preuves_negatives_ne_masquent_pas_les_constats(moteur):
    moteur.scores = {IP: 90.0}
    _, doc = await deposer()
    ip = next(e for e in doc["enrichment"] if e["value"] == IP)
    assert ip["evidence"] and all("dit 0" not in p for p in ip["evidence"])


async def test_une_alerte_rejouee_n_est_pas_doublee(moteur):
    premiere, _ = await deposer()
    seconde, _ = await deposer()
    assert seconde["duplicate"] is True and seconde["id"] == premiere["id"]
    assert len(get_store().list_alerts()) == 1


async def test_une_alerte_identique_est_fusionnee_pas_empilee(moteur):
    moteur.scores = {IP: 90.0}
    premiere, avant = await deposer()
    seconde, _ = await deposer(wazuh(id="1730887999.9"))
    assert seconde["merged"] is True and seconde["id"] == premiere["id"]
    apres = get_store().get_alert(premiere["id"])
    assert apres["occurrences"] == 2
    assert apres["priority"] > avant["priority"]          # la recurrence pese
    assert len(get_store().list_alerts()) == 1


async def test_un_indicateur_n_est_pas_reinterroge_dans_la_fenetre(moteur):
    moteur.scores = {IP: 90.0}
    await deposer()
    n = len(moteur.appels)
    # autre regle -> autre alerte, meme indicateur
    await deposer(wazuh(id="2", rule__id="99999"))
    reinterroges = [a for a in moteur.appels[n:] if a["value"] == IP]
    assert reinterroges == []


async def test_le_tlp_de_la_politique_arrive_au_moteur(moteur, monkeypatch):
    monkeypatch.setenv("SOC_SENSITIVE_RULE_GROUPS", "attack")
    await deposer()
    assert {a["tlp"] for a in moteur.appels} == {"TLP:AMBER"}
    assert get_store().list_alerts()[0]["tlp"] == "TLP:AMBER"


async def test_une_alerte_amber_est_chiffree_en_base(moteur, monkeypatch):
    monkeypatch.setenv("SOC_SENSITIVE_RULE_GROUPS", "attack")
    await deposer()
    with sqlite3.connect(str(settings.db_path())) as c:
        doc = c.execute("SELECT doc FROM alerts").fetchone()[0]
        iocs = " ".join(r[0] for r in c.execute("SELECT doc FROM iocs"))
    assert IP not in doc and "web01" not in doc and IP not in iocs


async def test_une_alerte_sans_indicateur_externe_n_interroge_personne(moteur):
    a = wazuh(data__srcip="10.1.2.3")
    a["full_log"] = "connexion interne"
    _, doc = await deposer(a)
    assert moteur.appels == []
    assert doc["status"] == "triaged"
    assert any(r["code"] == "no_external" for r in doc["reasons"])


async def test_la_liste_blanche_epargne_la_requete_et_l_alerte(moteur):
    moteur.scores = {IP: 95.0}
    get_store().set_listing(IP, "ip", "TLP:GREEN", "allow", "alice")
    _, doc = await deposer()
    assert all(a["value"] != IP for a in moteur.appels)
    ip = next(e for e in doc["enrichment"] if e["value"] == IP)
    assert ip["allowlisted"] is True and ip["score"] == 0.0


async def test_le_bruit_est_ecarte_de_la_file_principale(moteur):
    moteur.scores = {}
    moteur.confiance = 0.9
    _, doc = await deposer(wazuh(rule__level=3))
    assert doc["status"] == "suppressed"
    assert doc["decision"] == "likely_false_positive"
    assert get_store().list_alerts(statuses=("triaged", "in_progress")) == []
    assert len(get_store().list_alerts(statuses=("suppressed",))) == 1


async def test_une_panne_de_sources_n_ecarte_jamais_une_alerte(moteur):
    moteur.degrade = True
    _, doc = await deposer(wazuh(rule__level=3))
    assert doc["status"] == "triaged"


async def test_un_faux_positif_instruit_la_file(moteur):
    moteur.scores = {IP: 90.0}
    _, avant = await deposer()
    await triage.rendre_verdict(avant["id"], "alice", "false_positive",
                                note="scanner de l'equipe")
    _, apres = await deposer(wazuh(id="2", rule__id="99999"))
    ip = next(e for e in apres["enrichment"] if e["value"] == IP)
    assert ip["verdict"] == "false_positive"
    assert apres["priority"] < avant["priority"] - 20
    assert apres["decision"] != "escalate"


async def test_un_verdict_reclasse_les_autres_alertes_ouvertes(moteur):
    moteur.scores = {IP: 90.0}
    _, a = await deposer()
    _, b = await deposer(wazuh(id="2", rule__id="99999"))
    assert b["decision"] == "escalate"
    sortie = await triage.rendre_verdict(a["id"], "alice", "false_positive")
    assert sortie["reprioritized"] == 1
    b2 = get_store().get_alert(b["id"])
    assert b2["priority"] < b["priority"] - 20 and b2["decision"] != "escalate"
    assert any(e["type"] == "reprioritized" for e in b2["events"])


async def test_un_vrai_positif_instruit_dans_l_autre_sens(moteur):
    moteur.scores = {IP: 30.0}
    _, a = await deposer()
    await triage.rendre_verdict(a["id"], "alice", "true_positive", liste="watch")
    _, b = await deposer(wazuh(id="2", rule__id="99999", rule__level=3))
    assert b["decision"] == "escalate"
    ip = next(e for e in b["enrichment"] if e["value"] == IP)
    assert ip["watch"] is True and ip["verdict"] == "confirmed"


async def test_les_verdicts(moteur):
    _, a = await deposer()
    sortie = await triage.rendre_verdict(a["id"], "alice", "needs_info")
    assert sortie["alert"]["status"] == "in_progress"
    sortie = await triage.rendre_verdict(a["id"], "alice", "benign", note="ok")
    assert sortie["alert"]["status"] == "closed"
    assert sortie["alert"]["closed_by"] == "alice"
    with pytest.raises(GesteRefuse):
        await triage.rendre_verdict(a["id"], "alice", "au-hasard")
    with pytest.raises(GesteRefuse):
        await triage.rendre_verdict("inconnue", "alice", "benign")


async def test_prise_en_charge(moteur):
    _, a = await deposer()
    doc = triage.prendre_en_charge(a["id"], "alice")
    assert doc["owner"] == "alice" and doc["status"] == "in_progress"
    with pytest.raises(GesteRefuse, match="already_owned"):
        triage.prendre_en_charge(a["id"], "bob")


async def test_le_tlp_se_releve_mais_ne_se_baisse_pas(moteur):
    _, a = await deposer()
    assert triage.reclasser(a["id"], "alice", "RED")["tlp"] == "TLP:RED"
    with pytest.raises(GesteRefuse, match="tlp_downgrade_refused"):
        triage.reclasser(a["id"], "alice", "GREEN")
    # Et la ligne est desormais chiffree.
    with sqlite3.connect(str(settings.db_path())) as c:
        assert "web01" not in c.execute("SELECT doc FROM alerts").fetchone()[0]


async def test_notes(moteur):
    _, a = await deposer()
    doc = triage.ajouter_note(a["id"], "alice", "  vu avec  l'equipe reseau ")
    assert doc["notes"][0]["text"] == "vu avec l'equipe reseau"
    with pytest.raises(GesteRefuse):
        triage.ajouter_note(a["id"], "alice", "   ")


# -- reponse ----------------------------------------------------------------
async def test_un_blocage_est_propose_jamais_execute(moteur, tmp_path):
    moteur.scores = {IP: 95.0}
    _, doc = await deposer()
    actions = get_store().list_actions(alert_id=doc["id"])
    assert [(a["kind"], a["target"], a["status"]) for a in actions] == [
        ("block_ip", IP, "proposed")]
    assert not settings.blocklist_path().exists()


async def test_approuver_execute_et_laisse_une_trace(moteur):
    moteur.scores = {IP: 95.0}
    _, doc = await deposer()
    action = get_store().list_actions(alert_id=doc["id"])[0]
    resultat = await triage.decider_action(action["id"], "alice", True)
    assert resultat["status"] == "executed" and resultat["decided_by"] == "alice"
    assert settings.blocklist_path().read_text().split() == [IP]
    assert any(l["action"] == "action.approve" and l["actor"] == "alice"
               for l in get_store().audit_tail())
    with pytest.raises(GesteRefuse, match="already_executed"):
        await triage.decider_action(action["id"], "alice", True)


async def test_refuser_n_ecrit_rien(moteur):
    moteur.scores = {IP: 95.0}
    _, doc = await deposer()
    action = get_store().list_actions(alert_id=doc["id"])[0]
    assert (await triage.decider_action(action["id"], "alice", False))["status"] == "rejected"
    assert not settings.blocklist_path().exists()


async def test_une_proposition_n_est_pas_dupliquee(moteur):
    moteur.scores = {IP: 95.0}
    _, doc = await deposer()
    triage._proposer(get_store().get_alert(doc["id"]))
    assert len(get_store().list_actions(alert_id=doc["id"])) == 1


async def test_l_execution_reverifie_la_cible():
    for cible in ("10.0.0.5", "8.8.8.8"):
        r = await sinks.executer_action({"kind": "block_ip", "target": cible,
                                         "alert_id": "x"}, "alice")
        assert r["ok"] is False
    assert not settings.blocklist_path().exists()


# -- re-evaluation ------------------------------------------------------------
async def test_une_adresse_propre_hier_listee_aujourd_hui_remonte(moteur):
    moteur.scores = {IP: 10.0}
    moteur.confiance = 0.9
    _, avant = await deposer(wazuh(rule__level=6))
    assert avant["decision"] != "escalate"
    moteur.scores = {IP: 92.0}
    n = len(moteur.appels)
    assert await runtime.reevaluer() == 1
    apres = get_store().get_alert(avant["id"])
    assert apres["priority"] > avant["priority"] and apres["decision"] == "escalate"
    assert apres["rescored"][0]["before"] == 10.0 and apres["rescored"][0]["after"] == 92.0
    # Gratuit et sans divulgation : seuls les feeds locaux sont relus.
    assert {a["max_level"] for a in moteur.appels[n:]} == {SourceLevel.LOCAL_FEED}
    assert get_store().list_actions(alert_id=avant["id"])      # blocage propose


async def test_la_reevaluation_ne_touche_pas_ce_qui_n_a_pas_change(moteur):
    moteur.scores = {IP: 10.0}
    await deposer()
    assert await runtime.reevaluer() == 0


# -- reprise ------------------------------------------------------------------
async def test_une_alerte_restee_en_cours_est_reprise_au_demarrage(moteur):
    from soc import ingest
    doc = ingest.normaliser(WAZUH)
    doc["tlp"] = "TLP:GREEN"
    ident = get_store().create_alert(doc)
    await runtime.demarrer()
    for _ in range(100):
        if get_store().get_alert(ident)["status"] != "new":
            break
        await asyncio.sleep(0.05)
    assert get_store().get_alert(ident)["status"] == "triaged"


async def test_une_alerte_ignoree_ne_laisse_rien(moteur):
    sortie = await runtime.soumettre(wazuh(rule__groups=["octupus"]))
    assert sortie["ignored"] is True
    assert get_store().list_alerts() == []
