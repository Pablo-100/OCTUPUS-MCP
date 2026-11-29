"""API SOC, via l'application reelle (client de test aiohttp, aucun reseau)."""
from __future__ import annotations

import pytest
from aiohttp.test_utils import TestClient, TestServer

from dashboard import app as dashboard
from soc.store import get_store
from tests.soc.conftest import WAZUH, wazuh

IP = "185.220.101.5"
JETON = "t" * 32
HOSTILE = {"Host": "pirate.example.net", "Origin": "http://pirate.example.net"}


@pytest.fixture
async def client():
    async with TestClient(TestServer(dashboard.build_app())) as cli:
        yield cli


async def deposer(client, alerte=None, **entetes):
    r = await client.post("/api/v1/alerts?wait=10", json=alerte or WAZUH,
                          headers=entetes)
    return r, await r.json()


# -- depot ---------------------------------------------------------------------
async def test_depot_attendu_rend_l_alerte_enrichie(client, moteur):
    moteur.scores = {IP: 95.0}
    r, corps = await deposer(client)
    assert r.status == 202
    assert corps["status"] == "triaged"
    assert corps["alert"]["decision"] == "escalate"
    assert corps["alert"]["actions"][0]["kind"] == "block_ip"


async def test_depot_sans_attente_est_asynchrone(client, moteur):
    r = await client.post("/api/v1/alerts", json=WAZUH)
    corps = await r.json()
    assert r.status == 202 and corps["id"]
    for _ in range(50):
        d = await (await client.get(f"/api/v1/alerts/{corps['id']}")).json()
        if d["status"] == "triaged":
            break
        import asyncio
        await asyncio.sleep(0.05)
    assert d["status"] == "triaged"


async def test_rejeu_fusion_et_ignore_ont_des_codes_distincts(client, moteur):
    r1, a = await deposer(client)
    r2, b = await deposer(client)
    assert (r1.status, r2.status) == (202, 200) and b["duplicate"] and b["id"] == a["id"]
    r3, c = await deposer(client, wazuh(id="autre"))
    assert r3.status == 200 and c["merged"]
    r4, d = await deposer(client, wazuh(rule__groups=["octupus"]))
    assert r4.status == 200 and d["ignored"]


async def test_depot_par_lot(client, moteur):
    lot = {"alerts": [wazuh(id=f"id{i}", rule__id=str(i), data__srcip=f"45.9.148.{i}")
                      for i in range(1, 4)] + [{}]}
    r = await client.post("/api/v1/alerts", json=lot)
    corps = await r.json()
    assert r.status == 202 and len(corps["results"]) == 4
    assert corps["results"][3]["error"] == "invalid_alert"


async def test_depot_invalide(client):
    r = await client.post("/api/v1/alerts", data="pas du json",
                          headers={"Content-Type": "application/json"})
    assert r.status == 400 and (await r.json())["error"] == "invalid_json"
    r = await client.post("/api/v1/alerts", json={})
    assert r.status == 400 and (await r.json())["error"] == "invalid_alert"


async def test_texte_colle(client, moteur):
    r, corps = await deposer(client, {"text": f"{IP} a contacte evil-c2.example.org",
                                      "source": "manual", "title": "Depot manuel"})
    assert r.status == 202
    valeurs = {e["value"] for e in corps["alert"]["enrichment"]}
    assert {IP, "evil-c2.example.org"} <= valeurs


# -- file ----------------------------------------------------------------------
async def test_la_file_est_triee_et_comptee(client, moteur):
    moteur.scores = {IP: 95.0, "45.9.148.7": 5.0}
    await deposer(client)
    await deposer(client, {"title": "Calme", "severity": 2,
                           "indicators": ["45.9.148.7"], "alert_id": "c1"})
    corps = await (await client.get("/api/v1/queue?view=all")).json()
    assert corps["count"] == 2
    assert corps["items"][0]["priority"] >= corps["items"][1]["priority"]
    assert corps["items"][0]["worst"]["value"] == IP
    assert corps["items"][0]["pending_actions"] == 1
    assert corps["counts"]["open"] >= 1


async def test_vues_et_parametres_invalides(client, moteur):
    assert (await client.get("/api/v1/queue?view=nimporte")).status == 400
    assert (await client.get("/api/v1/queue?limit=abc")).status == 400
    assert (await client.get("/api/v1/alerts/inconnue")).status == 404


async def test_le_bruit_a_sa_propre_vue(client, moteur):
    moteur.confiance = 0.9
    await deposer(client, wazuh(rule__level=3))
    assert (await (await client.get("/api/v1/queue?view=open")).json())["count"] == 0
    bruit = await (await client.get("/api/v1/queue?view=noise")).json()
    assert bruit["count"] == 1 and bruit["items"][0]["decision"] == "likely_false_positive"


# -- gestes ----------------------------------------------------------------------
async def test_parcours_complet_de_l_analyste(client, moteur):
    moteur.scores = {IP: 95.0}
    _, a = await deposer(client)
    ident = a["id"]
    h = {"X-Analyst": "alice"}

    r = await client.post(f"/api/v1/alerts/{ident}/claim", json={}, headers=h)
    assert (await r.json())["owner"] == "local:alice"
    r = await client.post(f"/api/v1/alerts/{ident}/claim", json={},
                          headers={"X-Analyst": "bob"})
    assert r.status == 409

    r = await client.post(f"/api/v1/alerts/{ident}/notes", json={"text": "vu"}, headers=h)
    assert (await r.json())["notes"][0]["text"] == "vu"

    action = (await (await client.get("/api/v1/actions?status=proposed")).json())["items"][0]
    r = await client.post(f"/api/v1/actions/{action['id']}/approve", json={}, headers=h)
    assert (await r.json())["status"] == "executed"

    r = await client.post(f"/api/v1/alerts/{ident}/verdict",
                          json={"verdict": "true_positive", "list": "watch",
                                "note": "C2 confirme"}, headers=h)
    corps = await r.json()
    assert corps["alert"]["status"] == "closed"
    watch = await (await client.get("/api/v1/lists/watch")).json()
    assert IP in [i["value"] for i in watch["items"]]

    r = await client.post(f"/api/v1/alerts/{ident}/verdict", json={"verdict": "nimporte"})
    assert r.status == 400


async def test_tlp_se_releve_pas_ne_se_baisse(client, moteur):
    _, a = await deposer(client)
    r = await client.post(f"/api/v1/alerts/{a['id']}/tlp", json={"tlp": "RED"})
    assert (await r.json())["tlp"] == "TLP:RED"
    r = await client.post(f"/api/v1/alerts/{a['id']}/tlp", json={"tlp": "CLEAR"})
    assert r.status == 409
    r = await client.post(f"/api/v1/alerts/{a['id']}/tlp", json={"tlp": "violet"})
    assert r.status == 400


async def test_action_inconnue(client):
    r = await client.post("/api/v1/actions/zzz/approve", json={})
    assert r.status == 404


# -- note de ticket et releve --------------------------------------------------------
async def test_note_de_ticket_dans_les_deux_langues(client, moteur):
    moteur.scores = {IP: 95.0}
    _, a = await deposer(client)
    en = await (await client.get(f"/api/v1/alerts/{a['id']}/note?lang=en")).text()
    fr = await (await client.get(f"/api/v1/alerts/{a['id']}/note?lang=fr")).text()
    assert "suggested next step" in en.lower()
    assert "etape suivante suggeree" in fr.lower()
    assert IP in en and "ESCALATE" in en and "ESCALADER" in fr
    assert "deterministic function" in en
    md = await (await client.get(f"/api/v1/alerts/{a['id']}/note?format=markdown")).text()
    assert md.startswith("## [OCTUPUS triage]")
    j = await (await client.get(f"/api/v1/alerts/{a['id']}/note?format=json&lang=fr")).json()
    assert j["lang"] == "fr"


async def test_releve_de_poste(client, moteur):
    moteur.scores = {IP: 95.0}
    await deposer(client)
    r = await (await client.get("/api/v1/handoff?hours=12")).json()
    assert r["received"] == 1 and r["by_decision"]["escalate"] == 1
    assert r["unowned_escalations"] and r["actions"]["pending_approval"] == 1
    assert r["estimated_minutes_saved"] > 0 and "estimate" in r["estimate_note"].lower()
    texte = await (await client.get("/api/v1/handoff?format=text&lang=fr")).text()
    assert "Releve de poste" in texte
    assert "escalades sans proprietaire" in texte.lower()
    assert "Estimation" in texte
    assert (await client.get("/api/v1/handoff?hours=abc")).status == 400


async def test_stats_et_sante(client, moteur):
    await deposer(client)
    s = await (await client.get("/api/v1/stats")).json()
    assert s["last_24h"]["received"] == 1 and s["audit"]
    h = await (await client.get("/api/v1/health")).json()
    assert h["ok"] and h["sinks"]["ndjson"] is False
    assert "token" not in str(h).lower() or h["auth"]["tokens_configured"] == 0


# -- listes ------------------------------------------------------------------------------
async def test_listes_de_l_organisation(client, moteur):
    r = await client.post("/api/v1/lists/allow", json={"value": "45.9.148.50",
                                                         "reason": "scanner interne"})
    assert r.status == 201
    items = (await (await client.get("/api/v1/lists/allow")).json())["items"]
    assert items[0]["value"] == "45.9.148.50" and items[0]["reason"] == "scanner interne"
    # Meme regle que toute requete a effet : le type de contenu est declare.
    json_ = {"Content-Type": "application/json"}
    assert (await client.delete("/api/v1/lists/allow?value=45.9.148.50")).status == 415
    r = await client.delete("/api/v1/lists/allow?value=45.9.148.50", headers=json_)
    assert r.status == 200
    assert (await (await client.get("/api/v1/lists/allow")).json())["items"] == []
    r = await client.delete("/api/v1/lists/allow?value=45.9.148.50", headers=json_)
    assert r.status == 404


@pytest.mark.parametrize("valeur", ["10.0.0.1", "pas un indicateur", "", "intranet"])
async def test_on_n_inscrit_pas_un_indicateur_interne_ou_illisible(client, valeur):
    r = await client.post("/api/v1/lists/allow", json={"value": valeur})
    assert r.status == 400


async def test_liste_inconnue(client):
    assert (await client.get("/api/v1/lists/grise")).status == 404


# -- enrichissement sans alerte ------------------------------------------------------------
async def test_enrichir_sans_alerte(client, moteur):
    moteur.scores = {IP: 90.0}
    r = await client.post("/api/v1/enrich", json={
        "indicators": [IP, "10.0.0.5", "n'importe quoi"], "tlp": "AMBER"})
    res = (await r.json())["results"]
    assert res[0]["score"] == 90.0 and res[0]["tlp"] == "TLP:AMBER"
    assert res[1]["error"] == "internal_indicator_not_enriched"
    assert res[2]["error"] == "invalid_indicator"
    assert [a["value"] for a in moteur.appels] == [IP]
    assert (await client.post("/api/v1/enrich", json={"indicators": []})).status == 400
    assert (await client.post("/api/v1/enrich",
                              json={"indicators": ["a"] * 21})).status == 400


# -- securite ----------------------------------------------------------------------------------
async def test_hote_hostile_refuse_sur_toute_l_api(client):
    for chemin in ("/api/v1/queue", "/api/v1/health", "/api/v1/handoff",
                   "/api/v1/stats", "/api/v1/lists/allow"):
        assert (await client.get(chemin, headers=HOSTILE)).status == 403, chemin


async def test_csrf_text_plain_refuse_sur_l_api_soc(client):
    r = await client.post("/api/v1/alerts", data="{}", headers={
        "Content-Type": "text/plain"})
    assert r.status == 415
    r = await client.post("/api/v1/lists/allow", data="{}", headers={
        "Content-Type": "text/plain", "Origin": "http://pirate.example.net"})
    assert r.status == 403


async def test_hote_distant_exige_un_jeton(client, monkeypatch):
    monkeypatch.setenv("SOC_ALLOWED_HOSTS", "octupus.soc.example")
    monkeypatch.setenv("SOC_API_TOKENS", f"wazuh:{JETON},alice:{'a' * 32}")
    distant = {"Host": "octupus.soc.example"}
    r = await client.get("/api/v1/queue", headers=distant)
    assert r.status == 401
    r = await client.get("/api/v1/queue", headers={**distant, "Authorization": "Bearer faux"})
    assert r.status == 401
    r = await client.get("/api/v1/queue",
                         headers={**distant, "Authorization": f"Bearer {JETON}"})
    assert r.status == 200
    r = await client.get("/api/v1/queue", headers={**distant, "X-Octupus-Token": JETON})
    assert r.status == 200
    # L'interface elle-meme se charge sans jeton ; aucune donnee n'y figure.
    assert (await client.get("/", headers=distant)).status == 200
    assert (await client.get("/static/triage.js", headers=distant)).status == 200
    # Un nom non declare reste refuse, jeton ou pas.
    r = await client.get("/api/v1/queue", headers={
        "Host": "autre.example", "Authorization": f"Bearer {JETON}"})
    assert r.status == 403


async def test_l_acteur_est_celui_du_jeton(client, moteur, monkeypatch):
    monkeypatch.setenv("SOC_API_TOKENS", f"wazuh:{JETON},alice:{'a' * 32}")
    r, a = await deposer(client, authorization=f"Bearer {JETON}")
    assert r.status == 202
    r = await client.post(f"/api/v1/alerts/{a['id']}/claim", json={},
                          headers={"Authorization": f"Bearer {'a' * 32}",
                                   "X-Analyst": "usurpateur"})
    assert (await r.json())["owner"] == "alice"
    audit = get_store().audit_tail(10)
    assert {"wazuh", "alice"} <= {l["actor"] for l in audit}


async def test_sans_jeton_sur_le_bouclage_acteur_local(client, moteur):
    _, a = await deposer(client)
    r = await client.post(f"/api/v1/alerts/{a['id']}/claim", json={})
    assert (await r.json())["owner"] == "local"


async def test_un_jeton_faux_sur_le_bouclage_n_ouvre_pas_plus(client, monkeypatch):
    monkeypatch.setenv("SOC_API_TOKEN", JETON)
    r = await client.get("/api/v1/queue", headers={"Authorization": "Bearer faux"})
    assert r.status == 200            # bouclage : meme regle que le reste du tableau de bord
    r = await client.get("/api/v1/queue", headers={"Authorization": f"Bearer {JETON}"})
    assert r.status == 200


async def test_l_interface_declare_la_vue_triage(client):
    page = await (await client.get("/")).text()
    assert 'id="vue-triage"' in page and "/static/triage.js" in page
    assert 'data-vue="triage"' in page


def test_les_cles_i18n_de_la_vue_existent_dans_les_deux_langues():
    import re
    from pathlib import Path
    racine = Path(dashboard.__file__).parent / "static"
    js = (racine / "triage.js").read_text(encoding="utf-8")
    html = (racine / "index.html").read_text(encoding="utf-8")
    i18n = (racine / "i18n.js").read_text(encoding="utf-8")
    en, fr = i18n.split("    fr: {")
    utilisees = {k for k in re.findall(r'T\("(tr\.[\w.]+)"', js)
                 if not k.endswith(".")}      # cles composees : listees plus bas
    utilisees |= set(re.findall(r'data-i18n(?:-ph)?="(tr\.[\w.]+)"', html))
    # les cles composees (tr.d.<decision>, tr.v.<verdict>, ...) sont verifiees ici
    for d in ("escalate", "investigate", "review", "likely_false_positive"):
        utilisees.add(f"tr.d.{d}")
    for v in ("true_positive", "false_positive", "benign", "needs_info", "confirmed"):
        utilisees.add(f"tr.v.{v}")
    for s_ in ("proposed", "executed", "rejected", "failed"):
        utilisees.add(f"tr.s.{s_}")
    for k in ("block_ip", "block_domain", "block_url"):
        utilisees.add(f"tr.a.{k}")
    utilisees |= {f"tr.empty.{v}" for v in ("open", "noise", "closed")}
    manquantes = [k for k in sorted(utilisees)
                  if f'"{k}"' not in en or f'"{k}"' not in fr]
    assert not manquantes, manquantes
