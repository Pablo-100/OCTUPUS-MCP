"""Tableau de bord : « ecoute sur 127.0.0.1 » ne protege pas d'une page web.

Le navigateur de l'analyste est SUR la machine. Une page hostile peut donc :

  * rebinder son nom de domaine sur 127.0.0.1 et lire les reponses (DNS
    rebinding) ;
  * envoyer une requete « simple » — corps JSON declare text/plain, donc sans
    demande de permission du navigateur — pour declencher une action (CSRF).

Constat d'origine, rejoue ici : avec un Host et un Origin hostiles, le
tableau de bord repondait 200 a /api/status, acceptait un POST text/plain,
et POST /api/report ecrasait un document existant par un PDF.

Les requetes sont emises contre l'application reelle, via le client de test
d'aiohttp : aucune connexion reseau.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

import config
import server as mcp_server
from dashboard import app as dashboard

STATIQUE = Path(dashboard.__file__).resolve().parent / "static"
HOSTILE = {"Host": "pirate.example.net:8420",
           "Origin": "http://pirate.example.net:8420"}


@pytest.fixture
async def client():
    async with TestClient(TestServer(dashboard.build_app())) as cli:
        yield cli


# =====================================================================
# 1. DNS rebinding : le nom sous lequel on nous joint
# =====================================================================
@pytest.mark.parametrize("hote", ["127.0.0.1:8420", "localhost:8420",
                                  "LOCALHOST", "[::1]:8420", "127.0.0.1"])
async def test_les_noms_locaux_sont_acceptes(client, hote):
    r = await client.get("/api/status", headers={"Host": hote})
    assert r.status == 200


@pytest.mark.parametrize("hote", [
    "pirate.example.net:8420", "127.0.0.1.pirate.example.net",
    "localhost.pirate.example.net", "0.0.0.0:8420", "192.168.1.5:8420",
    "", "127.0.0.1@pirate.example.net",
])
async def test_un_autre_nom_est_refuse_meme_s_il_pointe_sur_le_bouclage(client, hote):
    r = await client.get("/api/status", headers={"Host": hote})
    assert r.status == 403, f"Host {hote!r} accepte"
    assert "Hote non autorise" in (await r.json())["error"]


async def test_aucune_route_n_echappe_au_controle_du_host(client):
    for chemin in ("/", "/api/session", "/api/quotas", "/api/journal",
                   "/api/export/json", "/reports/x.pdf", "/static/app.js",
                   "/api/analyze-stream?ioc=8.8.8.8"):
        r = await client.get(chemin, headers=HOSTILE)
        assert r.status == 403, chemin


# =====================================================================
# 2. CSRF : l'origine de la page qui emet la requete
# =====================================================================
async def test_une_origine_etrangere_est_refusee(client):
    r = await client.post("/api/session/clear", data="{}", headers={
        "Origin": "http://pirate.example.net",
        "Content-Type": "application/json"})
    assert r.status == 403


async def test_l_origine_null_des_iframes_isolees_est_refusee(client):
    r = await client.post("/api/session/clear", data="{}", headers={
        "Origin": "null", "Content-Type": "application/json"})
    assert r.status == 403


async def test_la_page_elle_meme_est_acceptee(client):
    origine = f"http://{client.host}:{client.port}"
    r = await client.post("/api/session/clear", data="{}", headers={
        "Origin": origine, "Content-Type": "application/json"})
    assert r.status == 200


@pytest.mark.parametrize("relation", ["cross-site", "same-site"])
async def test_une_requete_api_inter_sites_est_refusee_meme_en_lecture(client, relation):
    """Un GET peut consommer du quota : /api/analyze-stream interroge des
    sources avec les cles de l'analyste."""
    for chemin in ("/api/status", "/api/analyze-stream?ioc=8.8.8.8"):
        r = await client.get(chemin, headers={"Sec-Fetch-Site": relation})
        assert r.status == 403, (chemin, relation)


@pytest.mark.parametrize("relation", ["same-origin", "none"])
async def test_les_requetes_de_notre_page_et_la_saisie_directe_passent(client, relation):
    r = await client.get("/api/status", headers={"Sec-Fetch-Site": relation})
    assert r.status == 200


async def test_la_page_d_accueil_peut_etre_ouverte_depuis_un_lien_externe(client):
    """Une navigation inter-sites vers « / » reste possible (lien dans un
    ticket) : c'est ce que la page fait ENSUITE qui est controle."""
    r = await client.get("/", headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status == 200


# =====================================================================
# 3. Le corps text/plain : le contournement du controle de permission
# =====================================================================
@pytest.mark.parametrize("type_contenu", [
    "text/plain", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded",
    "application/octet-stream",
])
@pytest.mark.parametrize("chemin", ["/api/session/clear", "/api/report",
                                    "/api/bulk", "/api/analyze", "/api/file"])
async def test_une_requete_a_effet_non_json_est_refusee(client, type_contenu, chemin):
    r = await client.post(chemin, data=json.dumps({"path": "x"}),
                          headers={"Content-Type": type_contenu})
    assert r.status == 415


async def test_le_json_et_le_depot_de_fichier_restent_acceptes(client):
    ok = await client.post("/api/session/clear", json={})
    assert ok.status == 200


# =====================================================================
# 4. Le scenario d'origine : ecraser un document par un rapport
# =====================================================================
@pytest.fixture
def session_non_vide():
    from config import IOCType, SourceLevel
    from core.models import IOC, SourceResult, Status
    from tools import correlator
    mcp_server._SESSION.clear()
    mcp_server._SESSION.append(correlator.correlate(
        IOC(value="198.51.100.9", type=IOCType.IP),
        [SourceResult(source="abuseipdb", level=SourceLevel.QUOTA_API,
                      status=Status.OK, score=0.9)]))
    yield
    mcp_server._SESSION.clear()


async def test_le_scenario_d_origine_est_bloque_a_chaque_etage(
        client, tmp_path, session_non_vide):
    contrat = tmp_path / "contrat.docx"
    contrat.write_bytes(b"CONTRAT ORIGINAL")
    corps = json.dumps({"output_path": str(contrat), "title": "x"})

    # (a) depuis un autre site, en text/plain : refuse par le Host/Origin
    r = await client.post("/api/report", data=corps, headers={
        **HOSTILE, "Content-Type": "text/plain"})
    assert r.status == 403
    # (b) depuis la bonne origine mais en text/plain : refuse par le type
    r = await client.post("/api/report", data=corps,
                          headers={"Content-Type": "text/plain"})
    assert r.status == 415
    # (c) meme une requete legitime ne peut pas viser un fichier hors reports/
    r = await client.post("/api/report", json={"output_path": str(contrat)})
    assert r.status == 400
    assert contrat.read_bytes() == b"CONTRAT ORIGINAL"


async def test_le_rapport_par_defaut_fonctionne_toujours(client, session_non_vide):
    r = await client.post("/api/report", json={"title": "Audit"})
    assert r.status == 200
    corps = await r.json()
    assert Path(corps["report_path"]).parent == config.REPORTS_DIR.resolve()


async def test_la_lecture_d_un_fichier_texte_par_l_api_ne_le_reproduit_pas(client, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("mot de passe: Hunter2\ncle: sk-live-ZZZ\n", encoding="utf-8")
    r = await client.post("/api/bulk", json={"path": str(secret)})
    corps = json.dumps(await r.json(), ensure_ascii=False)
    assert "Hunter2" not in corps and "sk-live" not in corps


async def test_la_navigation_dans_reports_reste_confinee(client):
    for tentative in ("..%2F..%2Fconfig.py", "%2e%2e%2fconfig.py", "..%5Cconfig.py"):
        r = await client.get(f"/reports/{tentative}")
        assert r.status in (403, 404), tentative


# =====================================================================
# 5. En-tetes de securite
# =====================================================================
async def test_les_en_tetes_de_securite_sont_poses(client):
    for chemin in ("/", "/api/status"):
        r = await client.get(chemin)
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert r.headers["X-Frame-Options"] == "DENY"
        assert r.headers["Referrer-Policy"] == "no-referrer"
        assert r.headers["Cross-Origin-Resource-Policy"] == "same-origin"


async def test_la_politique_de_contenu_n_autorise_aucun_hote_distant(client):
    csp = (await client.get("/")).headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp and "base-uri 'none'" in csp
    assert not re.search(r"https?://", csp), "la politique cite un hote distant"
    assert "'unsafe-eval'" not in csp
    script = re.search(r"script-src ([^;]+)", csp).group(1)
    assert "unsafe-inline" not in script, "aucun script en ligne n'est admis"


async def test_la_page_ne_contient_aucun_script_en_ligne():
    """Condition pour que script-src 'self' tienne."""
    page = (STATIQUE / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)", page)
    assert not re.search(r"\son\w+\s*=", page), "gestionnaire d'evenement en ligne"
    assert "javascript:" not in page


async def test_la_page_ne_charge_aucune_ressource_distante(client):
    page = await (await client.get("/")).text()
    assert not re.findall(r'(?:src|href)="https?://[^"]+"', page)


# =====================================================================
# 6. Un lien ne lance plus d'analyse tout seul
# =====================================================================
def test_les_liens_profonds_chargent_sans_lancer():
    """N'importe quelle page peut envoyer le navigateur vers /?ioc=... : lancer
    d'office laissait un tiers faire interroger des sources publiques, avec
    les cles de l'analyste, pour des indicateurs de son choix."""
    js = (STATIQUE / "app.js").read_text(encoding="utf-8")
    bloc = js.split('const params = new URLSearchParams')[1].split("majStats();")[0]
    assert 'params.get("ioc")' in bloc and 'params.get("list")' in bloc
    assert "requestSubmit" not in bloc, "le lien lance encore l'analyse"
    assert 'T("link.review")' in bloc


def test_le_message_de_confirmation_est_traduit():
    src = (STATIQUE / "i18n.js").read_text(encoding="utf-8")
    debut_fr = src.index("\n    fr: {")
    en, fr = src[:debut_fr], src[debut_fr:]
    for cle in ("link.review", "fr.noDecay", "f.sourcesPub"):
        assert en.count(f'"{cle}":') == 1 and fr.count(f'"{cle}":') == 1, cle


def test_la_demi_vie_nulle_est_expliquee_pas_affichee_comme_zero_jour():
    detail = (STATIQUE / "detail.js").read_text(encoding="utf-8")
    assert 'demiVie ? "fr.halfLife" : "fr.noDecay"' in detail


def test_les_adresses_a_l_origine_du_trafic_sont_affichees():
    assert '["source_ips", "f.sourcesPub"]' in (
        STATIQUE / "fichiers.js").read_text(encoding="utf-8")


# =====================================================================
# 7. Le diagnostic rejoue ces garanties
# =====================================================================
@pytest.fixture
def diagnostic_hors_ligne(monkeypatch):
    """Le diagnostic complet interroge le reseau ; ici on le coupe."""
    from core import degraded_mode
    from tools.apis import dnsbl

    async def hors_ligne(force=False):
        return False

    monkeypatch.setattr(degraded_mode, "check_connectivity", hors_ligne)
    monkeypatch.setattr(dnsbl, "_interroge",
                        lambda nom: ("inscrite", ["127.0.0.2"]))


def _etats(bilan):
    return {c["nom"]: c["etat"] for g in bilan["groupes"] for c in g["controles"]}


async def test_le_diagnostic_rejoue_les_nouvelles_garanties(diagnostic_hors_ligne):
    from dashboard import selftest
    etats = _etats(await selftest.run())
    for nom in ("TLP:RED : zéro sortie réseau",
                "Rapports confinés à reports/",
                "Tableau de bord fermé aux autres pages web"):
        assert etats.get(nom) == "ok", (nom, etats.get(nom))


async def test_le_controle_zero_sortie_sait_echouer(diagnostic_hors_ligne,
                                                    monkeypatch):
    """Un controle qui ne peut pas echouer ne prouve rien : on introduit la
    fuite et on verifie qu'il la voit."""
    from core import pipeline, validators
    from dashboard import selftest

    async def fuyard(valeur, **k):
        validators._resolve("hote-quelconque.example.org")     # sortie DNS

    monkeypatch.setattr(pipeline, "analyze_ioc", fuyard)
    controle = (await selftest._controle_zero_sortie())[0]
    assert controle["etat"] == "echec" and "DNS" in controle["detail"]


async def test_le_controle_n_accuse_pas_une_analyse_concurrente(diagnostic_hors_ligne):
    """La surveillance est liee a la tache : un CLEAR lance en parallele, qui
    sonde legitimement le reseau, ne doit pas declencher de fausse alerte."""
    import asyncio
    from dashboard import selftest
    from core import pipeline

    concurrent = asyncio.create_task(pipeline.analyze_ioc("45.33.32.156"))
    controle = (await selftest._controle_zero_sortie())[0]
    await concurrent
    assert controle["etat"] == "ok"
