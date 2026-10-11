"""Routes du tableau de bord qui n'avaient AUCUN test : depot, liste, exports.

Couverture de dashboard/routes_pro.py avant : 17 %. Ce sont pourtant les
routes qui manipulent des fichiers de l'utilisateur, ecrivent sur le disque et
produisent les documents qui sortent du poste.

Les requetes sont emises contre l'application reelle (client de test aiohttp) ;
le moteur d'analyse est remplace par une doublure : aucune requete reseau.
"""
from __future__ import annotations

import io
import json
import re

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

import config
import server as mcp_server
from config import IOCType, SourceLevel
from core import pipeline
from core.models import IOC, SourceResult, Status
from dashboard import app as dashboard
from dashboard import routes_pro
from tools import correlator


@pytest.fixture
async def client():
    async with TestClient(TestServer(dashboard.build_app())) as cli:
        yield cli


def _analyse(valeur="198.51.100.9", type_=IOCType.IP, niveau="CLEAR", score=0.9):
    from core.tlp import TLPLevel
    return correlator.correlate(
        IOC(value=valeur, type=type_, tlp=TLPLevel.parse(niveau)),
        [SourceResult(source="abuseipdb", level=SourceLevel.QUOTA_API,
                      status=Status.OK, score=score)])


@pytest.fixture
def session():
    mcp_server._SESSION.clear()
    mcp_server._SESSION.extend([_analyse(), _analyse("45.33.32.157", score=0.2),
                                _analyse("evil.example.org", IOCType.DOMAIN)])
    yield mcp_server._SESSION
    mcp_server._SESSION.clear()


# =====================================================================
# Depot de fichier : le fichier est analyse puis efface, quoi qu'il arrive
# =====================================================================
def _formulaire(nom="echantillon.bin", contenu=b"contenu de test", **champs):
    form = aiohttp.FormData()
    for cle, valeur in champs.items():
        form.add_field(cle, str(valeur))
    form.add_field("file", io.BytesIO(contenu), filename=nom,
                   content_type="application/octet-stream")
    return form


@pytest.fixture
def depot(tmp_path, monkeypatch):
    dossier = tmp_path / "recus"
    monkeypatch.setattr(routes_pro, "TEMPORAIRE", dossier)
    vus = {}

    async def faux(outil, args):
        vus["outil"], vus["args"] = outil, dict(args)
        vus["existait"] = (dossier.exists()
                           and any(dossier.iterdir()))
        return {"fingerprint": {"file": "x", "path": args["path"]}}

    monkeypatch.setattr(mcp_server, "dispatch", faux)
    return dossier, vus


async def test_le_fichier_depose_est_analyse_puis_efface(client, depot):
    dossier, vus = depot
    r = await client.post("/api/upload", data=_formulaire(route="/api/file", tlp="AMBER"))
    assert r.status == 200
    assert vus["outil"] == "threat_intel_analyze_file"
    assert vus["args"]["tlp"] == "AMBER" and vus["existait"] is True
    assert list(dossier.iterdir()) == [], "le fichier depose a survecu a l'analyse"


async def test_le_nom_d_origine_est_restitue_et_le_chemin_temporaire_masque(client, depot):
    r = await client.post("/api/upload", data=_formulaire("rapport.pdf", route="/api/file"))
    corps = await r.json()
    assert corps["fingerprint"]["file"] == "rapport.pdf"
    assert corps["fingerprint"]["path"] == "(uploaded: rapport.pdf)"


@pytest.mark.parametrize("route, outil", [
    ("/api/file", "threat_intel_analyze_file"),
    ("/api/pcap", "threat_intel_analyze_pcap"),
    ("/api/static", "threat_intel_static_analysis"),
    ("/api/bulk", "threat_intel_bulk_analyze"),
    ("/api/inconnue", "threat_intel_analyze_file"),       # repli sur le hachage
])
async def test_la_route_choisit_le_bon_outil(client, depot, route, outil):
    _, vus = depot
    await client.post("/api/upload", data=_formulaire(route=route))
    assert vus["outil"] == outil


@pytest.mark.parametrize("nom", ["..\\..\\evasion.exe", "a:b.exe", "x?y*.bin",
                                 "../../etc/passwd", "con.txt"])
async def test_le_nom_de_fichier_ne_peut_designer_que_lui_meme(client, depot, nom):
    """« : » ouvre un flux de donnees alternatif NTFS, « ? » et « * » sont des
    jokers : le fichier temporaire ne doit pas pouvoir viser autre chose."""
    dossier, vus = depot
    await client.post("/api/upload", data=_formulaire(nom, route="/api/file"))
    cible = vus["args"]["path"]
    assert re.fullmatch(r"[\w.\- ]+", cible.replace("\\", "/").split("/")[-1])
    assert cible.replace("\\", "/").startswith(str(dossier).replace("\\", "/"))


async def test_le_fichier_est_efface_meme_si_l_analyse_leve(client, depot, monkeypatch):
    dossier, _ = depot

    async def explose(outil, args):
        raise RuntimeError("panne en cours d'analyse")

    monkeypatch.setattr(mcp_server, "dispatch", explose)
    r = await client.post("/api/upload", data=_formulaire(route="/api/file"))
    assert r.status == 500
    assert list(dossier.iterdir()) == []


async def test_un_depot_trop_gros_est_refuse_et_efface(client, depot, monkeypatch):
    dossier, _ = depot
    monkeypatch.setattr(routes_pro, "TAILLE_MAX_RECUE", 1024)
    r = await client.post("/api/upload", data=_formulaire(contenu=b"x" * 5000))
    assert r.status == 413
    assert list(dossier.iterdir()) == []


async def test_un_depot_sans_fichier_est_refuse(client, depot):
    form = aiohttp.FormData(default_to_multipart=True)
    form.add_field("route", "/api/file")
    r = await client.post("/api/upload", data=form)
    assert r.status == 400


# =====================================================================
# Liste collee
# =====================================================================
@pytest.fixture
def moteur_factice(monkeypatch):
    vus = []

    async def faux(valeur, tlp=None, **kw):
        vus.append((valeur, tlp))
        return _analyse(valeur, IOCType.IP if valeur[0].isdigit() else IOCType.DOMAIN)

    monkeypatch.setattr(pipeline, "analyze_ioc", faux)
    monkeypatch.setattr(mcp_server, "_remember", lambda analyses: None)
    return vus


async def test_la_liste_collee_est_decoupee_et_dedupliquee(client, moteur_factice):
    r = await client.post("/api/analyze-list", json={
        "text": "45.33.32.156, 45.33.32.157;\n'evil.example.org' <45.33.32.156> # note",
        "tlp": "AMBER"})
    corps = await r.json()
    valeurs = [v for v, _ in moteur_factice]
    assert {"45.33.32.156", "45.33.32.157", "evil.example.org"} <= set(valeurs)
    assert valeurs.count("45.33.32.156") == 1, "doublon analyse deux fois"
    assert all(t == "AMBER" for _, t in moteur_factice)
    assert corps["analyzed"] == len(corps["results"]) >= 3


async def test_la_liste_est_plafonnee(client, moteur_factice):
    texte = " ".join(f"45.33.{i // 250}.{i % 250 + 1}" for i in range(700))
    corps = await (await client.post("/api/analyze-list", json={"text": texte})).json()
    assert corps["rows_read"] == routes_pro.MAX_LISTE
    assert "truncated" in corps["format_warning"].lower()


async def test_une_liste_vide_est_refusee(client, moteur_factice):
    r = await client.post("/api/analyze-list", json={"text": "   \n  "})
    assert r.status == 400


async def test_un_niveau_tlp_illisible_est_refuse_net(client, moteur_factice):
    r = await client.post("/api/analyze-list", json={"text": "8.8.8.8", "tlp": "VIOLET"})
    assert r.status == 400 and moteur_factice == []


async def test_une_valeur_qui_leve_est_rejetee_sans_faire_echouer_le_lot(
        client, monkeypatch):
    async def capricieux(valeur, tlp=None, **kw):
        if valeur == "mauvais":
            raise ValueError("indicateur illisible")
        return _analyse(valeur)

    monkeypatch.setattr(pipeline, "analyze_ioc", capricieux)
    monkeypatch.setattr(mcp_server, "_remember", lambda analyses: None)
    corps = await (await client.post("/api/analyze-list", json={
        "text": "45.33.32.156 mauvais 45.33.32.157"})).json()
    assert corps["analyzed"] == 2 and corps["rejected_count"] == 1


# =====================================================================
# Exports de la session
# =====================================================================
async def test_export_json_fidele(client, session):
    r = await client.get("/api/export/json")
    assert r.status == 200 and "attachment" in r.headers["Content-Disposition"]
    corps = json.loads(await r.text())
    assert corps["count"] == 3 and corps["format"] == "octupus-session/1.0"


async def test_export_csv_une_ligne_par_indicateur_triee_par_menace(client, session):
    texte = await (await client.get("/api/export/csv")).text()
    lignes = texte.strip().splitlines()
    assert len(lignes) == 4 and lignes[0].startswith("indicator,type,threat_score")
    scores = [float(l.split(",")[2]) for l in lignes[1:]]
    assert scores == sorted(scores, reverse=True)


async def test_export_stix_porte_les_marquages_tlp(client):
    mcp_server._SESSION.clear()
    mcp_server._SESSION.append(_analyse(niveau="RED"))
    try:
        bundle = json.loads(await (await client.get("/api/export/stix")).text())
    finally:
        mcp_server._SESSION.clear()
    objets = {o["type"]: o for o in bundle["objects"]}
    assert bundle["type"] == "bundle"
    assert "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed" in \
        objets["indicator"]["object_marking_refs"]
    assert "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed" in \
        objets["sighting"]["object_marking_refs"]


async def test_un_export_sans_analyse_est_refuse(client):
    mcp_server._SESSION.clear()
    assert (await client.get("/api/export/json")).status == 400


async def test_un_format_inconnu_liste_les_formats_disponibles(client, session):
    r = await client.get("/api/export/xml")
    assert r.status == 400 and "json" in (await r.json())["detail"]


async def test_l_export_d_une_seule_analyse(client, session):
    r = await client.get("/api/export-analysis/json?ioc=45.33.32.157")
    corps = json.loads(await r.text())
    assert corps["count"] == 1 and corps["analyses"][0]["ioc"] == "45.33.32.157"


async def test_l_export_pdf_d_une_analyse_est_un_vrai_pdf(client, session):
    r = await client.get("/api/export-analysis/pdf?ioc=198.51.100.9")
    assert r.status == 200
    assert (await r.read())[:4] == b"%PDF"


async def test_une_analyse_inconnue_de_la_session_est_un_404(client, session):
    assert (await client.get("/api/export-analysis/json?ioc=1.1.1.1")).status == 404
    assert (await client.get("/api/export-analysis/json")).status == 400


# =====================================================================
# Journal et rapport du jour
# =====================================================================
@pytest.fixture
def journal_du_jour(tmp_path, monkeypatch):
    from core import journal
    monkeypatch.setattr(journal, "DOSSIER", tmp_path / "journal")
    journal.enregistrer([_analyse(), _analyse("198.51.100.77", niveau="RED")])
    return journal


async def test_le_bilan_du_jour_ne_renvoie_pas_le_detail(client, journal_du_jour):
    corps = await (await client.get("/api/journal")).json()
    assert corps["count"] == 2 and "entries" not in corps
    assert corps["available_days"]


async def test_une_date_illisible_est_refusee(client, journal_du_jour):
    assert (await client.get("/api/journal?date=hier")).status == 400
    assert (await client.get("/api/journal/pdf?date=31-12-2026")).status == 400


async def test_le_rapport_du_jour_en_json_contient_les_lignes_chiffrees_dechiffrees(
        client, journal_du_jour):
    corps = json.loads(await (await client.get("/api/journal/json")).text())
    assert {e["ioc"] for e in corps["entries"]} == {"198.51.100.9", "198.51.100.77"}
    assert corps["format"] == "octupus-daily/1.0"


async def test_le_rapport_du_jour_en_pdf_porte_le_tlp_le_plus_restrictif(
        client, journal_du_jour, monkeypatch):
    marques = []
    from tools import report_journal
    reel = report_journal._tlp_du_jour

    def espion(entrees):
        marques.append(reel(entrees))
        return marques[-1]

    monkeypatch.setattr(report_journal, "_tlp_du_jour", espion)
    r = await client.get("/api/journal/pdf")
    assert r.status == 200 and (await r.read())[:4] == b"%PDF"
    assert marques == ["TLP:RED"]


async def test_un_jour_sans_analyse_est_un_404(client, journal_du_jour):
    r = await client.get("/api/journal/json?date=2020-01-01")
    assert r.status == 404 and "Aucune analyse" in (await r.json())["error"]


async def test_un_format_de_rapport_inconnu_est_refuse(client, journal_du_jour):
    assert (await client.get("/api/journal/docx")).status == 400


# =====================================================================
# Purge au demarrage
# =====================================================================
def test_la_purge_au_demarrage_efface_les_restes(tmp_path, monkeypatch):
    dossier = tmp_path / "recus"
    dossier.mkdir()
    (dossier / "a.bin").write_bytes(b"x")
    (dossier / "b.bin").write_bytes(b"y")
    (dossier / "sous").mkdir()
    monkeypatch.setattr(routes_pro, "TEMPORAIRE", dossier)
    assert routes_pro.purger_recus() == 2
    assert not list(dossier.glob("*.bin")) and (dossier / "sous").exists()


def test_l_etat_ecrit_reste_dans_le_dossier_d_isolation():
    assert config.STATE_DIR in routes_pro.TEMPORAIRE.parents
