"""Surveillance de l'integrite des fichiers : reference, differences, garde-fous.

Tout se passe dans un dossier temporaire ; aucun fichier reel n'est lu.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import time

import pytest
from aiohttp.test_utils import TestClient, TestServer

from dashboard import app as dashboard
from soc import fim, settings
from soc.store import get_store

MZ = b"MZ\x90\x00" + b"\x00" * 60


@pytest.fixture
def racine(tmp_path):
    r = tmp_path / "cible"
    for sous in ("Downloads", "Documents", "Windows/System32", "Startup"):
        (r / sous).mkdir(parents=True)
    return r


@pytest.fixture(autouse=True)
def fim_actif(monkeypatch, racine):
    monkeypatch.setenv("SOC_FIM_PATHS", str(racine))
    monkeypatch.setenv("SOC_FIM_MASS_THRESHOLD", "10")
    # Les zones systeme sont ancrees a la racine du disque (C:\Windows\System32) ;
    # l'arbre de test vit ailleurs, on y declare donc la meme zone.
    import re
    ici = re.sub(r"^[a-z]:", "", fim.normaliser(str(racine)))
    monkeypatch.setitem(fim._ZONES, "systeme",
                        fim._ZONES["systeme"] + (ici + "/windows/system32",))


def ecrire(chemin, contenu=b"x", mtime=None):
    chemin.write_bytes(contenu)
    if mtime:
        os.utime(chemin, (mtime, mtime))
    return chemin


async def passage():
    res = await fim.moniteur.scan_once()
    from soc import sinks
    await sinks.vider()
    # Le triage est asynchrone : on attend qu'il ait fini avant de lire la file.
    import asyncio
    for _ in range(200):
        if not get_store().list_alerts(statuses=("new", "enriching"), limit=1):
            break
        await asyncio.sleep(0.02)
    return res


def alertes():
    return get_store().list_alerts(limit=500)


def titres():
    return [a["title"] for a in alertes()]


async def test_la_premiere_passe_etablit_la_reference_sans_alerte(racine, moteur):
    ecrire(racine / "Downloads" / "setup.exe", MZ)
    ecrire(racine / "Documents" / "notes.txt", b"bonjour")
    res = await passage()
    assert res.baselined == [str(racine)] and res.scanned == 2
    assert res.added == 0 and res.alerts == 0 and alertes() == []
    assert get_store().fim_count() == 2


async def test_un_executable_depose_dans_les_telechargements_alerte(racine, moteur):
    await passage()
    exe = ecrire(racine / "Downloads" / "facture.exe", MZ)
    res = await passage()
    assert res.added == 1 and res.alerts == 1
    a = alertes()[0]
    assert a["source"] == "fim" and a["rule"]["level"] == 10
    assert "temp or download" in a["title"] and "facture.exe" in a["title"]
    assert a["indicators"][0]["value"] == hashlib.sha256(MZ).hexdigest()
    # Le fichier est ensuite connu : pas de seconde alerte au passage suivant.
    await passage()
    assert len(alertes()) == 1 and exe.exists()


async def test_un_document_ordinaire_est_enregistre_pas_signale(racine, moteur):
    await passage()
    ecrire(racine / "Documents" / "rapport.docx", b"PK\x03\x04 contenu prive")
    ecrire(racine / "Documents" / "notes.txt", b"bonjour")
    res = await passage()
    assert res.added == 2 and res.alerts == 0
    assert moteur.appels == []          # rien n'est interroge, donc rien ne sort


async def test_un_binaire_systeme_modifie_est_grave(racine, moteur):
    dll = ecrire(racine / "Windows" / "System32" / "kernel32.dll", MZ, 1_000_000)
    await passage()
    ecrire(dll, MZ + b"\x90" * 10, 2_000_000)
    await passage()
    a = alertes()[0]
    assert a["rule"]["level"] == 12 and "System file modified" in a["title"]
    assert "systeme" in a["rule"]["groups"]


async def test_une_persistance_ajoutee_au_demarrage(racine, moteur):
    await passage()
    ecrire(racine / "Startup" / "update.lnk", b"L\x00\x00\x00")
    await passage()
    assert alertes()[0]["rule"]["level"] == 12
    assert "persistence" in alertes()[0]["title"]


async def test_un_executable_deguise_en_document(racine, moteur):
    await passage()
    ecrire(racine / "Documents" / "CV.pdf", MZ)
    await passage()
    a = alertes()[0]
    assert a["rule"]["level"] == 12 and "disguised" in a["title"]
    assert a["rule"]["mitre"] == ["T1036"]


async def test_une_suppression_n_alerte_que_dans_le_systeme(racine, moteur):
    dll = ecrire(racine / "Windows" / "System32" / "winlogon.exe", MZ)
    doc = ecrire(racine / "Documents" / "vieux.txt", b"x")
    await passage()
    dll.unlink()
    doc.unlink()
    res = await passage()
    assert res.deleted == 2
    assert [a["rule"]["level"] for a in alertes()] == [9]
    assert get_store().fim_count() == 0


async def test_un_hash_connu_des_feeds_alerte_meme_dans_les_documents(racine, moteur,
                                                                      monkeypatch):
    from tools import feeds
    contenu = b"%PDF-1.4 charge utile"
    sha = hashlib.sha256(contenu).hexdigest()
    await passage()
    monkeypatch.setattr(feeds.BAZAAR_CSV, "get",
                        lambda: {sha: {"signature": "Emotet"}})
    ecrire(racine / "Documents" / "innocent.pdf", contenu)
    await passage()
    a = alertes()[0]
    assert a["rule"]["level"] == 14 and "Emotet" in a["title"]


async def test_la_modification_de_masse_est_un_signal_unique(racine, moteur):
    fichiers = [ecrire(racine / "Documents" / f"f{i}.docx", b"avant", 1_000_000)
                for i in range(15)]
    await passage()
    for i, f in enumerate(fichiers):
        ecrire(f, b"CHIFFRE" + bytes([i]), 2_000_000)
    res = await passage()
    assert res.mass_modification and res.modified == 15
    assert len(alertes()) == 1
    a = alertes()[0]
    assert a["rule"]["level"] == 14 and "ransomware" in a["title"].lower()
    assert "T1486" in a["rule"]["mitre"]
    assert a["decision"] == "escalate"


async def test_un_fichier_inchange_n_est_pas_relu(racine, moteur, monkeypatch):
    ecrire(racine / "Documents" / "a.txt", b"a", 1_000_000)
    ecrire(racine / "Documents" / "b.txt", b"b", 1_000_000)
    await passage()
    relus = []
    original = fim._sha256
    monkeypatch.setattr(fim, "_sha256", lambda c: relus.append(c) or original(c))
    res = await passage()
    assert relus == [] and res.rehashed == 0 and res.scanned == 2


async def test_une_date_changee_sans_changement_de_contenu_est_silencieuse(racine, moteur):
    f = ecrire(racine / "Windows" / "System32" / "ok.dll", MZ, 1_000_000)
    await passage()
    os.utime(f, (3_000_000, 3_000_000))
    res = await passage()
    assert res.rehashed == 1 and res.modified == 0 and alertes() == []


async def test_une_racine_absente_n_est_pas_une_suppression_en_masse(racine, moteur,
                                                                     monkeypatch):
    for i in range(5):
        ecrire(racine / "Windows" / "System32" / f"f{i}.dll", MZ + bytes([i]))
    await passage()
    avant = get_store().fim_count()
    monkeypatch.setenv("SOC_FIM_PATHS", str(racine) + "-demonte")
    res = await fim.moniteur.scan_once([str(racine) + "-demonte"])
    assert res.missing_roots and res.deleted == 0
    # Et la racine d'origine, revenue, retrouve sa reference intacte.
    assert get_store().fim_count() == avant
    res = await passage()
    assert res.deleted == 0 and alertes() == []


async def test_les_liens_symboliques_ne_sont_pas_suivis(racine, moteur, tmp_path):
    cible = tmp_path / "secret.txt"
    cible.write_text("hors de la racine")
    lien = racine / "Documents" / "lien"
    try:
        os.symlink(cible, lien)
    except (OSError, NotImplementedError):
        pytest.skip("liens symboliques indisponibles")
    res = await passage()
    assert res.scanned == 0


async def test_les_exclusions_sont_respectees(racine, moteur, monkeypatch):
    monkeypatch.setenv("SOC_FIM_EXCLUDE", "*/cache/*")
    (racine / "Downloads" / "cache").mkdir()
    await passage()
    ecrire(racine / "Downloads" / "cache" / "bruit.exe", MZ)
    ecrire(racine / "Downloads" / "vrai.exe", MZ + b"1")
    await passage()
    assert len(alertes()) == 1 and "vrai.exe" in alertes()[0]["title"]


async def test_chemins_et_empreintes_ne_sont_jamais_ecrits_en_clair(racine, moteur):
    secret = racine / "Documents" / "projet-confidentiel-xyz.txt"
    ecrire(secret, b"contenu")
    await passage()
    sha = hashlib.sha256(b"contenu").hexdigest()
    with sqlite3.connect(str(settings.db_path())) as c:
        lignes = c.execute("SELECT * FROM fim_files").fetchall()
    brut = repr(lignes)
    assert "confidentiel" not in brut and sha not in brut


async def test_un_dossier_illisible_ne_fait_pas_croire_a_des_suppressions(racine, moteur,
                                                                          monkeypatch):
    for i in range(3):
        ecrire(racine / "Windows" / "System32" / f"f{i}.dll", MZ + bytes([i]))
    await passage()
    vrai = os.scandir

    def scandir(chemin):
        if str(chemin).endswith("System32"):
            raise PermissionError("acces refuse")
        return vrai(chemin)

    monkeypatch.setattr(os, "scandir", scandir)
    res = await passage()
    assert res.unreadable >= 1 and res.deleted == 0 and alertes() == []


async def test_un_passage_a_la_fois(racine, moteur):
    fim.moniteur._verrou.acquire()
    try:
        res = await fim.moniteur.scan_once()
    finally:
        fim.moniteur._verrou.release()
    assert res.error == "scan_already_running"


async def test_sans_racine_rien_ne_tourne(monkeypatch):
    monkeypatch.delenv("SOC_FIM_PATHS")
    assert (await fim.moniteur.scan_once()).error == "no_path_configured"
    assert fim.moniteur.etat()["enabled"] is False


async def test_la_reference_peut_etre_alertee_sur_demande(racine, moteur, monkeypatch):
    monkeypatch.setenv("SOC_FIM_ALERT_ON_BASELINE", "true")
    ecrire(racine / "Downloads" / "deja-la.exe", MZ)
    ecrire(racine / "Documents" / "banal.txt", b"x")
    res = await passage()
    assert res.alerts == 1                  # le risque seul, jamais le banal


async def test_deux_passages_dans_le_meme_tic_d_horloge_voient_la_suppression(
        racine, moteur, monkeypatch):
    """Regression : sous Windows l'horloge avance par ~15 ms ; la detection ne
    doit pas en dependre."""
    monkeypatch.setattr(time, "time", lambda: 1_700_000_000.0)
    f = ecrire(racine / "Windows" / "System32" / "gel.dll", MZ)
    await passage()
    f.unlink()
    res = await passage()
    assert res.deleted == 1


async def test_les_fichiers_internes_du_projet_ne_sont_pas_surveilles():
    motifs = fim._exclusions()
    from config import CACHE_DIR
    assert fim._exclu(str(CACHE_DIR / "soc.db"), motifs)


# -- jugement : fonction pure ------------------------------------------------------
@pytest.mark.parametrize("chemin, zone", [
    ("C:\\Users\\bob\\Downloads\\a.exe", "temporaire"),
    ("C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.lnk",
     "persistance"),
    ("C:\\Windows\\System32\\drivers\\evil.sys", "systeme"),
    ("C:\\Program Files (x86)\\App\\a.dll", "systeme"),
    ("/usr/bin/ssh", "systeme"), ("/etc/passwd", "configuration"),
    ("/tmp/x.sh", "temporaire"), ("/etc/cron.d/job", "persistance"),
])
def test_zones(chemin, zone):
    assert zone in fim.zones(chemin)


def test_un_dossier_utilisateur_nomme_bin_n_est_pas_le_systeme():
    assert fim.zones("/home/alice/projet/bin/outil") == set()
    assert fim.zones("D:\\travail\\Windows\\notes.txt") == set()


def test_deguise_et_executable():
    assert fim.est_deguise("a.pdf", MZ) and fim.est_deguise("a.JPG", b"\x7fELF")
    assert not fim.est_deguise("a.exe", MZ) and not fim.est_deguise("a.pdf", b"%PDF")
    assert fim.est_executable("run.ps1", b"") and fim.est_executable("sans-ext", MZ)
    assert not fim.est_executable("notes.txt", b"hello")


# -- API ----------------------------------------------------------------------------
@pytest.fixture
async def client():
    async with TestClient(TestServer(dashboard.build_app())) as cli:
        yield cli


async def test_api_etat_et_demande_de_passage(client, racine, moteur):
    etat = await (await client.get("/api/v1/fim/status")).json()
    assert etat["enabled"] and etat["paths"] == [str(racine)]
    ecrire(racine / "Downloads" / "x.exe", MZ)
    r = await client.post("/api/v1/fim/scan", json={})
    assert r.status == 202
    for _ in range(100):
        etat = await (await client.get("/api/v1/fim/status")).json()
        if etat["last_scan"] and not etat["running"]:
            break
        import asyncio
        await asyncio.sleep(0.05)
    assert etat["last_scan"]["baselined"] == [str(racine)]
    assert etat["files_in_baseline"] == 1


async def test_api_sans_racine(client, monkeypatch):
    monkeypatch.delenv("SOC_FIM_PATHS")
    r = await client.post("/api/v1/fim/scan", json={})
    assert r.status == 409 and (await r.json())["error"] == "fim_disabled"
    assert (await (await client.get("/api/v1/health")).json())["fim"]["enabled"] is False


async def test_le_moniteur_periodique_se_lance_et_s_arrete(racine, moteur, monkeypatch):
    monkeypatch.setenv("SOC_FIM_INTERVAL_MINUTES", "60")
    await fim.moniteur.demarrer()
    assert fim.moniteur._tache is not None
    await fim.moniteur.arreter()
    assert fim.moniteur._tache is None
