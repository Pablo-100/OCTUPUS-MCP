"""Ce que le depot a le droit de contenir.

La regle n.8 du cahier des charges pose le .gitignore AVANT le premier
fichier versionne. Elle a ete tenue — et pourtant quatre fichiers de
cache ont ete suivis pendant dix commits : le motif `cache/*.db` ne
couvre pas `threat_cache.db-wal`, car un nom qui finit par `-wal` ne
finit pas par `.db`. SQLite en mode WAL ecrit systematiquement ces deux
annexes a cote de la base.

Le contenu etait chiffre (Fernet, cle hors depot), donc rien de lisible
n'a fuite. Mais un depot qui suit 4 Mo binaires reecrits a chaque
execution rend tout diff illisible, et le jour ou le chiffrement serait
desactive pour deboguer, la fuite serait reelle. D'ou ces garde-fous.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent


def _suivis() -> list[str]:
    """Fichiers suivis par git, ou skip si le depot n'est pas disponible."""
    try:
        sortie = subprocess.run(
            ["git", "ls-files"], cwd=RACINE, capture_output=True,
            text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):  # pragma: no cover
        pytest.skip("git indisponible")
    if sortie.returncode != 0:  # pragma: no cover
        pytest.skip("pas un depot git")
    return [l.strip() for l in sortie.stdout.splitlines() if l.strip()]


def test_le_gitignore_couvre_les_annexes_sqlite():
    """Le motif de la base ne suffit pas : WAL et SHM sont d'autres noms."""
    lignes = {l.strip() for l in
              (RACINE / ".gitignore").read_text(encoding="utf-8").splitlines()}
    for motif in ("cache/*.db", "cache/*.db-wal", "cache/*.db-shm"):
        assert motif in lignes, (
            "le .gitignore doit exclure " + motif
            + " : SQLite en mode WAL ecrit la base ET ses deux annexes")


def test_aucun_etat_d_execution_n_est_versionne():
    """Le depot porte du code, pas la memoire d'une execution."""
    interdits = [f for f in _suivis()
                 if f.startswith(("cache/", "logs/", "reports/", "data/cache"))
                 and not f.endswith(".py")]
    assert not interdits, (
        "ces fichiers sont produits a l'execution et n'ont rien a faire "
        "dans le depot : " + ", ".join(interdits))


def test_aucun_secret_n_est_versionne():
    """Regle n.1 : jamais de cle dans le code. Le .env reste dehors."""
    suivis = _suivis()
    for nom in (".env", "cache/.cache_key"):
        assert nom not in suivis, nom + " ne doit jamais etre versionne"
    assert ".env.example" in suivis, \
        "le gabarit sans valeur, lui, doit etre fourni"


def test_les_fichiers_deposes_ne_sont_jamais_versionnes():
    """Un fichier depose est celui de l'utilisateur, pas du projet.

    Le depot local ecrit dans cache/recus/ le temps de l'analyse. Rien ne
    l'excluait du depot : analyser une piece jointe confidentielle puis
    faire `git add -A` l'aurait versionnee.
    """
    lignes = {l.strip() for l in
              (RACINE / ".gitignore").read_text(encoding="utf-8").splitlines()}
    assert "cache/recus/" in lignes


def test_un_depot_interrompu_ne_laisse_rien_derriere(tmp_path, monkeypatch):
    """Le `finally` du depot couvre le cas normal, pas l'arret brutal.

    Un Ctrl+C pendant une analyse, un plantage, une fin de session : le
    fichier reste. Il est balaye au demarrage suivant, moment ou rien ne
    peut etre en cours de traitement.
    """
    from dashboard import routes_pro

    monkeypatch.setattr(routes_pro, "TEMPORAIRE", tmp_path / "recus")
    (tmp_path / "recus").mkdir()
    (tmp_path / "recus" / "1234_piece_jointe.exe").write_bytes(b"MZ residuel")
    (tmp_path / "recus" / "5678_capture.pcap").write_bytes(b"residuel")

    assert routes_pro.purger_recus() == 2
    assert not list((tmp_path / "recus").iterdir()), \
        "aucun fichier de l'utilisateur ne doit survivre au redemarrage"

    # Un dossier absent n'est pas une anomalie : rien n'a jamais ete depose.
    monkeypatch.setattr(routes_pro, "TEMPORAIRE", tmp_path / "jamais")
    assert routes_pro.purger_recus() == 0


def test_le_balayage_est_branche_au_demarrage():
    """Une fonction de purge que personne n'appelle ne purge rien."""
    source = (RACINE / "dashboard/app.py").read_text(encoding="utf-8")
    assert "purger_recus()" in source
