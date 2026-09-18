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
