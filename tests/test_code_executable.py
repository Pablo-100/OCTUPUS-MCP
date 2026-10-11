"""Le code doit pouvoir s'executer : aucun nom indefini.

Origine de ce test
------------------
Le connecteur Shodan a longtemps echoue a CHAQUE appel sur
`NameError: name 'vu_le' is not defined` : la variable etait calculee
dans `InternetDBConnector._fetch` et utilisee dans
`ShodanConnector._fetch`, une autre classe. Le defaut ne se voyait pas,
parce que le connecteur attrapait l'exception et se declarait
`unavailable` — comportement correct face a une panne, mais qui masquait
ici un code mort.

Ni la suite de tests ni la revue ne l'avaient vu : aucun test
n'interrogeait Shodan sans cle, et la lecture d'une methode ne montre pas
ce qui manque. Une analyse statique, elle, le voit immediatement.

Ce test ne mesure pas le style : il ne retient que les messages
`undefined name`, c'est-a-dire du code qui ne peut pas s'executer. Les
imports inutilises et autres remarques d'hygiene sont ignores
volontairement — les signaler ici ferait echouer la suite pour des
raisons sans rapport avec l'execution.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent

DOSSIERS = ("core", "tools", "cache", "dashboard", "scripts", "tests")
FICHIERS = ("server.py", "config.py")


def _analyser(cibles: list[str]) -> list[str]:
    """Retourne les signalements de nom indefini, ou skip si l'outil manque."""
    # On verifie la presence de l'outil sans l'importer : un import place
    # ici pour son seul effet de bord serait lui-meme signale comme inutile
    # par l'analyse que ce test declenche.
    if importlib.util.find_spec("pyflakes") is None:  # pragma: no cover
        pytest.skip("pyflakes n'est pas installe")

    sortie = subprocess.run(
        [sys.executable, "-m", "pyflakes", *cibles],
        cwd=RACINE, capture_output=True, text=True, timeout=180)
    lignes = (sortie.stdout or "").splitlines()
    return [l for l in lignes if "undefined name" in l]


def test_aucun_nom_indefini_dans_le_projet():
    """Un nom indefini est une exception garantie a l'execution."""
    cibles = [d for d in DOSSIERS if (RACINE / d).is_dir()]
    cibles += [f for f in FICHIERS if (RACINE / f).exists()]
    fautes = _analyser(cibles)
    assert not fautes, (
        "noms indefinis detectes — ce code leverait une NameError :\n  "
        + "\n  ".join(fautes))


def test_chaque_connecteur_est_analysable():
    """Le defaut d'origine vivait dans un connecteur : on insiste.

    Les connecteurs sont la partie du code la plus souvent dupliquee puis
    adaptee, donc celle ou une variable oubliee passe le plus facilement.
    """
    fautes = _analyser(["tools/apis", "tools/scrapers"])
    assert not fautes, (
        "noms indefinis dans un connecteur :\n  " + "\n  ".join(fautes))
