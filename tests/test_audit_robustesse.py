"""Robustesse des entrees : toute entree est acceptee ou refusee PROPREMENT.

Contrat de la validation : elle ne leve jamais autre chose que
ValidationError. Une exception etrangere traverse l'outil et en ressort sous
la forme brute « ValueError », sans message exploitable.

Un fuzzing de 30 000 entrees aleatoires a revele deux fuites :

  * un crochet mal ferme (« http://[::1 ») faisait lever ValueError par
    urlsplit() — pres de 1 % des entrees hasardeuses ;
  * un nom que le systeme de fichiers refuse faisait lever OSError a la
    detection de type (Path(...).exists()).

Ce test rejoue un echantillon deterministe : meme graine, memes entrees.
"""
from __future__ import annotations

import random
import string

import pytest

from core import validators
from tools import ioc_detector

JETONS = [
    "http://", "https://", "[", "]", "::", "1.2.3.4", "@", ":", "/", "?", "#",
    "%00", "%zz", "..", "\\", "[::1", "xn--", "münchen", "例え", "a" * 70, ".",
    "-", "_", "0x7f000001", "2130706433", "999.1.1.1", "localhost", "ö", " ",
    "\t", "'", '"', "<", ">", "&", "hxxp://", "[.]", "(.)",
    "::ffff:127.0.0.1", "e" * 64,
]

FONCTIONS = {
    "build": ioc_detector.build,
    "build_red": lambda v: ioc_detector.build(v, tlp="RED"),
    "url_indicateur": validators.validate_url_ioc,
    "url_indicateur_locale": lambda v: validators.validate_url_ioc(v, local_only=True),
    "url_sortante": lambda v: validators.validate_url(v, resolve_dns=False),
    "domaine": validators.validate_domain,
    "ip": validators.validate_ip,
    "empreinte": validators.validate_hash,
    "extraction": ioc_detector.extract_from_text,
    "type": ioc_detector.detect_type,
}


def _entrees(n: int, graine: int):
    hasard = random.Random(graine)
    for _ in range(n):
        yield "".join(
            hasard.choice(JETONS) if hasard.random() < 0.6
            else hasard.choice(string.printable)
            for _ in range(hasard.randint(1, 8)))


@pytest.mark.parametrize("nom", sorted(FONCTIONS))
def test_aucune_entree_ne_fait_fuir_une_exception_etrangere(nom):
    fonction = FONCTIONS[nom]
    for entree in _entrees(3000, graine=20261011):
        try:
            fonction(entree)
        except validators.ValidationError:
            pass
        except Exception as exc:                         # pragma: no cover
            pytest.fail(f"{nom}({entree!r}) a leve {type(exc).__name__}: {exc}")


@pytest.mark.parametrize("entree", [
    "http://[::1", "https://[", "http://[::1]:abc/", "https://='2130706433<]s[.]",
    "http://a]b/", "[::1",
])
def test_les_urls_mal_formees_sont_refusees_proprement(entree):
    with pytest.raises(validators.ValidationError):
        validators.validate_url_ioc(entree)
    with pytest.raises(validators.ValidationError):
        validators.validate_url(entree, resolve_dns=False)


def test_un_nom_refuse_par_le_systeme_de_fichiers_n_est_pas_un_fichier(monkeypatch):
    from pathlib import Path

    def refuse(self):
        raise OSError(22, "nom de fichier invalide")

    monkeypatch.setattr(Path, "exists", refuse)
    assert ioc_detector.detect_type("nom*invalide?") == ioc_detector.IOCType.UNKNOWN
