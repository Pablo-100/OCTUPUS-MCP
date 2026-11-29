"""Identification de l'appelant de l'API SOC.

Trois situations, dans cet ordre :

  1. un JETON valide (Authorization: Bearer ... ou X-Octupus-Token) : l'acteur
     est celui du jeton — un jeton par analyste ou par integration, de sorte
     que l'audit dise QUI a fait quoi ;
  2. aucun jeton, mais l'appel vient du poste lui-meme (nom d'hote de
     bouclage, deja filtre par le middleware du tableau de bord) : acteur
     « local », eventuellement precise par l'en-tete X-Analyst que pose
     l'interface. Ce nom est declaratif, pas authentifie : il distingue deux
     analystes de bonne foi sur un meme poste, il n'est pas une preuve ;
  3. sinon, rien : l'appelant n'est pas identifie.

Un client DISTANT (autre nom d'hote que le bouclage) n'a que la voie 1.
"""
from __future__ import annotations

import re

from aiohttp import web

from soc import settings

_RE_NOM = re.compile(r"[^\w.@ -]")

# Cle typee quand aiohttp la propose (>= 3.11), simple chaine sinon.
try:
    CLE_ACTEUR = web.RequestKey("acteur", str)
except AttributeError:                      # pragma: no cover
    CLE_ACTEUR = "acteur"


def acteur_du_jeton(request: web.Request) -> str | None:
    brut = request.headers.get("Authorization", "")
    if brut.lower().startswith("bearer "):
        jeton = brut[7:].strip()
    else:
        jeton = request.headers.get("X-Octupus-Token", "").strip()
    return settings.acteur_du_jeton(jeton) if jeton else None


def acteur_local(request: web.Request) -> str:
    nom = _RE_NOM.sub("", request.headers.get("X-Analyst", "")).strip()[:40]
    return f"local:{nom}" if nom else "local"
