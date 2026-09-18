"""Malpedia (Fraunhofer FKIE) — reference des familles de malware. Niveau 2.

Malpedia n'indexe pas publiquement les empreintes : sa valeur est
ailleurs. C'est la reference qui permet de rattacher un NOM DE FAMILLE —
« Emotet », « Cobalt Strike » — a sa documentation, a ses alias et aux
groupes qui l'emploient.

Ce connecteur n'est donc pas interroge sur un IOC brut : il enrichit une
famille deja identifiee par MalwareBazaar, ThreatFox ou Hybrid Analysis.
C'est la priorite 2 de la methode de rattachement MITRE (voir
tools/mitre.py) : la famille est un fait rapporte par une source, pas une
deduction du modele de langage.
"""
from __future__ import annotations

import config

import re

from config import IOCType, SourceLevel
from cache.database import get_cache
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.scrapers.base import ScraperConnector

_API = "https://malpedia.caad.fkie.fraunhofer.de/api"
_FAMILY_TTL = 30 * 86400


def _slug(family: str) -> str:
    """Convertit un nom de famille en identifiant Malpedia."""
    clean = re.sub(r"[^a-z0-9]+", "_", family.lower()).strip("_")
    return clean


class MalpediaConnector(ScraperConnector):
    """Interroge Malpedia sur un nom de famille, pas sur une empreinte."""

    name = "malpedia"
    domain = "malpedia.caad.fkie.fraunhofer.de"
    supports = {IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256}
    # Documentation d'une famille de malware : elle ne se perime pas. La
    # description d'Emotet d'il y a six mois vaut celle d'aujourd'hui.
    # 1.0 est donc exact. Voir config.FRESHNESS_EXACT_SOURCES.
    freshness_is_exact = True
    weight = 7
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=2.5)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        # Sans famille connue, ce connecteur n'a rien a dire : il le dit,
        # plutot que de produire un verdict vide qui diluerait le score.
        family = ioc.companions.get("malware_family")
        if not family:
            return self.clean(
                evidence=["Malpedia : aucune famille identifiee a documenter."]
            )

        info = await lookup_family(family, gate)
        if info is INJOIGNABLE:
            return self.down("Malpedia injoignable.")
        if info is None:
            return self.clean(
                evidence=[f"Malpedia : famille « {family} » non repertoriee."]
            )

        return self.ok(
            score=0.7,
            data=info,
            evidence=[
                f"Malpedia : famille « {info['name']} » documentee"
                + (f", alias {', '.join(info['aliases'][:3])}" if info["aliases"] else "")
                + "."
            ],
        )


# Sentinelle : « je n'ai pas pu demander », a ne pas confondre avec
# « j'ai demande et la famille est inconnue ». Le moteur de score traite
# les deux differemment : une source injoignable est exclue du calcul,
# une source qui a repondu « inconnu » pese encore au denominateur. Les
# confondre ferait baisser un score a cause d'une panne reseau.
INJOIGNABLE = object()


async def lookup_family(family: str, gate: TLPGate | None = None):
    """Fiche Malpedia d'une famille de malware.

    Retourne le dictionnaire de la fiche, None si la famille est
    reellement inconnue de Malpedia, ou INJOIGNABLE si la question n'a
    pas pu etre posee.

    Mise en cache 30 jours : la description d'une famille ne change
    pratiquement jamais, et chaque requete evitee est une divulgation
    evitee.
    """
    slug = _slug(family)
    if not slug:
        return None

    cache = get_cache()
    cached = cache.get(slug, "malpedia_family")
    if cached is not None:
        return cached[0]

    res = await client.get(
        f"{_API}/get/family/{slug}", source="malpedia",
        level=SourceLevel.SCRAPING, gate=gate, max_wait=10.0,
    )
    if not res.ok:
        return INJOIGNABLE
    if not isinstance(res.json, dict):
        return INJOIGNABLE

    payload = res.json
    if payload.get("detail") or not payload.get("common_name"):
        return None

    record = {
        "name": sanitize_text(str(payload.get("common_name", family)), max_len=60).text,
        "aliases": [sanitize_text(str(a), max_len=40).text
                    for a in (payload.get("alt_names") or [])][:8],
        "description": sanitize_text(
            str(payload.get("description") or ""), max_len=400).text,
        "attribution": [sanitize_text(str(a), max_len=50).text
                        for a in (payload.get("attribution") or [])][:5],
        "malpedia_url": f"https://malpedia.caad.fkie.fraunhofer.de/details/{slug}",
    }
    cache.set(slug, "malpedia_family", record, ttl=_FAMILY_TTL)
    return record
