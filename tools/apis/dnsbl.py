"""Listes noires interrogees directement par DNS — niveau 3, sans cle.

Pourquoi ce connecteur existe
-----------------------------
Le cahier des charges prevoyait IPVoid et MXToolbox, deux sites qui
agregent des listes noires et publient un compteur « n / m ». Tous deux
refusent desormais l'acces automatise : IPVoid exige un jeton de
formulaire, MXToolbox repond 401.

Or ces sites ne font qu'interroger des DNSBL — des listes noires publiees
comme zones DNS. On peut le faire directement, et c'est strictement
meilleur : aucune page a analyser donc rien qui casse quand la mise en
page change, reponse en quelques dizaines de millisecondes, protocole
prevu pour cet usage, et l'on sait QUELLE liste a repondu au lieu d'un
compteur agrege opaque.

Mecanisme : pour verifier 45.33.32.156 dans `zen.spamhaus.org`, on resout
`156.32.33.45.zen.spamhaus.org`. Une reponse signifie « inscrite ».

Pourquoi un resolveur explicite
-------------------------------
socket.getaddrinfo emploie le resolveur du systeme, et c'est precisement
ce qu'il ne faut pas ici. Trois obstacles, tous rencontres en conditions
reelles :

  * un reseau d'etablissement derriere un portail captif ne resout pas
    ces zones du tout ;
  * Spamhaus REFUSE les requetes venant des gros resolveurs publics et
    repond 127.255.255.254 — un code de refus, pas un classement ;
  * confondre « refusee » et « absente » produirait un faux verdict de
    benignite, exactement l'erreur que le projet cherche a eviter.

Le connecteur essaie donc plusieurs resolveurs, distingue le refus de
l'absence, et n'accorde a une zone le statut « propre » que si elle a
reellement repondu.
"""
from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor

import config
from config import IOCType, SourceLevel
from core.models import IOC, SourceResult
from core.rate_limiter import QuotaExceeded, limiter
from core.tlp import TLPGate
from tools.apis.base import Connector

log = logging.getLogger("threat_intel.dnsbl")

# Zones interrogeables pour un usage non commercial et a faible volume.
# Le poids reflete la reputation de la liste.
#
# SORBS (dnsbl.sorbs.net) a ete retiree : le service a ferme en 2024 et la
# zone ne liste plus meme l'adresse de test universelle 127.0.0.2. Elle
# repondait « absente » a tout, et gonflait donc le compte des listes
# « ayant repondu » avec un silence qui ne vaut rien.
ZONES = [
    ("zen.spamhaus.org",       "Spamhaus ZEN",        1.00),
    ("bl.spamcop.net",         "SpamCop",             0.85),
    ("b.barracudacentral.org", "Barracuda",           0.80),
    ("bl.blocklist.de",        "Blocklist.de",        0.75),
    ("all.s5h.net",            "s5h",                 0.60),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT niveau 1", 0.45),
]

# Codes signifiant « requete refusee » et non « adresse inscrite ».
# 127.255.255.254 : resolveur public non autorise (Spamhaus).
# 127.255.255.252/255 : volume excessif, ou zone desactivee.
_CODES_DE_REFUS = {
    "127.255.255.250", "127.255.255.251", "127.255.255.252",
    "127.255.255.253", "127.255.255.254", "127.255.255.255",
}

_TIMEOUT_S = 4.0

# Un seul groupe de fils pour toutes les interrogations : en creer un par
# nom (six par adresse) coutait plus que la resolution d'une zone absente.
# Dimensionne pour interroger toutes les zones ET tous les resolveurs a la
# fois, sans que les zones s'attendent entre elles.
_FILS = ThreadPoolExecutor(
    max_workers=max(8, len(ZONES) * len(config.DNSBL_RESOLVERS)),
    thread_name_prefix="dnsbl")

# Statuts internes d'une interrogation de zone
_INSCRITE, _ABSENTE, _REFUSEE, _MUETTE = "inscrite", "absente", "refusee", "muette"


def _interroge_un(nom: str, serveurs) -> tuple[str, list[str]]:
    """Interroge UN resolveur. -> (statut, codes utiles)."""
    import dns.exception
    import dns.resolver

    resolveur = dns.resolver.Resolver(configure=(serveurs is None))
    if serveurs:
        resolveur.nameservers = list(serveurs)
    resolveur.timeout = _TIMEOUT_S
    resolveur.lifetime = _TIMEOUT_S

    try:
        reponse = resolveur.resolve(nom, "A")
    except dns.resolver.NXDOMAIN:
        return _ABSENTE, []
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return _MUETTE, []
    except (dns.exception.Timeout, Exception):
        return _MUETTE, []

    codes = sorted({r.address for r in reponse})
    utiles = [c for c in codes if c not in _CODES_DE_REFUS]
    if utiles:
        return _INSCRITE, utiles
    return _REFUSEE, []          # refus explicite du resolveur


def _interroge(nom: str) -> tuple[str, list[str]]:
    """Resout un nom sur TOUS les resolveurs configures, en parallele.

    Retourne (statut, codes). Une inscription sur UN resolveur suffit ;
    sinon « absente » l'emporte sur « refusee », elle-meme sur « muette ».

    Les resolveurs etaient interroges l'un apres l'autre, et une adresse
    PROPRE (la reponse la plus courante : NXDOMAIN) les parcourait donc tous
    les trois a la suite pour chacune des sept listes. La reponse ne depend
    pas de l'ordre, seulement de leur ensemble : les interroger ensemble
    ramene la latence de la somme au maximum — de plus de quatre secondes a
    environ une seconde et demie, mesure sur une adresse propre. Le nombre de
    requetes emises, et donc ce qui est divulgue a chaque resolveur, ne change
    pas.
    """
    if importlib.util.find_spec("dns") is None:      # dnspython absent
        return _MUETTE, []

    reponses = list(_FILS.map(lambda s: _interroge_un(nom, s),
                              list(config.DNSBL_RESOLVERS)))

    for statut, codes in reponses:           # ordre de preference conserve
        if statut == _INSCRITE:
            return _INSCRITE, codes
    for statut in (_ABSENTE, _REFUSEE):
        if any(r[0] == statut for r in reponses):
            return statut, []
    return _MUETTE, []


class DNSBLConnector(Connector):
    """Interroge les listes noires publiees en zones DNS."""

    name = "dnsbl"
    level = SourceLevel.FREE_API
    supports = {IOCType.IP}
    # Agrege sept listes noires interrogees par DNS : plus qu'une
    # source unique, moins qu'un moteur multi-editeurs.
    # Une requete DNS en direct : la reponse EST l'etat courant de la
    # liste. Il n'y a pas d'observation anterieure a dater, et 1.0 est un
    # fait, pas une hypothese. Voir config.FRESHNESS_EXACT_SOURCES.
    freshness_is_exact = True
    weight = 12
    cost = 0
    rate_limit = config.RateLimit(min_interval_s=0.3)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        try:
            addr = ipaddress.ip_address(ioc.value)
        except ValueError:
            return self.clean()

        if addr.version != 4:
            return self.clean(
                evidence=["DNSBL : les listes interrogees ne couvrent que l'IPv4."]
            )

        inverse = ".".join(reversed(ioc.value.split(".")))

        # Ce connecteur ne passe pas par core/http_client (le protocole est
        # DNS), donc ni le debit ni le journal de quotas ne s'appliquaient :
        # un lot de 500 adresses emettait des milliers de requetes DNS en
        # rafale vers des listes qui plafonnent le volume. Une reservation
        # par indicateur retablit la cadence declaree dans config.
        try:
            await limiter.acquire(self.name, max_wait=10.0)
        except QuotaExceeded as exc:
            return self.down(str(exc), kind="quota_exceeded")

        async def une_zone(zone: str, libelle: str, poids: float) -> dict:
            statut, codes = await asyncio.to_thread(_interroge, f"{inverse}.{zone}")
            return {"zone": zone, "liste": libelle, "poids": poids,
                    "statut": statut, "codes": codes}

        resultats = [
            r for r in await asyncio.gather(
                *(une_zone(z, l, p) for z, l, p in ZONES),
                return_exceptions=True)
            if isinstance(r, dict)
        ]

        inscriptions = [r for r in resultats if r["statut"] == _INSCRITE]
        absences = [r for r in resultats if r["statut"] == _ABSENTE]
        refus = [r for r in resultats if r["statut"] in (_REFUSEE, _MUETTE)]

        data = {
            "listed_count": len(inscriptions),
            "answered_count": len(inscriptions) + len(absences),
            "refused_count": len(refus),
            "checked_total": len(ZONES),
            "listings": [
                {"liste": r["liste"], "zone": r["zone"], "codes": r["codes"]}
                for r in inscriptions
            ],
            "refused_zones": [r["liste"] for r in refus],
        }

        # Aucune zone n'a repondu : ce n'est pas un verdict de benignite,
        # c'est une absence d'information. La source se declare muette
        # plutot que de faire croire a une adresse propre.
        if not inscriptions and not absences:
            return self.down(
                "Aucune liste n'a repondu — resolveur DNS incapable de servir "
                "ces zones, ou requetes refusees. Voir config.DNSBL_RESOLVERS."
            )

        if not inscriptions:
            note = (f"DNSBL : absente des {len(absences)} liste(s) noire(s) "
                    "ayant repondu")
            if refus:
                note += f" ({len(refus)} n'ont pas repondu)"
            return self.clean(data=data, evidence=[note + "."])

        # Le score suit la reputation de la liste la plus fiable ayant
        # repondu, majore par la convergence : figurer sur cinq listes est
        # plus probant que sur une seule.
        meilleur = max(r["poids"] for r in inscriptions)
        convergence = min(0.25, 0.06 * (len(inscriptions) - 1))
        score = min(1.0, meilleur * 0.75 + convergence)

        noms = ", ".join(r["liste"] for r in inscriptions[:4])
        return self.ok(
            score=score,
            data=data,
            mitre=["T1583"],   # Acquisition d'infrastructure
            evidence=[
                f"DNSBL : inscrite sur {len(inscriptions)} liste(s) noire(s) "
                f"sur {len(inscriptions) + len(absences)} ayant repondu — {noms}."
            ],
        )
