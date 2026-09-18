"""RDAP — age d'enregistrement d'un domaine. Niveau 3, sans cle.

Ce que cette source apporte et qu'aucune autre ne donne
-------------------------------------------------------
Les sept sources DOMAIN du projet repondent toutes a la MEME question :
« ce domaine figure-t-il sur une liste ? ». Aucune ne decrit le domaine
lui-meme. Un domaine de phishing enregistre ce matin n'est sur aucune
liste : les sept sont muettes, et le verdict repose sur rien.

RDAP repond a une autre question : « quel age a ce domaine, et dans quel
etat est-il ? ». C'est disponible AVANT toute mise en liste, et un
domaine de moins de trente jours est le marqueur le plus constant des
campagnes jetables.

Pourquoi RDAP et pas WHOIS
--------------------------
RDAP (RFC 7480 a 7484) remplace WHOIS avec une reponse JSON normalisee.
WHOIS renvoie du texte libre dont le format change d'un registre a
l'autre : l'analyser serait un nid a regressions silencieuses.

Ce que ce connecteur ne fait PAS
--------------------------------
Il n'accuse jamais seul. Des millions de domaines legitimes sont crees
chaque mois ; la jeunesse est un signal, pas un verdict. D'ou son
classement dans config.NARROW_COVERAGE_SOURCES : son silence — un domaine
ancien — ne prouve rien et ne doit pas peser plein au denominateur.

Conditions d'usage
------------------
Les conditions RDAP des registres prevoient un etranglement du debit et
interdisent l'interrogation en masse. Notre usage y repond par
construction : une requete par indicateur analyse, jamais d'enumeration.
Le debit declare ci-dessous est volontairement conservateur.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

import config
from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

log = logging.getLogger("threat_intel.rdap")

# Redirecteur communautaire : il connait le serveur de chaque registre et
# evite de tenir la correspondance nous-memes.
REDIRECTEUR = "https://rdap.org/domain/"

# Repli : l'annuaire officiel de l'IANA, qui associe chaque TLD au serveur
# RDAP de son registre. Utilise si le redirecteur est indisponible.
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL_S = 24 * 3600

# Seuils d'age, en jours. Un domaine jeune est suspect ; la suspicion
# decroit vite, parce que la grande majorite des domaines jeunes sont
# parfaitement legitimes.
PALIERS = [
    (7,   0.60, "moins d'une semaine"),
    (30,  0.45, "moins d'un mois"),
    (90,  0.25, "moins de trois mois"),
    (365, 0.10, "moins d'un an"),
]

# Statuts EPP qui signalent une intervention du registre. « hold » retire
# le domaine de la zone DNS : c'est souvent la trace d'un signalement
# d'abus traite.
STATUTS_NOTABLES = {
    "client hold": "retire de la zone DNS par le bureau d'enregistrement",
    "server hold": "retire de la zone DNS par le registre",
    "pending delete": "en cours de suppression",
    "redemption period": "en periode de rachat apres suppression",
}


class _Annuaire:
    """Annuaire IANA des serveurs RDAP, charge une fois par jour."""

    def __init__(self) -> None:
        self.par_tld: dict[str, str] = {}
        self.charge_a: float = 0.0

    @property
    def frais(self) -> bool:
        import time
        return bool(self.par_tld) and (time.time() - self.charge_a) < BOOTSTRAP_TTL_S

    async def serveur(self, tld: str, gate: TLPGate | None) -> str | None:
        import time
        if not self.frais:
            res = await client.get(BOOTSTRAP, source="rdap",
                                   level=SourceLevel.FREE_API, gate=gate,
                                   max_wait=15.0)
            if not res.ok or not isinstance(res.json, dict):
                return None
            table: dict[str, str] = {}
            for entree in res.json.get("services", []):
                if len(entree) < 2 or not entree[1]:
                    continue
                for suffixe in entree[0]:
                    table[suffixe.lower()] = entree[1][0].rstrip("/")
            self.par_tld = table
            self.charge_a = time.time()
            log.info("Annuaire RDAP charge : %d TLD.", len(table))
        return self.par_tld.get(tld.lower())


_ANNUAIRE = _Annuaire()


class RDAPConnector(Connector):
    """Age d'enregistrement et etat d'un domaine, via RDAP."""

    name = "rdap"
    level = SourceLevel.FREE_API
    supports = {IOCType.DOMAIN}

    # Une interrogation RDAP rend l'etat COURANT du registre : il n'y a
    # pas d'observation anterieure a dater. Voir
    # config.FRESHNESS_EXACT_SOURCES.
    freshness_is_exact = True

    weight = 10
    cost = 0
    # Debit volontairement bas : les conditions d'usage des registres
    # prevoient un etranglement et interdisent l'interrogation en masse.
    # Une requete par indicateur, espacee, y repond sans ambiguite.
    rate_limit = config.RateLimit(per_minute=20, min_interval_s=3.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        domaine = ioc.value.strip().rstrip(".").lower()
        corps, erreur = await self._interroger(domaine, gate)

        if erreur == "absent":
            # Le TLD n'expose pas RDAP, ou le domaine n'est pas enregistre.
            # Les deux sont une REPONSE, pas une panne : la source a bien
            # ete consultee et n'a rien a dire.
            return self.clean(evidence=[
                "RDAP : aucun enregistrement publie pour ce domaine "
                "(domaine libre, ou registre sans service RDAP)."])
        if erreur:
            return self.down(erreur)

        evenements = {
            str(e.get("eventAction", "")).lower(): parse_date(e.get("eventDate"))
            for e in (corps.get("events") or [])
            if isinstance(e, dict)
        }
        creation = evenements.get("registration")
        if creation is None:
            return self.clean(evidence=[
                "RDAP : fiche publiee sans date d'enregistrement."])

        age = (datetime.now(timezone.utc) - creation).days
        statuts = [str(s).lower() for s in (corps.get("status") or [])]

        score, note = self._evaluer(age, statuts)
        donnees = {
            "registered_on": creation.date().isoformat(),
            "age_days": age,
            "expires_on": (evenements["expiration"].date().isoformat()
                           if evenements.get("expiration") else None),
            "last_changed": (evenements["last changed"].date().isoformat()
                             if evenements.get("last changed") else None),
            "registrar": self._registrar(corps),
            "status": statuts[:8],
            "nameservers": [
                sanitize_text(str(n.get("ldhName", "")), max_len=80).text
                for n in (corps.get("nameservers") or [])[:6]
                if isinstance(n, dict)
            ],
        }

        if score <= 0.0:
            return self.clean(data=donnees, evidence=[note])
        return self.ok(score=score, data=donnees, evidence=[note])

    # -- interrogation -------------------------------------------------
    async def _interroger(self, domaine: str, gate):
        """Redirecteur d'abord, annuaire IANA en repli."""
        res = await client.get(REDIRECTEUR + domaine, source=self.name,
                               level=self.level, gate=gate, max_wait=15.0)
        if res.status == 404:
            return None, "absent"
        if res.ok and isinstance(res.json, dict):
            return res.json, None

        # Repli : on demande a l'IANA quel serveur sert ce TLD, et on
        # l'interroge directement. Un redirecteur indisponible ne doit pas
        # priver l'analyse d'un signal que le registre publie.
        tld = domaine.rsplit(".", 1)[-1] if "." in domaine else ""
        if not tld:
            return None, "absent"
        serveur = await _ANNUAIRE.serveur(tld, gate)
        if not serveur:
            return None, "absent"

        res = await client.get(f"{serveur}/domain/{domaine}", source=self.name,
                               level=self.level, gate=gate, max_wait=15.0)
        if res.status == 404:
            return None, "absent"
        if res.ok and isinstance(res.json, dict):
            return res.json, None
        return None, res.error or "RDAP injoignable."

    # -- evaluation ----------------------------------------------------
    @staticmethod
    def _evaluer(age_jours: int, statuts: list[str]) -> tuple[float, str]:
        """Score et sa justification. Jamais un verdict a lui seul."""
        retenus = [libelle for cle, libelle in STATUTS_NOTABLES.items()
                   if any(cle in s for s in statuts)]

        for seuil, score, libelle in PALIERS:
            if age_jours < seuil:
                note = (f"RDAP : domaine enregistre il y a {age_jours} jour(s) "
                        f"— {libelle}. Un domaine jeune est un signal, pas une "
                        f"preuve : la plupart sont legitimes.")
                if retenus:
                    note += f" Statut du registre : {retenus[0]}."
                    score = min(1.0, score + 0.15)
                return score, note

        note = (f"RDAP : domaine enregistre il y a {age_jours} jour(s) "
                f"({age_jours / 365.25:.1f} an(s)) — anciennete sans signal.")
        if retenus:
            # Un domaine ancien mais retire de la zone est un cas a part :
            # l'anciennete ne rassure plus si le registre est intervenu.
            return 0.35, (f"RDAP : domaine ancien ({age_jours} jours) mais "
                          f"{retenus[0]} — intervention du registre.")
        return 0.0, note

    @staticmethod
    def _registrar(corps: dict) -> str | None:
        """Nom du bureau d'enregistrement, s'il est publie."""
        for entite in corps.get("entities") or []:
            if not isinstance(entite, dict):
                continue
            roles = [str(r).lower() for r in (entite.get("roles") or [])]
            if "registrar" not in roles:
                continue
            carte = entite.get("vcardArray") or []
            if len(carte) > 1:
                for champ in carte[1]:
                    if isinstance(champ, list) and champ and champ[0] == "fn":
                        return sanitize_text(str(champ[3]), max_len=80).text
        return None
