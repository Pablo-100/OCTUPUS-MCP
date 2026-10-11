"""Passive DNS — correlation d'infrastructure. Niveau 3, sans cle.

Ce que cette source apporte
---------------------------
Toutes les autres sources DOMAIN disent si un domaine figure sur une
liste. Celle-ci dit vers QUOI il a pointe, et QUAND. C'est le seul signal
RELATIONNEL du projet : decouvrir qu'un domaine inconnu a resolu vers une
adresse deja classee comme serveur de commande est un fait dur, qui ne
depend d'aucune liste ou ce domaine figurerait.

Le risque du CDN, et pourquoi il n'est pas theorique
----------------------------------------------------
Un domaine populaire resout vers Cloudflare, Akamai, Fastly — et des
millions de domaines legitimes partagent ces memes adresses. Correler
naivement ferait de chaque site derriere un CDN un voisin de tout ce qui
s'y heberge, y compris du pire. Ce serait une usine a faux positifs.

QUATRE GARDE-FOUS, tous obligatoires. Le poids 12 de cette source en
depend : sans l'un d'eux, il retomberait a 7.

  a. Les adresses appartenant a une plage allowlistee sont ECARTEES avant
     toute correlation (config.ALLOWLIST_NETWORKS). C'est la parade CDN.
  b. Un CHEVAUCHEMENT TEMPOREL est exige : le domaine doit avoir resolu
     vers l'adresse pendant que celle-ci etait listee. Deux usages
     successifs d'une meme adresse a six mois d'ecart ne se correlent pas.
  c. Seules les sources CUREES servent de reference — feeds verifies a la
     main, jamais de la reputation brute. Une adresse « mal notee » ne
     suffit pas ; il faut qu'elle soit repertoriee.
  d. Toute correlation produit une ligne de preuve nommant l'adresse, la
     fenetre temporelle et la source du classement. Jamais un score
     implicite : un analyste doit pouvoir refaire le raisonnement.

Conditions d'usage
------------------
L'API publique de Mnemonic n'annonce aucun quota dans ses en-tetes. On ne
decouvrirait donc sa limite qu'en la heurtant : le debit est volontairement
bas, et la pagination est bornee explicitement (l'API renvoie 25 reponses
par page, et jusqu'a plusieurs dizaines au total).
"""
from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta, timezone

import config
from config import IOCType, SourceLevel
from core.http_client import client
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector

log = logging.getLogger("threat_intel.passivedns")

BASE = "https://api.mnemonic.no/pdns/v3"

# L'API pagine par 25. On borne explicitement plutot que de suivre les
# pages jusqu'au bout : un domaine tres actif peut en compter beaucoup, et
# les resolutions les plus recentes sont les plus utiles.
TAILLE_PAGE = 100
MAX_PAGES = 2
MAX_RESOLUTIONS = TAILLE_PAGE * MAX_PAGES

# Garde-fou (b). Deux usages successifs d'une meme adresse separes de plus
# de cette duree ne se correlent pas : l'adresse a pu changer de main.
FENETRE_CHEVAUCHEMENT = timedelta(days=30)

# Seuls les enregistrements d'adresse nous interessent pour la
# correlation d'infrastructure.
TYPES_ADRESSE = {"a", "aaaa"}


class PassiveDNSConnector(Connector):
    """Historique de resolution, et correlation avec les feeds cures."""

    name = "passivedns"
    level = SourceLevel.FREE_API
    # DOMAINES seulement. Pour une adresse, la « correlation » consistait a
    # relire le classement de CETTE adresse dans Feodo et Spamhaus — deja
    # compte par ces deux feeds — et a le presenter comme une preuve
    # relationnelle independante, de poids 12. Une meme listing comptee deux
    # fois ; en plus de quatre requetes de 4 s (16 s) pour rien.
    supports = {IOCType.DOMAIN}

    weight = 12
    cost = 0
    # Quota inconnu : aucun en-tete ne l'annonce. On se tient donc loin de
    # toute limite plausible plutot que de la decouvrir en la heurtant.
    rate_limit = config.RateLimit(per_minute=10, min_interval_s=4.0)

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        resolutions, erreur = await self._lire(ioc.value, gate)
        if erreur:
            return self.down(erreur)
        if not resolutions:
            return self.clean(evidence=[
                "Passive DNS : aucune resolution historique connue."])

        # Garde-fou (a) : les plages allowlistees sortent AVANT toute
        # correlation. Un domaine derriere Cloudflare ne doit pas heriter
        # du voisinage de Cloudflare.
        retenues, ecartees = [], []
        for r in resolutions:
            if self._allowlistee(r["adresse"]):
                ecartees.append(r["adresse"])
            else:
                retenues.append(r)

        correlations = self._correler(retenues)

        donnees = {
            "resolutions": len(resolutions),
            "addresses": sorted({r["adresse"] for r in retenues})[:20],
            "cdn_excluded": sorted(set(ecartees))[:10],
            "cdn_excluded_count": len(set(ecartees)),
            "first_seen": min((r["debut"] for r in resolutions if r["debut"]),
                              default=None),
            "last_seen": max((r["fin"] for r in resolutions if r["fin"]),
                             default=None),
            "correlations": correlations,
            "truncated": len(resolutions) >= MAX_RESOLUTIONS,
        }
        donnees = {k: (v.isoformat() if isinstance(v, datetime) else v)
                   for k, v in donnees.items()}

        if not correlations:
            note = (f"Passive DNS : {len(resolutions)} resolution(s) connue(s), "
                    f"aucune vers une adresse repertoriee par une source curee.")
            if ecartees:
                note += (f" {len(set(ecartees))} adresse(s) de CDN ou "
                         f"d'infrastructure connue ecartee(s) de la correlation.")
            return self.clean(data=donnees, evidence=[note])

        # Garde-fou (d) : une ligne de preuve par correlation, nommant
        # l'adresse, la fenetre et la source du classement.
        preuves = [c["evidence"] for c in correlations]
        # Plus il y a de correlations independantes, plus le faisceau est
        # solide — mais le score reste borne : c'est un indice
        # d'infrastructure, pas un verdict de moteur.
        score = min(0.85, 0.45 + 0.20 * (len(correlations) - 1))
        return self.ok(score=score, data=donnees, evidence=preuves)

    # -- lecture ------------------------------------------------------
    async def _lire(self, valeur: str, gate):
        """Historique de resolution, pagine et borne."""
        resolutions, decalage = [], 0
        for _ in range(MAX_PAGES):
            res = await client.get(
                f"{BASE}/{valeur}", source=self.name, level=self.level,
                gate=gate, max_wait=20.0,
                params={"limit": TAILLE_PAGE, "offset": decalage},
                headers={"Accept": "application/json"},
            )
            if not res.ok:
                if resolutions:
                    break          # on garde ce qu'on a deja obtenu
                return [], res.error or "Passive DNS injoignable."

            corps = res.json if isinstance(res.json, dict) else {}
            lot = corps.get("data") or []
            for entree in lot:
                lu = self._normaliser(entree)
                if lu:
                    resolutions.append(lu)

            total = corps.get("count") or 0
            decalage += TAILLE_PAGE
            if decalage >= total or len(resolutions) >= MAX_RESOLUTIONS:
                break
        return resolutions[:MAX_RESOLUTIONS], None

    @staticmethod
    def _normaliser(entree: dict) -> dict | None:
        """Une resolution utilisable, ou None."""
        if not isinstance(entree, dict):
            return None
        if str(entree.get("rrtype", "")).lower() not in TYPES_ADRESSE:
            return None
        adresse = str(entree.get("answer") or "").strip()
        try:
            ipaddress.ip_address(adresse)
        except ValueError:
            return None

        def _date(cle):
            brut = entree.get(cle)
            if not brut:
                return None
            try:
                # Mnemonic horodate en millisecondes depuis l'epoque.
                return datetime.fromtimestamp(float(brut) / 1000.0,
                                              tz=timezone.utc)
            except (TypeError, ValueError, OSError, OverflowError):
                return None

        return {
            "adresse": adresse,
            "debut": _date("firstSeenTimestamp"),
            "fin": _date("lastSeenTimestamp"),
        }

    # -- garde-fous ---------------------------------------------------
    @staticmethod
    def _allowlistee(adresse: str) -> bool:
        """Garde-fou (a) — parade CDN.

        Des millions de domaines legitimes partagent les adresses de
        Cloudflare ou d'Akamai. Les correler ferait de chacun le voisin de
        tout ce qui s'y heberge.
        """
        from core import validators
        return validators.is_allowlisted_ip(adresse)

    def _correler(self, resolutions: list[dict]) -> list[dict]:
        """Garde-fous (b), (c) et (d).

        Le croisement se fait contre les feeds CURES, qui sont locaux :
        aucun cout reseau, et des listes verifiees a la main plutot que de
        la reputation brute.
        """
        from tools import feeds

        trouvees: list[dict] = []
        vues: set[str] = set()

        for r in resolutions:
            adresse = r["adresse"]
            if adresse in vues:
                continue

            classement = feeds.classement_cure(adresse)
            if classement is None:
                continue

            # Garde-fou (b) : chevauchement temporel. Sans lui, on
            # correlerait une resolution d'il y a deux ans avec un
            # classement d'aujourd'hui.
            if not self._chevauche(r, classement.get("observed_at")):
                log.debug("Correlation ecartee pour %s : pas de chevauchement.",
                          adresse)
                continue

            vues.add(adresse)
            fenetre = self._fenetre(r)
            trouvees.append({
                "address": adresse,
                "window": fenetre,
                "source": classement["source"],
                "detail": sanitize_text(classement.get("detail", ""),
                                        max_len=120).text,
                # Garde-fou (d) : la preuve nomme l'adresse, la fenetre et
                # la source. Un analyste doit pouvoir refaire le
                # raisonnement sans nous croire sur parole.
                "evidence": (
                    f"Passive DNS : ce domaine a resolu vers {adresse} "
                    f"({fenetre}), adresse repertoriee par "
                    f"{classement['source']} — {classement.get('detail', '')}"
                ).strip().rstrip("—").strip(),
            })
        return trouvees

    @staticmethod
    def _chevauche(resolution: dict, classe_le) -> bool:
        """Garde-fou (b) — le domaine a-t-il pointe la pendant le listing ?

        Sans date de classement, on exige que la resolution soit RECENTE :
        une adresse listee aujourd'hui et abandonnee il y a deux ans ne
        dit rien du domaine.
        """
        fin = resolution.get("fin") or resolution.get("debut")
        if fin is None:
            return False
        if classe_le is None:
            return (datetime.now(timezone.utc) - fin) <= FENETRE_CHEVAUCHEMENT
        debut = resolution.get("debut") or fin
        return (debut - FENETRE_CHEVAUCHEMENT) <= classe_le <= (
            fin + FENETRE_CHEVAUCHEMENT)

    @staticmethod
    def _fenetre(resolution: dict) -> str:
        d, f = resolution.get("debut"), resolution.get("fin")
        if d and f:
            return f"du {d.date()} au {f.date()}"
        if f:
            return f"vu le {f.date()}"
        return "fenetre inconnue"
