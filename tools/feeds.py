"""Feeds locaux — niveau 1 d'interrogation.

Ces sources sont telechargees en bloc par scripts/bootstrap.py, puis
consultees hors ligne. Elles presentent trois avantages decisifs :

  * cout nul et reponse instantanee ;
  * disponibilite sans reseau, donc socle du mode degrade ;
  * DISCRETION — recuperer un flux entier ne revele aucun interet pour un
    indicateur particulier, contrairement a une requete ciblee. A verdict
    equivalent, une reponse obtenue ici est preferable a une reponse
    obtenue par interrogation d'une API.

Les index sont charges paresseusement et gardes en memoire : un lot de
cinq cents indicateurs ne relit pas les fichiers cinq cents fois.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config
from config import IOCType, SourceLevel
from core.models import IOC, SourceResult
from core.sanitizer import sanitize_text
from core.tlp import TLPGate
from tools.apis.base import Connector, parse_date

log = logging.getLogger("threat_intel.feeds")


# ---------------------------------------------------------------------
# Chargement des index
# ---------------------------------------------------------------------
class FeedIndex:
    """Index en memoire d'un feed local, recharge si le fichier change."""

    def __init__(self, path: Path, loader) -> None:
        self.path = path
        self._loader = loader
        self._data: Any = None
        self._mtime: float | None = None

    @property
    def available(self) -> bool:
        return self.path.exists() and self.path.stat().st_size > 0

    def get(self) -> Any:
        if not self.available:
            return None
        mtime = self.path.stat().st_mtime
        if self._data is None or self._mtime != mtime:
            try:
                self._data = self._loader(self.path)
                self._mtime = mtime
            except Exception as exc:
                log.warning("Feed %s illisible : %s", self.path.name, exc)
                return None
        return self._data

    def observed_at(self):
        """Date de derniere mise a jour du fichier de feed.

        Un feed ne contient que des entrees vivantes : sa date de
        fraicheur est donc celle du telechargement, pas une hypothese.
        Sans cette methode, une correspondance Spamhaus etait traitee
        comme observee a l'instant, quel que soit l'age du fichier.
        """
        if not self.available:
            return None
        return datetime.fromtimestamp(self.path.stat().st_mtime, tz=timezone.utc)

    def age_days(self) -> float | None:
        if not self.available:
            return None
        return (datetime.now().timestamp() - self.path.stat().st_mtime) / 86400.0


def _load_feodo(path: Path) -> dict[str, dict]:
    """Feodo Tracker : serveurs de commande et controle de botnets."""
    out: dict[str, dict] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(l for l in fh if not l.lstrip().startswith("#"))
        for row in reader:
            if len(row) < 6:
                continue
            first_seen, ip, port, status, last_online, malware = row[:6]
            ip = ip.strip()
            if not ip or ip == "dst_ip":
                continue
            out[ip] = {
                "first_seen": first_seen.strip(),
                "port": port.strip(),
                "status": status.strip(),
                "last_online": last_online.strip(),
                "malware": malware.strip(),
            }
    return out


def _load_spamhaus(path: Path) -> list[tuple]:
    """Spamhaus DROP : plages reseau entierement compromises."""
    nets = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split(";", 1)[0].strip()
        if not line:
            continue
        try:
            nets.append((ipaddress.ip_network(line, strict=False), line))
        except ValueError:
            continue
    if not nets:
        # Un fichier sans une seule plage valide n'est pas « un feed vide » :
        # c'est un fichier corrompu (page d'erreur enregistree a la place du
        # flux). Le lire comme vide ferait repondre « aucune plage
        # correspondante » a TOUT, en silence.
        raise ValueError("aucune plage reseau lisible")
    return nets


def _load_urlhaus_csv(path: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(l for l in fh if not l.lstrip().startswith("#"))
        for row in reader:
            if len(row) < 7:
                continue
            _id, added, url, status, _last, threat, tags = row[:7]
            url = url.strip().strip('"')
            if not url or url == "url":
                continue
            out[url] = {"date_added": added.strip(), "url_status": status.strip(),
                        "threat": threat.strip(), "tags": tags.strip()}
    return out


def _load_bazaar_csv(path: Path) -> dict[str, dict]:
    """Index MalwareBazaar par SHA-256, MD5 et SHA-1."""
    out: dict[str, dict] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(l for l in fh if not l.lstrip().startswith("#"))
        for row in reader:
            if len(row) < 9:
                continue
            first_seen = row[0].strip().strip('"')
            sha256, md5, sha1 = (row[1].strip().strip('" '),
                                 row[2].strip().strip('" '),
                                 row[3].strip().strip('" '))
            signature = row[8].strip().strip('"') if len(row) > 8 else ""
            file_type = row[6].strip().strip('"') if len(row) > 6 else ""
            record = {"first_seen": first_seen, "signature": signature,
                      "file_type": file_type, "sha256": sha256}
            for h in (sha256, md5, sha1):
                if h and len(h) in (32, 40, 64):
                    out[h.lower()] = record
    return out


def _load_kev(path: Path) -> dict[str, dict]:
    """Catalogue CISA des vulnerabilites activement exploitees."""
    payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: dict[str, dict] = {}
    for entry in payload.get("vulnerabilities", []):
        cve = str(entry.get("cveID", "")).upper()
        if cve:
            out[cve] = {
                "vendor": entry.get("vendorProject", ""),
                "product": entry.get("product", ""),
                "name": entry.get("vulnerabilityName", ""),
                "date_added": entry.get("dateAdded", ""),
                "ransomware": entry.get("knownRansomwareCampaignUse", "Unknown"),
            }
    return out


def _load_exploitdb(path: Path) -> dict[str, list[str]]:
    """Index Exploit-DB par CVE : existe-t-il un exploit public ?"""
    out: dict[str, list[str]] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            codes = (row.get("codes") or "").upper()
            for token in codes.replace(";", " ").split():
                if token.startswith("CVE-"):
                    out.setdefault(token, []).append(row.get("id", ""))
    return out


FEODO = FeedIndex(config.FEED_FILES["feodo"], _load_feodo)
SPAMHAUS = FeedIndex(config.FEED_FILES["spamhaus_drop"], _load_spamhaus)
URLHAUS_CSV = FeedIndex(config.FEED_FILES["urlhaus"], _load_urlhaus_csv)
BAZAAR_CSV = FeedIndex(config.FEED_FILES["malwarebazaar"], _load_bazaar_csv)
EXPLOITDB = FeedIndex(config.DATA_DIR / "exploitdb.csv", _load_exploitdb)
KEV = FeedIndex(config.DATA_DIR / "cisa_kev.json", _load_kev)


def feed_status() -> dict[str, dict]:
    """Etat des feeds : presents ? de quand datent-ils ?

    Sert au mode degrade, qui doit afficher l'age exact de chaque source.
    """
    out = {}
    for name, index in (
        ("feodo", FEODO), ("spamhaus", SPAMHAUS), ("urlhaus", URLHAUS_CSV),
        ("malwarebazaar", BAZAAR_CSV), ("exploitdb", EXPLOITDB), ("cisa_kev", KEV),
    ):
        age = index.age_days()
        out[name] = {
            "available": index.available,
            "path": str(index.path),
            "age_days": round(age, 2) if age is not None else None,
            "stale": age is not None and age > 7,
        }
    return out


# ---------------------------------------------------------------------
# Connecteurs
# ---------------------------------------------------------------------
class FeodoFeedConnector(Connector):
    """Feodo Tracker — liste curee, taux de faux positifs tres faible."""

    name = "feodo"
    level = SourceLevel.LOCAL_FEED
    supports = {IOCType.IP}
    weight = 20
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        index = FEODO.get()
        if index is None:
            return self.down("Feed Feodo absent — lancer scripts/bootstrap.py.")

        hit = index.get(ioc.value)
        if not hit:
            return self.clean(evidence=["Feodo : adresse absente de la liste."])

        online = hit.get("status", "").lower() == "online"
        malware = sanitize_text(hit.get("malware", ""), max_len=40).text

        # Datation : c'est la DERNIERE activite observee qui compte, pas la
        # premiere. Dater sur first_seen appliquerait une demi-vie de 3 jours
        # a la date de decouverte : un serveur de commande et controle
        # repertorie depuis six mois et toujours actif verrait son signal
        # reduit a zero, ce qui est exactement l'inverse du verdict correct.
        #
        # Un feed cure ne publie que des entrees vivantes : une entree
        # marquee « online » dans le flux telecharge aujourd'hui constitue
        # une observation du jour, d'ou observed_at=None (fraicheur 1,0).
        observed = None if online else parse_date(
            hit.get("last_online") or hit.get("first_seen")
        )

        return self.ok(
            score=0.95 if online else 0.8,
            observed_at=observed,
            data={"malware_family": malware, "c2_port": hit.get("port"),
                  "c2_status": hit.get("status"), "last_online": hit.get("last_online")},
            mitre=["T1071", "T1105"],  # C2 sur protocole applicatif, transfert d'outil
            evidence=[
                f"Feodo Tracker : serveur de commande et controle "
                f"{'actif' if online else 'connu'}"
                + (f" pour {malware}" if malware else "")
                + (f", port {hit.get('port')}" if hit.get("port") else "") + "."
            ],
        )


class SpamhausFeedConnector(Connector):
    """Spamhaus DROP — plages reseau entierement compromises."""

    name = "spamhaus"
    level = SourceLevel.LOCAL_FEED
    supports = {IOCType.IP}
    weight = 20
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        nets = SPAMHAUS.get()
        if nets is None:
            return self.down("Feed Spamhaus absent — lancer scripts/bootstrap.py.")

        try:
            addr = ipaddress.ip_address(ioc.value)
        except ValueError:
            return self.clean()

        for net, label in nets:
            if addr.version == net.version and addr in net:
                return self.ok(
                    score=0.9,
                    observed_at=SPAMHAUS.observed_at(),
                    data={"network": str(net), "listing": label},
                    evidence=[
                        f"Spamhaus DROP : l'adresse appartient a la plage {net}, "
                        "declaree entierement compromise."
                    ],
                )
        return self.clean(evidence=["Spamhaus DROP : aucune plage correspondante."])


class URLhausFeedConnector(Connector):
    """URLhaus — copie locale du flux d'URLs malveillantes recentes."""

    name = "urlhaus"
    level = SourceLevel.LOCAL_FEED
    supports = {IOCType.URL}
    weight = 20
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        index = URLHAUS_CSV.get()
        if index is None:
            return self.down("Feed URLhaus absent — lancer scripts/bootstrap.py.")

        hit = index.get(ioc.value) or index.get(ioc.value.rstrip("/"))
        if not hit:
            return self.clean(evidence=["URLhaus (local) : URL absente du flux."])

        online = hit.get("url_status", "").lower() == "online"
        threat = sanitize_text(hit.get("threat", ""), max_len=40).text
        # Meme raisonnement que pour Feodo : une URL encore active dans le
        # flux du jour est une observation du jour.
        return self.ok(
            score=0.95 if online else 0.7,
            observed_at=None if online else parse_date(hit.get("date_added")),
            data={"threat": threat, "url_status": hit.get("url_status"),
                  "tags": hit.get("tags", "")},
            mitre=["T1105"],
            evidence=[
                f"URLhaus (flux local) : {threat or 'URL malveillante'}, "
                f"statut {hit.get('url_status') or 'inconnu'}."
            ],
        )


class MalwareBazaarFeedConnector(Connector):
    """MalwareBazaar — copie locale de l'index d'empreintes recentes."""

    name = "malwarebazaar"
    level = SourceLevel.LOCAL_FEED
    supports = {IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256}
    weight = 20
    cost = 0

    async def _fetch(self, ioc: IOC, gate: TLPGate | None) -> SourceResult:
        index = BAZAAR_CSV.get()
        if index is None:
            return self.down("Feed MalwareBazaar absent — lancer scripts/bootstrap.py.")

        hit = index.get(ioc.value.lower())
        if not hit:
            return self.clean(evidence=["MalwareBazaar (local) : empreinte absente du flux."])

        signature = sanitize_text(hit.get("signature", ""), max_len=40).text
        return self.ok(
            score=0.92,
            observed_at=parse_date(hit.get("first_seen")),
            data={"malware_family": signature or "non attribuee",
                  "file_type": hit.get("file_type", ""),
                  "sha256": hit.get("sha256", "")},
            evidence=[
                "MalwareBazaar (flux local) : echantillon repertorie"
                + (f", famille {signature}" if signature else "") + "."
            ],
        )


# ---------------------------------------------------------------------
# Enrichissement des vulnerabilites (pas des connecteurs d'IOC)
# ---------------------------------------------------------------------
def kev_lookup(cve_ids: list[str]) -> list[dict]:
    """Quelles CVE figurent au catalogue CISA des exploitations actives."""
    index = KEV.get()
    if not index:
        return []
    out = []
    for cve in cve_ids:
        hit = index.get(str(cve).upper())
        if hit:
            out.append({"cve": str(cve).upper(), **hit})
    return out


def exploitdb_lookup(cve_ids: list[str]) -> list[dict]:
    """Existe-t-il un exploit public pour ces CVE ?"""
    index = EXPLOITDB.get()
    if not index:
        return []
    out = []
    for cve in cve_ids:
        ids = index.get(str(cve).upper())
        if ids:
            out.append({"cve": str(cve).upper(), "exploit_count": len(ids),
                        "exploitdb_ids": ids[:5]})
    return out


# ---------------------------------------------------------------------
# Classement cure d'une adresse — pour la correlation d'infrastructure
# ---------------------------------------------------------------------
# Garde-fou (c) du connecteur passive DNS : seules les sources CUREES
# servent de reference. Ce sont des listes verifiees a la main, pas de la
# reputation brute : une adresse « mal notee » ne suffit pas, il faut
# qu'elle soit REPERTORIEE.
#
# La consultation est purement locale : aucun cout reseau, aucune
# divulgation. Correler contre des API distantes aurait multiplie les
# requetes par le nombre d'adresses historiques d'un domaine.
FEEDS_CURES = ("feodo", "spamhaus")


def classement_cure(adresse: str) -> dict | None:
    """Cette adresse est-elle repertoriee par un feed cure ?

    Retourne la source, un detail lisible et la date d'observation quand
    le feed la fournit — cette date sert au garde-fou de chevauchement
    temporel. Retourne None si l'adresse n'est repertoriee nulle part.
    """
    from tools.apis.base import parse_date

    # Feodo : serveurs de commande et controle, une entree par adresse.
    table = FEODO.get()
    if table:
        fiche = table.get(adresse)
        if fiche:
            famille = fiche.get("malware") or "famille non precisee"
            etat = (fiche.get("status") or "").lower()
            return {
                "source": "feodo",
                "detail": (f"serveur de commande et controle {famille}"
                           + (" (actif)" if "online" in etat else "")),
                # Un C2 encore en ligne n'a pas de date de fin : on prend
                # la derniere activite connue, ou la premiere observation.
                "observed_at": parse_date(fiche.get("last_online")
                                          or fiche.get("first_seen")),
            }

    # Spamhaus DROP : plages entierement compromises. Le feed ne date pas
    # ses entrees ; c'est la date du fichier qui fait foi.
    nets = SPAMHAUS.get()
    if nets:
        try:
            addr = ipaddress.ip_address(adresse)
        except ValueError:
            return None
        for net, label in nets:
            if addr.version == net.version and addr in net:
                return {
                    "source": "spamhaus",
                    "detail": f"plage {net} declaree entierement compromise",
                    "observed_at": SPAMHAUS.observed_at(),
                }
    return None
