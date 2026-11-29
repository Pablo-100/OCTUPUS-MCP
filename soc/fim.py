"""Surveillance de l'integrite des fichiers (FIM).

Un fichier nouveau ou modifie est souvent le premier signe d'une compromission :
un executable depose dans un dossier temporaire, un binaire systeme remplace,
une persistance ajoutee au demarrage, des centaines de documents rechiffres.
Ce module les voit, puis confie le reste au triage : chaque evenement devient
une alerte, enrichie, classee et expliquee comme n'importe quelle autre.

Principes — chacun motive par un piege reel de ce genre d'outil
------------------------------------------------------------
  * REFERENCE PUIS DIFFERENCES. Le premier passage sur une racine enregistre
    tout, SANS alerte : sinon la premiere execution noie l'analyste sous des
    dizaines de milliers de « nouveaux fichiers ». Ensuite, un fichier dont la
    taille et la date n'ont pas change n'est pas relu.
  * DEUX ETAGES, PAR DISCRETION. Chaque empreinte nouvelle ou changee est
    comparee GRATUITEMENT aux feeds locaux (aucune divulgation). Seuls les
    changements a risque deviennent des alertes — donc seuls leurs hash
    peuvent partir vers une source. Envoyer l'empreinte de chaque fichier d'un
    poste serait une fuite de masse et epuiserait les quotas en une minute.
  * LE CONTENU NE QUITTE JAMAIS LE POSTE (REQ-S-01). Lecture par blocs de
    64 Ko, aucun fichier n'est envoye, ouvert par un autre programme, ni
    execute. Les liens symboliques ne sont pas suivis.
  * RIEN D'IDENTIFIANT EN CLAIR AU REPOS. Chemins scelles, contenu represente
    par un condensat a cle (voir soc/store.py).
  * UNE RACINE ABSENTE N'EST PAS UNE SUPPRESSION. Un disque demonte ou un
    dossier illisible ne doit pas produire des milliers d'alertes « supprime ».
  * LA MODIFICATION DE MASSE EST UN SIGNAL, PAS DU BRUIT. Au-dela d'un seuil,
    les alertes individuelles cedent la place a une seule, grave : c'est la
    signature d'un rancongiciel en train de chiffrer.
"""
from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import logging
import os
import re
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import config
from core.sanitizer import sanitize_text
from soc import settings
from soc.store import get_store, ioc_hash

log = logging.getLogger("threat_intel.soc.fim")

BLOC = 64 * 1024
LOT = 500                      # ecritures groupees en base
ALERTES_MAX_PAR_PASSAGE = 100  # le reste est compte, pas empile dans la file

EXTENSIONS_EXECUTABLES = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".cpl", ".drv", ".ocx",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".lnk", ".jar", ".sh", ".so", ".dylib", ".elf", ".bin", ".run",
    ".appimage", ".py", ".pl", ".rb",
}
# Extensions qu'un utilisateur croit inoffensives : un executable qui s'en
# affuble est un classique de l'hameconnage.
EXTENSIONS_LEURRES = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".csv", ".odt",
}
_MAGIES_EXECUTABLES = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe",
                       b"#!")

_ZONES = {
    "persistance": ("/startup/", "/start menu/programs/startup", "/etc/cron",
                    "/etc/systemd/system", "/library/launchagents",
                    "/library/launchdaemons", "/.config/autostart", "/etc/rc.d",
                    "/etc/init.d", "/etc/profile.d"),
    "temporaire": ("/temp/", "/tmp/", "/dev/shm/", "/downloads/", "/telechargements/",
                   "/appdata/local/temp", "/appdata/roaming/", "/users/public/",
                   "/var/tmp/"),
    "systeme": ("/windows/system32", "/windows/syswow64", "/windows/winsxs",
                "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/",
                "/usr/local/bin/", "/boot/", "/lib/", "/lib64/", "/program files"),
    "configuration": ("/etc/",),
}

# Toujours ecartes : bruit certain, ou chemins que le systeme reecrit sans cesse.
_EXCLUSIONS_DEFAUT = (
    "*/.git/*", "*/node_modules/*", "*/__pycache__/*", "/proc/*", "/sys/*",
    "/run/*", "/dev/[!s]*", "/dev/s[!h]*", "/var/lib/docker/*",
    "*/pagefile.sys", "*/hiberfil.sys", "*/swapfile.sys",
    "*/system volume information/*", "*/$recycle.bin/*",
)

_MITRE = {"persistance": "T1547", "systeme": "T1554", "temporaire": "T1204",
          "configuration": "T1565.001"}


def normaliser(chemin: str) -> str:
    return chemin.replace("\\", "/").lower()


_ZONES_PAR_PREFIXE = {"systeme", "configuration"}     # ancrees a la racine


def zones(chemin: str) -> set[str]:
    """Zones sensibles d'un chemin. Les zones « systeme » sont ancrees a la
    racine (un dossier utilisateur nomme « bin » n'est pas /bin) ; les autres
    se reconnaissent a un segment n'importe ou dans le chemin."""
    n = normaliser(chemin)
    dossier = "/" + n.rsplit("/", 1)[0].lstrip("/") + "/"
    sans_lecteur = re.sub(r"^/?[a-z]:", "", dossier)
    sans_lecteur = "/" + sans_lecteur.lstrip("/")
    trouvees = set()
    for nom, marques in _ZONES.items():
        for m in marques:
            if nom in _ZONES_PAR_PREFIXE:
                ok = sans_lecteur.startswith(m) or sans_lecteur.startswith(m + "/")
            else:
                ok = m in dossier
            if ok:
                trouvees.add(nom)
                break
    return trouvees


def est_executable(chemin: str, tete: bytes) -> bool:
    return (Path(chemin).suffix.lower() in EXTENSIONS_EXECUTABLES
            or tete.startswith(_MAGIES_EXECUTABLES))


def est_deguise(chemin: str, tete: bytes) -> bool:
    """Un binaire (PE, ELF, Mach-O) sous une extension de document ou d'image."""
    return (Path(chemin).suffix.lower() in EXTENSIONS_LEURRES
            and tete.startswith(_MAGIES_EXECUTABLES[:4]))


def _sha256(chemin: str) -> tuple[str, bytes] | None:
    """(empreinte, 8 premiers octets), ou None si illisible. Lecture par blocs :
    la memoire ne depend pas de la taille du fichier."""
    h = hashlib.sha256()
    tete = b""
    try:
        with open(chemin, "rb") as fh:
            while True:
                bloc = fh.read(BLOC)
                if not bloc:
                    break
                if not tete:
                    tete = bloc[:8]
                h.update(bloc)
    except OSError:
        return None
    return h.hexdigest(), tete


# ---------------------------------------------------------------------
@dataclass
class Evenement:
    kind: str                       # added | modified | deleted
    chemin: str
    sha256: str | None = None
    executable: bool = False
    deguise: bool = False
    zones: set = field(default_factory=set)
    feed: dict | None = None


@dataclass
class Resultat:
    started_at: float = 0.0
    duration_s: float = 0.0
    roots: list = field(default_factory=list)
    baselined: list = field(default_factory=list)
    missing_roots: list = field(default_factory=list)
    scanned: int = 0
    rehashed: int = 0
    added: int = 0
    modified: int = 0
    deleted: int = 0
    unreadable: int = 0
    alerts: int = 0
    dropped_alerts: int = 0
    mass_modification: bool = False
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------
# Parcours
# ---------------------------------------------------------------------
def _exclusions() -> list[str]:
    internes = [str(d) for d in (config.CACHE_DIR, config.REPORTS_DIR, config.LOGS_DIR)]
    brutes = (list(_EXCLUSIONS_DEFAUT) + settings.fim_exclude()
              + [normaliser(d) + "/*" for d in internes])
    return [normaliser(p) for p in brutes]


def _exclu(chemin: str, motifs: list[str]) -> bool:
    n = normaliser(chemin)
    return any(fnmatch.fnmatchcase(n, m) for m in motifs)


def _parcourir_racine(racine: str, motifs: list[str], res: Resultat, rappel,
                      erreurs: list[str]):
    """Itere (chemin, os.stat_result). Ne suit aucun lien. `erreurs` recoit les
    dossiers illisibles : leurs fichiers ne doivent pas passer pour supprimes."""
    pile = [racine]
    while pile:
        dossier = pile.pop()
        try:
            with os.scandir(dossier) as it:
                entrees = list(it)
        except OSError:
            res.unreadable += 1
            erreurs.append(normaliser(dossier))
            continue
        for e in entrees:
            try:
                if e.is_symlink() or _exclu(e.path, motifs):
                    continue
                if e.is_dir(follow_symlinks=False):
                    pile.append(e.path)
                elif e.is_file(follow_symlinks=False):
                    yield e.path, e.stat(follow_symlinks=False)
                    res.scanned += 1
                    if res.scanned % 200 == 0:
                        time.sleep(0.002)       # ne pas saturer le disque
                        if rappel:
                            rappel(res)
            except OSError:
                res.unreadable += 1


def scan_sync(racines: list[str], rappel=None) -> tuple[Resultat, list[Evenement]]:
    """Un passage complet. Bloquant : a lancer dans un fil (voir Moniteur)."""
    s = get_store()
    res = Resultat(started_at=time.time(), roots=list(racines))
    motifs = _exclusions()
    evenements: list[Evenement] = []

    try:
        from tools import feeds
        index_feed = feeds.BAZAAR_CSV.get() or {}
    except Exception:
        index_feed = {}

    for racine in racines:
        if not os.path.isdir(racine):
            # Disque demonte, chemin errone : pas une suppression en masse.
            res.missing_roots.append(racine)
            continue
        reference, gen = s.fim_begin(racine)
        a_ecrire: list[tuple] = []
        a_toucher: list[str] = []
        local: list[Evenement] = []
        erreurs: list[str] = []

        for chemin, st in _parcourir_racine(racine, motifs, res, rappel, erreurs):
            ancien = s.fim_get(chemin)
            if ancien and ancien[0] == st.st_size and ancien[1] == st.st_mtime_ns:
                a_toucher.append(chemin)
                if len(a_toucher) >= LOT:
                    s.fim_touch_many(a_toucher, gen)
                    a_toucher.clear()
                continue

            lu = _sha256(chemin)
            if lu is None:
                res.unreadable += 1
                if ancien:
                    a_toucher.append(chemin)    # verrouille : pas « supprime »
                continue
            sha, tete = lu
            res.rehashed += 1
            tag = ioc_hash(sha)
            a_ecrire.append((chemin, st.st_size, st.st_mtime_ns, tag))

            if ancien is None:
                kind = "added"
            elif ancien[2] != tag:
                kind = "modified"
            else:
                kind = ""                       # date changee, contenu identique
            if kind and not (reference and not settings.fim_alert_on_baseline()):
                local.append(Evenement(
                    kind, chemin, sha, est_executable(chemin, tete),
                    est_deguise(chemin, tete), zones(chemin), index_feed.get(sha)))
                if kind == "added":
                    res.added += 1
                else:
                    res.modified += 1
            if len(a_ecrire) >= LOT:
                s.fim_upsert_many(racine, a_ecrire, gen)
                a_ecrire.clear()

        if a_ecrire:
            s.fim_upsert_many(racine, a_ecrire, gen)
        if a_toucher:
            s.fim_touch_many(a_toucher, gen)

        if reference:
            s.fim_mark_root(racine)
            res.baselined.append(racine)
        else:
            disparus = [c for c in s.fim_vanished(racine, gen)
                        if not any(normaliser(c).startswith(e + "/") for e in erreurs)]
            for chemin in disparus:
                local.append(Evenement("deleted", chemin, None, False, False,
                                       zones(chemin)))
                res.deleted += 1
            s.fim_forget(disparus)
        evenements.extend(local)

    res.duration_s = round(time.time() - res.started_at, 2)
    return res, evenements


# ---------------------------------------------------------------------
# Du changement a l'alerte
# ---------------------------------------------------------------------
def juger(ev: Evenement) -> tuple[int, str, list[str], list[str]] | None:
    """(gravite 0-15, libelle, groupes, MITRE) — ou None : changement sans
    interet, enregistre mais jamais signale ni envoye nulle part."""
    z = ev.zones
    mitre = sorted({_MITRE[n] for n in z if n in _MITRE})
    groupes = ["syscheck", "fim", ev.kind, *sorted(z)]

    if ev.feed:
        famille = sanitize_text(ev.feed.get("signature", ""), max_len=40).text
        return (14, "File known as malware (MalwareBazaar"
                    + (f", {famille}" if famille else "") + ")", groupes + ["malware"],
                mitre)
    if ev.kind == "deleted":
        if "systeme" in z or "persistance" in z:
            return 9, "System file deleted", groupes, mitre
        return None
    if ev.deguise:
        return (12, "Executable disguised as a document or image",
                groupes + ["masquerading"], ["T1036"])
    if ev.kind == "modified":
        if "systeme" in z:
            return 12, "System file modified", groupes, mitre
        if "persistance" in z:
            return 11, "Persistence location modified", groupes, mitre
        if "configuration" in z:
            return 8, "Configuration file modified", groupes, mitre
        if ev.executable:
            return 8, "Executable modified", groupes, mitre
        return None
    # added
    if ev.executable:
        if "persistance" in z:
            return 12, "New executable in a persistence location", groupes, mitre
        if "systeme" in z:
            return 12, "New executable in a system folder", groupes, mitre
        if "temporaire" in z:
            return 10, "New executable in a temp or download folder", groupes, mitre
        return 6, "New executable", groupes, mitre
    if "persistance" in z:
        return 9, "New file in a persistence location", groupes, mitre
    return None


def _charge(ev: Evenement, niveau: int, libelle: str, groupes: list[str],
            mitre: list[str], hote: str) -> dict:
    chemin = sanitize_text(ev.chemin, max_len=150).text
    charge = {
        "source": "fim", "title": f"{libelle}: {chemin}", "severity": niveau,
        "rule_id": f"fim.{ev.kind}", "groups": groupes, "mitre": mitre,
        "asset": {"name": hote},
    }
    if ev.sha256:
        charge["indicators"] = [{"value": ev.sha256, "role": "file"}]
    return charge


def _alerte_masse(modifies: list[Evenement], hote: str) -> dict:
    echantillon = ", ".join(Path(e.chemin).name for e in modifies[:5])
    return {
        "source": "fim", "severity": 14, "rule_id": "fim.mass_modification",
        "title": (f"Mass file modification: {len(modifies)} files changed in one "
                  f"pass (possible ransomware). e.g. "
                  f"{sanitize_text(echantillon, max_len=120).text}"),
        "groups": ["syscheck", "fim", "mass_modification", "ransomware"],
        "mitre": ["T1486"], "asset": {"name": hote},
    }


async def alertes_depuis(evenements: list[Evenement], res: Resultat) -> list[dict]:
    """Charges d'alerte pour les evenements a signaler (masse comprise)."""
    hote = socket.gethostname()
    modifies = [e for e in evenements if e.kind == "modified"]
    masse = len(modifies) >= settings.fim_mass_threshold()
    charges: list[dict] = []
    if masse:
        res.mass_modification = True
        charges.append(_alerte_masse(modifies, hote))

    jugees = []
    for ev in evenements:
        j = juger(ev)
        if j is None:
            continue
        # En modification de masse, seul le grave reste individuel : le reste
        # est deja dit par l'alerte de masse.
        if masse and ev.kind == "modified" and j[0] < 12 and not ev.feed:
            continue
        jugees.append((ev, j))
    jugees.sort(key=lambda x: -x[1][0])
    for ev, (niveau, libelle, groupes, mitre) in jugees[:ALERTES_MAX_PAR_PASSAGE]:
        charges.append(_charge(ev, niveau, libelle, groupes, mitre, hote))
    res.dropped_alerts = max(0, len(jugees) - ALERTES_MAX_PAR_PASSAGE)
    return charges


# ---------------------------------------------------------------------
class Moniteur:
    def __init__(self) -> None:
        self._verrou = threading.Lock()
        self._tache: asyncio.Task | None = None
        self.en_cours = False
        self.dernier: Resultat | None = None

    async def scan_once(self, racines: list[str] | None = None) -> Resultat:
        from soc.triage import runtime
        racines = racines if racines is not None else settings.fim_paths()
        if not racines:
            return Resultat(error="no_path_configured")
        if not self._verrou.acquire(blocking=False):
            return Resultat(error="scan_already_running")
        self.en_cours = True
        try:
            res, evenements = await asyncio.to_thread(scan_sync, list(racines))
            charges = await alertes_depuis(evenements, res)
            for charge in charges:
                try:
                    await runtime.soumettre(charge, acteur="fim")
                    res.alerts += 1
                except Exception as exc:
                    log.warning("Alerte FIM refusee : %s", type(exc).__name__)
            get_store().audit("fim", "fim.scan", "-",
                              f"{res.scanned} fichiers, +{res.added} "
                              f"~{res.modified} -{res.deleted}, {res.alerts} alertes")
            self.dernier = res
            return res
        finally:
            self.en_cours = False
            self._verrou.release()

    async def _boucle(self) -> None:
        await asyncio.sleep(3)          # laisse l'application finir de demarrer
        while True:
            try:
                res = await self.scan_once()
                if res.baselined:
                    log.info("FIM : reference etablie pour %d racine(s) "
                             "(%d fichiers), aucune alerte.", len(res.baselined),
                             res.scanned)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("Passage FIM en echec : %s", type(exc).__name__)
            await asyncio.sleep(max(1, settings.fim_interval_minutes()) * 60)

    async def demarrer(self) -> None:
        if settings.fim_paths() and settings.fim_interval_minutes() > 0 \
                and self._tache is None:
            self._tache = asyncio.create_task(self._boucle())

    async def arreter(self) -> None:
        if self._tache is not None:
            self._tache.cancel()
            await asyncio.gather(self._tache, return_exceptions=True)
            self._tache = None

    def lancer_en_fond(self) -> bool:
        """Demande un passage immediat sans attendre sa fin."""
        if self.en_cours or not settings.fim_paths():
            return False
        asyncio.create_task(self.scan_once())
        return True

    def etat(self) -> dict:
        s = get_store()
        return {
            "enabled": bool(settings.fim_paths()),
            "running": self.en_cours,
            "paths": settings.fim_paths(),
            "interval_minutes": settings.fim_interval_minutes(),
            "mass_threshold": settings.fim_mass_threshold(),
            "alert_on_baseline": settings.fim_alert_on_baseline(),
            "files_in_baseline": s.fim_count(),
            "last_scan": self.dernier.to_dict() if self.dernier else None,
        }


moniteur = Moniteur()
